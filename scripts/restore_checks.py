#!/usr/bin/env python3
"""Runs the backup and restore commands of docs/OPERATIONS.md for Compose.

Run it in the directory of a test stack's compose.yaml: every link of the
stack ends.

    python3 scripts/restore_checks.py https://localhost --cafile root.crt

A link burned after the backup must stay burned, a restore that stops halfway
must leave vaultd down (F76), and one whose archive is missing or cut, whose
image has no expire-links or whose connection drops while the archive is read
must leave the data alone. Exits 1 when a check fails.
"""

import argparse
import os
import pathlib
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time

import blackbox

ARCHIVE = pathlib.Path("vault-backup.tar.gz")
WHOLE = pathlib.Path("whole.tar.gz")
# The last release without expire-links.
OLD = "ghcr.io/shyanorn/vault-share:1.1.0@sha256:14afd921e60bfbf4b5ee91c6731cfc1c70f67d59b494cf87d240fbe025f3c151"
BUSYBOX = "busybox:1.36"
MANUAL = pathlib.Path(__file__).parent.parent / "docs" / "OPERATIONS.md"


def block(heading):
    """The section's commands for Compose, as the manual has them."""
    section = re.search(rf"^## {heading}\n(.*?)^## ", MANUAL.read_text(), re.M | re.S)
    return re.search(r"^Under Compose.*?^```bash\n(.*?)^```", section[1], re.M | re.S)[1]


def paste(commands, path=None):
    """Runs the commands as a shell does that they are pasted into: without -e."""
    print(commands, flush=True)
    return subprocess.run(["bash", "-c", commands], env={**os.environ, "PATH": path or os.environ["PATH"]}).returncode


def failing(directory, word):
    """A PATH on which docker fails when its last argument is word."""
    docker = pathlib.Path(directory, "docker")
    docker.write_text(f'#!/bin/sh\ncase "$*" in *" {word}") exit 1 ;; esac\nexec {shutil.which("docker")} "$@"\n')
    docker.chmod(0o755)
    return f"{directory}:{os.environ['PATH']}"


def cut():
    """Leaves an archive without its last 100 bytes. Only root may read the whole one."""
    subprocess.run(["docker", "run", "--rm", "-v", f"{os.getcwd()}:/backup", BUSYBOX, "sh", "-c",
                    f"cd /backup && head -c $(($(wc -c < {WHOLE}) - 100)) {WHOLE} > {ARCHIVE}"], check=True)


def on_old_image(directory, commands):
    """Pastes the commands where the compose file names the last release's image."""
    override = pathlib.Path(directory, "old.yaml")
    override.write_text(f"services:\n  vaultd:\n    build: !reset null\n    image: {OLD}\n")
    files = f"{os.environ.get('COMPOSE_FILE', 'compose.yaml')}:{override}"
    return paste(f"export COMPOSE_FILE={files}\n{commands}")


def drop(commands):
    """Pastes the commands with an archive that never ends and hangs up while
    it is read, as a lost SSH connection does. Reports whether the container
    that reads it ended too."""
    def reading():
        return subprocess.run(["docker", "ps", "-q", "--filter", f"ancestor={BUSYBOX}"], capture_output=True, text=True).stdout.split()

    def wait(until):
        for _ in range(50):
            if until():
                return True
            time.sleep(0.2)
        return False

    os.mkfifo(ARCHIVE)
    shell = subprocess.Popen(["bash", "-c", commands], start_new_session=True)
    started = wait(reading)
    os.killpg(shell.pid, signal.SIGHUP)
    ended = wait(lambda: not reading())
    for container in reading():
        subprocess.run(["docker", "kill", container], check=True)
    shell.wait()
    ARCHIVE.unlink()
    return started and ended


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("base_url", help="origin of the stack, e.g. https://localhost")
    parser.add_argument("--cafile", help="CA certificate that signs the stack's TLS certificate")
    args = parser.parse_args()
    t = blackbox.Tester(blackbox.Client(args.base_url, args.cafile))
    t.check = "restore"

    def healthy(tries):
        for _ in range(tries):
            try:
                if t.c.request("GET", "/healthz").status == 200:
                    return True
            except OSError:
                pass
            time.sleep(1)
        return False

    def as_before():
        return (healthy(30) and t.grant(live).status == 200 and t.content(live.id, begun).status == 200
                and t.grant(burned).status == 404)

    # What docker compose run leaves without --rm: a second container of the service.
    subprocess.run(["docker", "compose", "run", "--name", "restore-checks-left", "vaultd", "accounts"], check=True)
    burned, live = t.ready(max_downloads=1), t.ready()
    begun = t.grant(live).json()["token"]
    if paste(block("Backup with vaultd stopped")) or not healthy(30) or not ARCHIVE.exists():
        sys.exit("the backup failed")
    t.received(burned.id, t.grant(burned).json()["token"])
    t.ok(t.grant(burned).status == 404, "a link is burned after the backup")

    restore = block("Restore")
    with tempfile.TemporaryDirectory() as directory:
        code = on_old_image(directory, restore)
    t.ok(code != 0 and healthy(1) and as_before(), "an image without the command stops it with vaultd running", f"exit {code}")
    subprocess.run(["docker", "compose", "up", "-d"], check=True)
    ARCHIVE.rename(WHOLE)
    t.ok(drop(restore), "a dropped connection ends the reading of the archive")
    subprocess.run(["docker", "compose", "up", "-d"], check=True)
    t.ok(as_before(), "and the links as they were before, connection dropped")
    for what, damage in (("missing", lambda: None), ("cut", cut)):
        damage()
        code = paste(restore)
        t.ok(code != 0 and not healthy(5), f"a restore whose archive is {what} leaves vaultd down", f"exit {code}")
        subprocess.run(["docker", "compose", "up", "-d"], check=True)
        t.ok(as_before(), f"and the links as they were before, archive {what}")
    WHOLE.replace(ARCHIVE)

    with tempfile.TemporaryDirectory() as directory:
        code = paste(restore, failing(directory, "expire-links"))
    t.ok(code != 0 and not healthy(5), "a restore whose links did not expire leaves vaultd down", f"exit {code}")
    t.ok(paste(restore) == 0 and healthy(30), "the restore starts vaultd")
    t.ok(t.grant(burned).status == 404, "the burned link stays burned")
    t.ok(t.grant(live).status == 404, "a link that was live has ended")
    t.ok(t.content(live.id, begun).status == 404, "a download granted before has ended")
    subprocess.run(["docker", "rm", "restore-checks-left"], check=True)
    sys.exit(1 if t.counts["FAIL"] else 0)


if __name__ == "__main__":
    main()

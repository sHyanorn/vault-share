#!/usr/bin/env python3
"""Runs the backup and restore commands of docs/OPERATIONS.md for Compose.

Run it in the directory of a test stack's compose.yaml: every link of the
stack ends.

    python3 scripts/restore_checks.py https://localhost --cafile root.crt

A link burned after the backup must stay burned, a restore that stops halfway
must leave vaultd down (F76), and one whose archive is missing or cut must
leave the data alone. Exits 1 when a check fails.
"""

import argparse
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import time

import blackbox

ARCHIVE = pathlib.Path("vault-backup.tar.gz")
WHOLE = pathlib.Path("whole.tar.gz")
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
    """A PATH on which docker fails when an argument holds word."""
    docker = pathlib.Path(directory, "docker")
    docker.write_text(f'#!/bin/sh\ncase "$*" in *{word}*) exit 1 ;; esac\nexec {shutil.which("docker")} "$@"\n')
    docker.chmod(0o755)
    return f"{directory}:{os.environ['PATH']}"


def cut():
    """Leaves an archive without its last 100 bytes. Only root may read the whole one."""
    subprocess.run(["docker", "run", "--rm", "-v", f"{os.getcwd()}:/backup", "busybox:1.36", "sh", "-c",
                    f"cd /backup && head -c $(($(wc -c < {WHOLE}) - 100)) {WHOLE} > {ARCHIVE}"], check=True)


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

    burned, live = t.ready(max_downloads=1), t.ready()
    begun = t.grant(live).json()["token"]
    if paste(block("Backup with vaultd stopped")) or not healthy(30):
        sys.exit("the backup failed")
    t.received(burned.id, t.grant(burned).json()["token"])
    t.ok(t.grant(burned).status == 404, "a link is burned after the backup")

    restore = block("Restore")
    ARCHIVE.rename(WHOLE)
    for what, damage in (("missing", lambda: None), ("cut", cut)):
        damage()
        code = paste(restore)
        t.ok(code != 0 and not healthy(5), f"a restore whose archive is {what} leaves vaultd down", f"exit {code}")
        subprocess.run(["docker", "compose", "up", "-d"], check=True)
        t.ok(healthy(30) and t.grant(live).status == 200 and t.content(live.id, begun).status == 200
             and t.grant(burned).status == 404, f"and the links as they were before, archive {what}")
    WHOLE.replace(ARCHIVE)

    with tempfile.TemporaryDirectory() as directory:
        code = paste(restore, failing(directory, "expire-links"))
    t.ok(code != 0 and not healthy(5), "a restore whose links did not expire leaves vaultd down", f"exit {code}")
    t.ok(paste(restore) == 0 and healthy(30), "the restore starts vaultd")
    t.ok(t.grant(burned).status == 404, "the burned link stays burned")
    t.ok(t.grant(live).status == 404, "a link that was live has ended")
    t.ok(t.content(live.id, begun).status == 404, "a download granted before has ended")
    sys.exit(1 if t.counts["FAIL"] else 0)


if __name__ == "__main__":
    main()

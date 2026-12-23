#!/usr/bin/env python3
"""Runs the backup and restore commands of docs/OPERATIONS.md for Compose.

Run it in the directory of a test stack's compose.yaml: every link of the
stack ends.

    python3 scripts/restore_checks.py https://localhost --cafile root.crt

A link burned after the backup must stay burned, a restore that stops halfway
must leave vaultd down (F76), and one whose archive is missing or cut, whose
image has no expire-links or whose connection drops while the archive is read
must leave the data alone. The backup holds hundreds of shares, so that SQLite
would want a temporary file, which the image has no place for (F77); two
accounts own them, and both ways to end an account must work too. The backup
made while vaultd runs must restore as the other does, and hold the keys, the
files and a sound database. The operator's two commands for one link run here
too, in the image as the manual has them (D052). Exits 1 when a check fails.
"""

import argparse
import os
import pathlib
import re
import secrets
import shutil
import signal
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import time

import blackbox

ARCHIVE = pathlib.Path("vault-backup.tar.gz")
WHOLE = pathlib.Path("whole.tar.gz")
# The last release without expire-links.
OLD = "ghcr.io/shyanorn/vault-share:1.1.0@sha256:14afd921e60bfbf4b5ee91c6731cfc1c70f67d59b494cf87d240fbe025f3c151"
BUSYBOX = "busybox:1.36"
MANUAL = pathlib.Path(__file__).parent.parent / "docs" / "OPERATIONS.md"


def block(heading, before="Under Compose"):
    """The section's commands behind the paragraph that starts with before, by
    default those for Compose, as the manual has them."""
    section = re.search(rf"^## {heading}\n(.*?)^## ", MANUAL.read_text(), re.M | re.S)
    return re.search(rf"^{before}.*?^```bash\n(.*?)^```", section[1], re.M | re.S)[1]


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


def fill(share, owners):
    """Gives each owner 300 copies of the share, straight into the database of
    the stopped vaultd: the API makes ten a minute."""
    subprocess.run(["docker", "compose", "stop", "vaultd"], check=True)
    container = subprocess.run(["docker", "compose", "ps", "-aq", "vaultd"], capture_output=True, text=True, check=True).stdout.split()[0]
    busybox = ["docker", "run", "--rm", "-i", "--volumes-from", container, BUSYBOX, "sh", "-c"]
    with tempfile.NamedTemporaryFile() as copy:
        subprocess.run([*busybox, "cat /data/vault.db"], stdout=copy, check=True)
        db = sqlite3.connect(copy.name)
        for owner in owners:
            db.executemany("""
                INSERT INTO files (id, size_bytes, meta_ciphertext, auth_key, owner_token_hash, downloads_left, expires_at, created_at, uploaded_at, charge, user_id)
                SELECT ?, size_bytes, zeroblob(1052), auth_key, owner_token_hash, downloads_left, expires_at, created_at, uploaded_at, charge,
                    (SELECT id FROM users WHERE username = ?) FROM files WHERE id = ?""",
                           ((blackbox.random_id(), owner.username, share.id) for _ in range(300)))
        db.commit()
        db.close()
        copy.seek(0)
        subprocess.run([*busybox, "cat > /data/vault.db"], stdin=copy, check=True)
    subprocess.run(["docker", "compose", "start", "vaultd"], check=True)


def sound(share):
    """Whether the archive holds the keys, the share's file and a database
    without damage."""
    # Only root may read the archive of the backup with vaultd stopped, not this one.
    with tarfile.open(ARCHIVE) as tar, tempfile.TemporaryDirectory() as directory:
        tar.extractall(directory, filter="data")
        data = pathlib.Path(directory)
        db = sqlite3.connect(data / "vault.db")
        intact = db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        db.close()
        return (intact and (data / "account.key").stat().st_size == (data / "audit.key").stat().st_size == 32
                and (data / "blobs" / share.id).read_bytes() == share.content)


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
    owners = [blackbox.Account("many-" + secrets.token_hex(5)) for _ in range(2)]
    for owner in owners:
        owner.absorb(t.sign_up(owner))
    fill(live, owners)
    if paste(block("Backup with vaultd stopped")) or not healthy(30) or not ARCHIVE.exists():
        sys.exit("the backup failed")
    t.received(burned.id, t.grant(burned).json()["token"])
    t.ok(t.grant(burned).status == 404, "a link is burned after the backup")

    def signed_in(owner):
        return t.c.request("GET", blackbox.SESSION, headers=owner.headers()).status == 200

    removed, deleted = owners
    t.ok(signed_in(removed) and signed_in(deleted), "two accounts with 300 files each are signed in")
    code = subprocess.run(["docker", "compose", "exec", "-T", "vaultd", "/vaultd", "remove", removed.username]).returncode
    t.ok(code == 0 and not signed_in(removed), "the operator's remove ends the first and its session", f"exit {code}")
    r = t.c.json("DELETE", blackbox.ACCOUNT, {"auth": blackbox.b64(deleted.auth)}, deleted.headers())
    t.ok(r.status == 204 and not signed_in(deleted), "its owner's deletion ends the second", f"status {r.status}")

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

    # A link somebody reports: the key goes in by standard input and comes out nowhere.
    reported, kept = t.ready(), t.ready()
    begun = t.grant(reported).json()["token"]
    for command, said in zip(block("A report about a link", "Somebody reports").splitlines(), ("OPENS      yes", "is deleted")):
        done = subprocess.run(["bash", "-c", command.replace("exec", "exec -T", 1)], input=f"{args.base_url}/f/{reported.id}#thekey\n",
                              capture_output=True, text=True)
        output = done.stdout + done.stderr
        t.ok(done.returncode == 0 and said in output and "thekey" not in output, command.partition("#")[0].strip(), output)
    t.ok(t.grant(reported).status == 404 and t.content(reported.id, begun).status == 404, "the reported link and its download have ended")
    t.ok(t.grant(kept).status == 200, "another link goes on")

    subprocess.run(["docker", "run", "--rm", "-v", f"{os.getcwd()}:/backup", BUSYBOX, "rm", f"/backup/{ARCHIVE}"], check=True)
    code = paste(block("Backup while vaultd runs"))
    t.ok(code == 0 and healthy(1) and t.grant(kept).status == 200, "a backup while vaultd runs leaves it running", f"exit {code}")
    t.ok(sound(kept), "and holds the keys, the files and a sound database")
    t.ok(ARCHIVE.stat().st_mode & 0o077 == 0, "which only its owner may read")
    t.ok(paste(restore) == 0 and healthy(30), "the same restore takes it")
    t.ok(t.grant(kept).status == 404 and t.ready() is not None, "with its links ended, and the server shares again")
    subprocess.run(["docker", "rm", "restore-checks-left"], check=True)
    sys.exit(1 if t.counts["FAIL"] else 0)


if __name__ == "__main__":
    main()

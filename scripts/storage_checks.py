#!/usr/bin/env python3
"""Checks vaultd while its S3 service is frozen, and then stopped (D054).

Run it in the directory of a test stack that COMPOSE_FILE starts with
compose.s3.yaml, whose files are lost:

    python3 scripts/storage_checks.py https://localhost --cafile root.crt

A link must keep its downloads, and whoever asks must hear within seconds that
the storage is out of reach. Exits 1 when a check fails.
"""

import argparse
import subprocess
import sys
import time

import blackbox

# The ten seconds of the server and some for a busy machine.
SOON = 15


def s3(command):
    subprocess.run(["docker", "compose", command, "s3"], check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("base_url", help="origin of the stack, e.g. https://localhost")
    parser.add_argument("--cafile", help="CA certificate that signs the stack's TLS certificate")
    args = parser.parse_args()
    t = blackbox.Tester(blackbox.Client(args.base_url, args.cafile))
    t.check = "storage"

    def refused(what, ask):
        began = time.monotonic()
        r = ask()
        took = time.monotonic() - began
        t.ok(r.status == 503 and r.code == "storage_unavailable" and took < SOON, f"{what} says so within {SOON} s", f"{r.status} {r.code} after {took:.0f} s")

    share, waiting = t.ready(max_downloads=1), t.create()[1]
    s3("pause")
    refused("a download while S3 is frozen", lambda: t.grant(share))
    refused("a create while S3 is frozen", lambda: t.create()[0])
    s3("unpause")
    granted = t.grant(share)
    t.ok(granted.status == 200 and t.content(share.id, granted.json()["token"]).body == share.content, "the one download is still there afterwards")

    share = t.ready(max_downloads=1)
    s3("stop")
    refused("a download while S3 is stopped", lambda: t.grant(share))
    refused("a create while S3 is stopped", lambda: t.create()[0])
    refused("an upload while S3 is stopped", lambda: t.upload(waiting))
    # The service comes back without its files.
    s3("start")
    for _ in range(30):
        if t.c.request("GET", "/healthz").status == 200:
            break
        time.sleep(1)
    left = t.c.request("GET", f"{blackbox.API}/{share.id}/meta").json().get("downloads_left")
    t.ok(t.grant(share).status == 404 and left == 1, "a file the service lost is gone, and its download not counted", f"{left} left")
    t.ok(t.upload(waiting).status == 204, "the upload goes through once the service is back")
    sys.exit(1 if t.counts["FAIL"] else 0)


if __name__ == "__main__":
    main()

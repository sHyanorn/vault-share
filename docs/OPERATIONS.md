# Operations

Backup, restore and what vaultd's startup refusals mean. `$DATA` is the data directory (`VAULT_DATA_DIR`; the `vault-data` volume, mounted at `/data`, under Compose).

## What to back up

One instance is four things. They belong together and are restored together.

| Item | Holds | If lost |
|---|---|---|
| `$DATA/vault.db` | Every file's record, the accounts, the sessions, the audit log | All shares and accounts. vaultd refuses to create a new one over stored content |
| `$DATA/account.key` | The server key for accounts | Authenticator codes stop working and every browser must sign in again. vaultd refuses to create a new one beside existing accounts |
| `$DATA/audit.key` | The key that hashes client addresses in the audit log | Created anew without notice. Address hashes written before and after no longer compare |
| `$DATA/blobs/`, or the S3 bucket | The encrypted files | The shares they belong to |

While vaultd runs, `vault.db-wal` and `vault.db-shm` sit next to the database. They are part of it: never copy `vault.db` alone from a running instance.

A backup deserves the protection of the server itself. It holds the auth key of every share, which passes the download check, the Argon2id hashes of the accounts' sign-in secrets, and `account.key`, which opens the stored two-factor secrets. It holds nothing that decrypts a file.

## Backup with vaultd stopped

The simplest backup that is certain to be consistent.

```bash
# stop vaultd, then:
umask 077    # the archive holds the keys
tar -czf vault-backup.tar.gz -C "$DATA" .
# start vaultd
```

Under Compose, where the vaultd image has no shell:

```bash
docker compose stop vaultd
docker run --rm --volumes-from "$(docker compose ps -aq vaultd | head -n 1)" -v "$PWD:/backup" \
  busybox:1.36 sh -c 'umask 077 && tar -czf /backup/vault-backup.tar.gz -C /data .'
docker compose start vaultd
```

With S3 storage the archive holds no files. Copy the bucket with the provider's tools after the archive is made.

## Backup while vaultd runs

Copy the database first, then the keys, then the content. In this order every record in the copied database finds its content, except for files that were burned or deleted in between, which is what would have happened to them anyway.

```bash
umask 077    # VACUUM INTO creates its copy with the default mode
mkdir -p "$BACKUP"
sqlite3 "$DATA/vault.db" "VACUUM INTO '$BACKUP/vault.db'"
cp -p "$DATA/account.key" "$DATA/audit.key" "$BACKUP/"
cp -a "$DATA/blobs" "$BACKUP/"    # or copy the bucket
```

`VACUUM INTO` writes a consistent copy of a database in use; a plain `cp` of `vault.db` does not. The target must not exist yet. `sqlite3` needs write access to `$DATA`. `blobs/tmp` holds uploads in flight; vaultd removes what is left there after a restore.

Under Compose a second image does the same, in the same order, and writes the archive that [Restore](#restore) takes:

```bash
(umask 077 && docker run --rm -i --user 65532:65532 --volumes-from "$(docker compose ps -aq vaultd | head -n 1)" \
  python:3.14-alpine python - > vault-backup.part) <<'END' && mv vault-backup.part vault-backup.tar.gz
import os, sqlite3, sys, tarfile
os.umask(0o077)
sqlite3.connect("/data/vault.db").execute("VACUUM INTO '/tmp/vault.db'")
with tarfile.open(fileobj=sys.stdout.buffer, mode="w|gz", compresslevel=1) as tar:
    tar.add("/tmp/vault.db", "./vault.db")
    for key in "account.key", "audit.key":
        tar.add("/data/" + key, "./" + key)
    if os.path.isdir("/data/blobs"):
        tar.add("/data/blobs", "./blobs", recursive=False)
        for blob in os.scandir("/data/blobs"):
            try:
                if blob.is_file():
                    tar.add(blob.path, "./blobs/" + blob.name)
            except FileNotFoundError:
                pass  # burned or deleted meanwhile
END
```

A backup that fails leaves the last archive as it was. The copy of the database needs room on Docker's own disk for a moment. With S3 storage, copy the bucket after the archive is made.

## Restore

Restore all four items from the same backup into an empty data directory. Then, before vaultd starts, `vaultd expire-links` ends every link in the restored database and every download already granted. Without it, vaultd serves links again that were burned or deleted since the backup. Each block below starts vaultd last, and only when every step before it succeeded: a step that fails never starts it.

A restore needs v1.2.1 or later, while the backup may be older. v1.2.0 fails at `expire-links` when the backup holds more than about 40 links, and by then the old data is gone. Where `compose.yaml` is older, first get the new version without starting it: in a clone with `git pull && docker compose build`, and with the published images by this command alone:

```bash
curl -fsSL -o compose.yaml https://github.com/sHyanorn/vault-share/releases/latest/download/compose.image.yaml
```

Make no new backup at this point, since it would overwrite the one you restore, and run no `docker compose up`, which [Upgrade](#upgrade) has after this command.

Under Compose, on the same host or on a new one, in the directory with `compose.yaml`, `.env` and the backup:

```bash
docker compose run --rm -e VAULT_DATA_DIR=/none vaultd expire-links -h > /dev/null &&
docker compose create && docker compose stop vaultd &&
docker run --rm --init --volumes-from "$(docker compose ps -aq vaultd | head -n 1)" -v "$PWD:/backup:ro" \
  busybox:1.36 sh -c 'tar -tzf /backup/vault-backup.tar.gz ./vault.db > /dev/null && echo "Replacing the data" &&
    find /data -mindepth 1 -delete && tar -xzf /backup/vault-backup.tar.gz -C /data' &&
docker compose run --rm vaultd expire-links &&
docker compose up -d
```

The first line asks the image, away from the data, whether it has `expire-links`. The block then reads the backup to its end. When the image is too old, or the backup is missing, cut short or without `vault.db`, the block stops with an error before it prints `Replacing the data`: nothing has changed, and `docker compose up -d` brings the old data back with its links. After that line the old data is gone, and a step that fails leaves vaultd stopped. Keep the backup, mend what the error names and run the whole block again. Do the same after a dropped connection or when in doubt. Start vaultd in no other way, not with `docker compose up` either: links that were burned or deleted since the backup would work again. The last line also starts Caddy, which does not run yet on a new host.

A backup made with `sqlite3` while vaultd ran is a directory. Pack it for this block, as root: `(umask 077 && tar --owner=65532 --group=65532 -czf vault-backup.tar.gz -C "$BACKUP" .)`

Without Compose, stop vaultd. Empty `$DATA` only once `tar -tzf vault-backup.tar.gz ./vault.db` prints that name and no error. Then, as the user vaultd runs as and with its settings:

```bash
tar -xzf vault-backup.tar.gz -C "$DATA" &&    # a running backup: cp -a "$BACKUP/." "$DATA/" &&
vaultd expire-links &&
vaultd    # or start its service
```

The files must stay readable only by the user vaultd runs as (uid 65532 in the image). Then check `https://<host>/healthz` and the log.

A restore takes the instance back to the moment of the backup:

- The database cannot tell which of its links were burned or deleted since the backup, so `expire-links` ends them all and says how many. Cleanup then removes the files. It refuses to run beside a running vaultd, and on the database of a later version.
- A file uploaded since the backup has no record. Its content is deleted as leftover from an hour after the start, at most 100 objects an hour, and each sweep that finds more logs a warning.
- Sessions, accounts and invitations are those of the backup: an account removed since is there again, and an invitation used since is open again. `vaultd accounts` lists both.

## Startup refusals

vaultd checks two things before it serves anything and exits with a message when one fails. Neither has an override setting.

**`vault.db is missing or empty, but the storage already holds content`.** A new database would have no record of the stored files, and cleanup would delete them. Either the database was lost or left out of a restore: restore it. Or the storage belongs to another instance, or the old content is not wanted: point vaultd at the right place, or empty `blobs/` or the bucket and start over.

**`account.key does not exist, but the database already holds accounts`.** The key was lost or left out of a restore: restore it from the same backup as the database. If it is gone for good, create a new one on purpose:

```bash
# as the user vaultd runs as
(umask 077 && head -c 32 /dev/urandom > "$DATA/account.key")
```

Under Compose, where that user is uid 65532:

```bash
docker run --rm --volumes-from "$(docker compose ps -aq vaultd | head -n 1)" busybox:1.36 \
  sh -c 'umask 077 && head -c 32 /dev/urandom > /data/account.key && chown 65532:65532 /data/account.key'
```

With a new key:

- An account with two-factor sign-in can no longer use its authenticator: a code from the app gets a server error. A recovery code still signs in; the user then turns two-factor sign-in off and on again.
- Every browser must sign in again, and is treated as one the account has not seen before.
- The made-up salts that hide which usernames exist change, while those of real accounts stay. Someone who asked for salts before the change can ask again and tell the two apart.
- Passwords, files and "My files" are not affected.

Without accounts in the database, a missing `account.key` is created as on a first start.

## Who may upload

Sharing needs no account, so closing sign-ups alone stops no upload. A recipient never needs an account.

| `VAULT_UPLOADS` | `VAULT_SIGNUP` | Who can upload |
|---|---|---|
| `open` (default) | `open` (default) or `closed` | Everyone who can open the page |
| `accounts` | `open` | Everyone who signs up |
| `accounts` | `closed` | The accounts you invite, and those made before you closed sign-ups |

After setting `VAULT_SIGNUP=closed` on a server where sign-ups were open, look at `vaultd accounts` and remove whom you do not know: such an account goes on uploading, with a budget of its own.

Three commands decide who has an account. They work beside the running server:

```bash
docker compose exec vaultd /vaultd invite         # print a link that makes one account, once
docker compose exec vaultd /vaultd accounts       # list the accounts and the open invitations
docker compose exec vaultd /vaultd remove NAME    # end an account, or an open invitation (invite:N)
```

With the server stopped, put `docker compose run --rm vaultd` in place of `docker compose exec vaultd /vaultd`. Outside Docker, run `vaultd invite` as the user and with the settings of the server. After an upgrade the new server must have started once.

- **Invite.** The link works for 72 hours, or for what `-expires` says (`-expires 24h`, at most `720h`). Opening it uses nothing up; the account does. Whoever has the link first can take it, so send it as you would a password. When a colleague finds it used up, look for the stranger in `accounts` and remove them. The link alone goes to standard output, for scripts.
- **Accounts.** The last sign-in, or the sign-up if there was none since, comes from the audit log, which goes back 30 days, or less once it holds 1,000,000 entries.
- **Remove.** It asks nothing. The account's sessions end at once, none of its links opens any more, and cleanup deletes its files within a minute. Three things take longer. A file with a download that was granted and never confirmed stays on the disk for up to 3 hours and 5 minutes after the grant, and until then whoever holds that download's token fetches the ciphertext as often as they like. An upload that is running goes on to its end, at most 3 hours, and is then refused and deleted. A file whose content never arrived holds its part of the quota for up to an hour after its create. With `VAULT_UPLOADS=open` the server knows only the files in the account's My files: one that could not be saved there, or that a changed client left out, stays until it expires.
- **Limits.** An address can sign up five times an hour, refused attempts included. Each invitation has these five for itself, so colleagues behind one address do not wait for each other.
- **What each may upload.** With `VAULT_UPLOADS=accounts` and `VAULT_SIGNUP=closed`, each account may upload 4 GiB a day, or one file of the largest size, from whatever address. With any other setting everybody behind one address shares that much.
- **Wrong passwords.** Five wrong sign-ins from one address lock a name for that address for 15 minutes, and 20 from anywhere lock it for every browser that has not signed in to it before; the page says "Too many attempts", and only the time or a restart of vaultd ends it.

## A report about a link

Somebody reports what a link of your server gives out. You cannot see the file: its content and its name are encrypted, and the key is only in the link. Whoever sent you the whole link has given you the key too, so you could open it as they did, which takes one of its downloads.

```bash
docker compose exec vaultd /vaultd show      # what is known of one link
docker compose exec vaultd /vaultd delete    # end it
```

Both ask for the link. Paste it whole and press Enter: the key goes nowhere, neither into the output nor into a log. Do not put the link behind the command, where the shell's history keeps it with its key. The 22 characters after `/f/` do alone, and may stand there. With the server stopped, put `docker compose run --rm vaultd` in place of `docker compose exec vaultd /vaultd`, as for the commands above.

- **`show`** says whether the link still opens and if not why, when it was made and ends, the size, the downloads left, the account, and when downloads were granted and confirmed. A confirmed one arrived whole; one that is not may have too, since only the web page confirms. Of a link that has ended, the account and the times come from the audit log, which keeps each entry for 30 days, or less once it holds 1,000,000. The account is known where uploads need one, and otherwise only while the link lives and only if its sender keeps it in My files. Nothing tells who downloaded.
- **`delete`** ends the link at once, and with it every download already granted; one that is running stops within a minute. The server deletes the encrypted file within a minute, or within a minute of its next start, and tries again while the storage does not answer. An upload that is still running is refused at its end. It asks for no confirmation. What people have downloaded they keep.

To the reporter: the link is ended, when that was, and that you can neither read the file nor call back copies already downloaded. If one account sends such links again and again, [`remove`](#who-may-upload) ends it with all its links.

## IPv6

Give the domain an A record only. The Compose network is IPv4 only, so Docker passes every IPv6 visitor on with the address of its own gateway, and they all share the limits of one client. An AAAA record would need an IPv6 subnet on that network (`enable_ipv6`) and Docker's ip6tables, so that Caddy sees the visitors' own addresses; the project does not test that.

## Account cap

When sign-up answers 503 `capacity`, the instance holds `VAULT_MAX_ACCOUNTS` accounts (10,000 by default). Raise `VAULT_MAX_ACCOUNTS` and restart vaultd. Accounts never expire; [`vaultd remove`](#who-may-upload) ends one.

## Health check

`GET /healthz` answers 200 when the database answers a query, the storage takes a write (on S3: the bucket answers) and the data volume has at least 128 MiB free; otherwise 503, with the reason in the log. Results are reused for 5 seconds.

- 128 MiB is a fixed floor under which the database soon fails. Uploads leave 144 MiB free: see [when it fills up](#when-it-fills-up).
- The check reads one row. It does not find damaged pages elsewhere in the database, and vaultd runs no integrity check at startup. `sqlite3 vault.db "PRAGMA integrity_check"` on a backup does.
- Compose defines no health check for the vaultd container; probe `/healthz` from outside.
- vaultd goes by the host's clock: when that jumps ahead, the shares whose time then seems over are deleted within a minute, for good, so keep the host's time synchronised.
- Probe it by the server's name. By address, or by any other name, Caddy answers 421 on both ports, whether vaultd runs or not. Up to v1.1.0 it answered an empty 200 over HTTPS and redirected HTTP there, so a monitor or load balancer set up by address never noticed an outage.

## When it fills up

A sender whose file does not fit is told so before the upload starts ("The service is full right now"), and the log names the limit:

| Log message | Meaning | Remedy |
|---|---|---|
| `the quota is larger than the disk can hold` | At the start: the disk will be full before the quota (`VAULT_MAX_TOTAL_BYTES`) is | Lower the quota or add space |
| `upload refused: the quota is full` | `used` and `limit` are the quota's, `needed` is the file's share of it | Raise the quota, or wait until files expire |
| `upload refused: the disk is full` | `needed` is more than `room`: the free space, less what the uploads under way will still write and the 144 MiB kept free (`kept_free`) | Add space, or wait until files expire |

Uploads leave 144 MiB of the disk free, since the database needs room for downloads too: 128 MiB for the [health check](#health-check) and 16 MiB in which the database goes on growing, by its write-ahead log and about 90,000 entries of the audit log. vaultd counts files whose upload is still running as if they had arrived. An upload that never ends holds its place for at most an hour after its create, or until its transfer is cut off. What an upload had written when vaultd stopped is deleted at the next start. A second vaultd over the same data directory refuses to start.

With S3 storage only the quota applies. S3 has no request that tells its free space, so vaultd neither checks it nor warns at the start.

## Large files in the browser

A higher `VAULT_MAX_FILE_BYTES` asks more of some browsers. Peak memory of the browser process, 512 MiB file against 64 MiB file, in Playwright's builds on Linux:

| Browser | Upload | Download |
|---|---|---|
| Chromium | Streams over HTTP/2: no growth | Streams to disk: no growth |
| Firefox 159 | Holds the encrypted file in browser storage | Holds the decrypted file: 1,324 MiB more |
| WebKit | Holds the encrypted file in browser storage | Holds what the disk has not taken yet: 608 MiB more on a fast network |

A transfer ends after 3 hours, whatever its size: 5 GB need about 4 Mbit/s throughout.

## S3 storage

With `VAULT_STORAGE=s3`, ciphertext goes to an S3-compatible bucket instead of the data volume. To try it with the published images and a throwaway local gateway, in a new directory:

```bash
curl -fsSL -o compose.yaml https://github.com/sHyanorn/vault-share/releases/latest/download/compose.image.yaml &&
curl -fsSL -o compose.s3.yaml https://github.com/sHyanorn/vault-share/releases/latest/download/compose.s3.yaml &&
docker compose -f compose.yaml -f compose.s3.yaml up -d
```

In a clone, `docker compose -f compose.yaml -f compose.s3.yaml up --build`. The gateway forgets its files when it stops.

For a real bucket, set the `VAULT_S3_*` settings in `.env`. The bucket must:

- belong to vaultd alone, because cleanup deletes every object named like a file id that has no record;
- have versioning off, or deleted files would stay as old versions;
- support conditional writes (`If-None-Match`), which keep stored content from being replaced.

vaultd checks the last two at startup and refuses to start otherwise. Its credentials need `s3:ListBucket`, `s3:GetBucketVersioning`, `s3:GetObject`, `s3:PutObject` and `s3:DeleteObject` on the bucket. Files on S3 are capped at 5 GiB, the most S3 takes in one request. Switching storage moves no files, so switch once the existing shares have expired, at most seven days after the last upload.

While the bucket does not answer, `/healthz` answers 503, and new uploads and downloads are refused within 10 seconds with "The server cannot reach its storage right now". No download is counted for that, and one already granted waits and goes on by itself. An upload that was running fails after a minute at most.

## Upgrade

Read the [changelog](../CHANGELOG.md) and make a backup first, unless you are here to [restore](#restore) one. Files, links and accounts stay, as long as you upgrade in the same directory. With the published images:

```bash
curl -fsSL -o compose.yaml https://github.com/sHyanorn/vault-share/releases/latest/download/compose.image.yaml &&
docker compose up -d
```

With a clone, `git pull && docker compose up --build -d`. A clone that stands on a release's tag gets the new one with `git fetch --tags && git checkout <tag>` in place of `git pull`.

**From a clone to the images.** Run the two commands for the images in the clone's directory; `.env` stays in use. Compose names the volumes after the directory: in one with another name the server starts with empty volumes, so old links say "no longer available" while `/healthz` answers 200. The data is still in the old volumes, and the old directory finds it.

## A Caddyfile of your own

The Caddy image holds this repository's Caddyfile, and `compose.image.yaml` mounts no other, so changes you made in a clone's Caddyfile stop working with the images. To keep them, name the file in a `compose.override.yaml` beside `compose.yaml`, which Compose reads by itself and an upgrade leaves alone:

```yaml
services:
  caddy:
    volumes:
      - ./Caddyfile:/etc/caddy/Caddyfile:ro
```

`docker compose cp caddy:/etc/caddy/Caddyfile .` copies the image's file as a start.

Caddy signs certificates itself for `localhost` and for names under `.internal`, `.local` and `.home.arpa`. Any other name gets one from Let's Encrypt, which gives none for a private name such as `share.lan`: that needs a line `tls internal` above `reverse_proxy` in a Caddyfile of your own.

## Upgrading from v1.0.1

[CHANGELOG.md](../CHANGELOG.md) has the steps in order, and what changes without a setting, in its section 1.1.0.

## Upgrading from commit 96159bb or earlier

Every release is newer than this commit. A deployment built from main before 10 November 2026 (commit `96159bb` or earlier) meets these changes too:

- **A missing database stops the start.** vaultd used to create `vault.db` whenever it was missing, and cleanup then deleted the stored files it had no record of. It now refuses to start when the database is missing and the storage is not empty. Restore `vault.db`, or empty the `blobs` directory or the bucket to start over. An upgrade in place keeps its database and is not affected.
- **`/healthz` can answer 503.** It now checks the database, the storage and the free space on the data volume, 128 MiB at least, where it used to answer 200 always. A monitor or load balancer that probes it will report an instance that is short of disk or has lost its storage.
- **A missing `account.key` stops the start.** vaultd used to create a new one whenever it was missing. It now refuses to start when the key is missing and the database holds accounts, because a new key breaks their authenticator codes and signs every browser out. Restore the key, or see the [operations manual](#startup-refusals) to replace it on purpose.
- **Leftover content goes later.** Stored content without a record is deleted from an hour after the start, at most 100 objects an hour, instead of at startup.

## Going back to an older version

Going back in place, with the old version in the same directory, keeps the links; restoring the backup keeps its accounts and ends every link. Restore before you go back, since a restore needs v1.2.1 or later. With the images, in the same directory:

```bash
curl -fsSL -o compose.yaml https://github.com/sHyanorn/vault-share/releases/download/v1.2.1/compose.image.yaml &&
docker compose up -d
```

In a clone, `git fetch --tags && git checkout v1.2.1 && docker compose up --build -d`.

v1.2.1, v1.2.0, v1.1.0, v1.0.1 and v1.0.0 start on the database of this version. v1.0.1 and v1.0.0 know neither `VAULT_UPLOADS=accounts` nor invitations, so anyone who reaches the server can upload. What is uploaded there belongs to no account unless it is in My files, so a later `vaultd remove` leaves it until it expires.

## Releases

Run by hand on GitHub's Actions page on main, the release workflow makes the tag of CHANGELOG.md's newest section and starts itself on the tag. That run pushes the images and leaves a draft release, with that section and the images' digests as its notes, which you publish by hand; a tag pushed from a clone does the same (D043). If the run on the tag fails, re-run its failed jobs: they keep the images it built, where a new run builds others, which stop at the images already on GHCR. If it pushed no image, a new run started by hand on the tag also works. Run by hand on a branch other than main, the workflow builds and checks the same and publishes nothing.

The first tag that publishes images creates the GHCR packages `vault-share` and `vault-share-caddy` as private; make both public in their package settings before publishing its draft release.

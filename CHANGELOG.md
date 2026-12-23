# Changelog

Changes a user or an operator of vault-share sees, by release. Each line names its commits, and the decisions (D) in docs/DECISIONS.md and findings (F) in docs/security/FINDINGS.md behind it.

## [1.3.0] - 2026-12-23

An operator can look up and end one link that somebody reports, and on a server where only the operator lets accounts in, each account has an upload budget of its own, so an office no longer shares one. While S3 is out of reach no download is lost, and a link that a mail program ended with a full stop or a bracket opens. The share format and the stored schema are unchanged, and links shared with earlier versions keep working. The two new commands and two new error codes of the API make this a minor version.

### Upgrading from v1.2.1

**After a restore that failed, do not run these commands:** `docker compose up` would bring burned and deleted links back. Follow "After a restore that failed" in section 1.2.1 of CHANGELOG.md, which gets the new version without starting it.

In every other case, in the same directory, with the published images:

```bash
# not after a restore that failed: see above
curl -fsSL -o compose.yaml https://github.com/sHyanorn/vault-share/releases/latest/download/compose.image.yaml &&
docker compose up -d
```

With a clone, `git pull && docker compose up --build -d`. Files, links, accounts and sessions stay, and no setting changes. An upload that is running fails and must be sent again. From v1.2.0 the steps are the same; read the section 1.2.1 too, which names accounts to remove again.

What behaves differently:

- With `VAULT_UPLOADS=accounts` and `VAULT_SIGNUP=closed`, each account may now upload 4 GiB a day, or one file of the largest size, where all behind one address shared that much. `VAULT_MAX_TOTAL_BYTES` is then what bounds an office, so check that it suits the disk. If sign-ups were open before, look at `vaultd accounts` and remove whom you do not know.
- Every way to delete ends the downloads already granted, a running one within a minute: a sender's delete, "Delete account", `vaultd remove` and `vaultd delete`. A running download used to go on to its end, and one granted before an account was removed for up to 3 hours and 5 minutes.
- A script that reads the API's error codes meets `account_budget` (429) and `storage_unavailable` (503, where a storage that failed gave a 500 `internal`).

**Going back.** v1.2.1 and v1.2.0 run on the same database, and docs/OPERATIONS.md, "Going back to an older version", has the commands. All accounts behind one address then share one budget again.

### Senders and recipients

- Where only accounts upload and sign-ups are closed, each account has its own daily upload budget, from whatever address, and the page says "Your account has used up its uploads for now" when that is spent. Before, one colleague's video stopped the whole office until the next day (43cf44f, 4687f89; D053).
- While the server cannot reach its S3 storage, uploads and downloads are refused within 10 seconds and the page says so. A download is no longer counted for it: a one-download link used to be gone although nobody had got the file (d2448f1; D054).
- A link opens when punctuation, a closing bracket or a quotation mark stuck to its end, and so do delete and invitation links. Such a link was called incomplete (5a06470; D055).
- Deleting a file, or the account that keeps it, ends downloads of it that are running, within a minute (fdcf434, 5570f2a; D052).

### Operators

- `vaultd show` tells of one link whether it still opens and if not why, when it was made and ends, its size, its downloads and its account. `vaultd delete` ends one link and every download already granted. Both ask for the link, so that its key stays out of the shell's history, and print it without the key. docs/OPERATIONS.md, "A report about a link", says what you can and cannot see and what to answer (fdcf434; D052).
- The audit log records when a download was confirmed and when a link was used up, and, where uploads need an account, which account made a file. It keeps that for 30 days, also when the file is gone. Of links from before the upgrade `show` knows less (fdcf434; D052).
- docs/OPERATIONS.md has a backup for Compose while vaultd runs, which writes the archive that the restore takes (9db6be0).
- Each release carries compose.s3.yaml, which puts the published images on a throwaway S3 gateway to try (ba58556).
- docs/SPEC.md names the requests, JSON fields and errors that a client needs, and CI runs a client written from it (2b426d0).

### Client manifest

The release carries a new client-manifest.json and its attestation, as described in docs/VERIFYING.md. The client's files have changed since v1.1.0.

### Remaining

As in 1.1.0.

## [1.2.1] - 2026-12-23

An account can be ended and a backup restored whatever the number of files. Under Compose, which runs the image read-only, both failed from about 40 files on. The web client, the API, the share format and the stored schema are unchanged.

### What failed

SQLite moves the journal of a large change, or a long sort, to a temporary file, and under Compose it found no directory for one. The command then said `disk I/O error (6410)`.

| What | Fails from | Since |
|---|---|---|
| "Delete account" in the web page, with "Something went wrong. Try again." | about 40 files in the account | v1.0.0 |
| `vaultd remove NAME` | about 40 files in the account | v1.1.0 |
| `vaultd accounts` | about 64,000 sign-ins in the audit log | v1.1.0 |
| The restore of docs/OPERATIONS.md, at `expire-links` | about 40 links in the backup | v1.2.0 |

Nothing was left half done. An account that could not be ended stayed whole, with its sessions and its links. A restore had already replaced the data when it failed, and left vaultd stopped.

### Upgrading from v1.2.0

**After a restore that failed,** do not run `docker compose up`, which would bring burned links back. Get the new version without starting it: in a clone with `git pull && docker compose build`, and with the published images by this command alone, in the same directory:

```bash
curl -fsSL -o compose.yaml https://github.com/sHyanorn/vault-share/releases/latest/download/compose.image.yaml
```

Then run the whole restore block of docs/OPERATIONS.md again with the same backup.

**In every other case,** in the same directory, with the published images:

```bash
curl -fsSL -o compose.yaml https://github.com/sHyanorn/vault-share/releases/latest/download/compose.image.yaml &&
docker compose up -d
```

With a clone, `git pull && docker compose up --build -d`. Files, links, accounts and sessions stay, and no setting changes. From v1.1.0, read the section 1.2.0 too.

**Then remove again** every account whose `remove` failed: `docker compose exec vaultd /vaultd accounts` lists those that are still there. A user whose "Delete account" failed deletes the account again.

**If you cannot upgrade yet,** give the command a directory for the file. In v1.1.0 and v1.2.0:

```bash
docker compose exec -e SQLITE_TMPDIR=/data vaultd /vaultd remove NAME
```

This also ends the account of a user whose "Delete account" fails.

In the restore block of v1.2.0, the line with `expire-links &&` becomes:

```bash
docker compose run --rm -e SQLITE_TMPDIR=/data vaultd expire-links &&
```

**Going back.** v1.2.0 and v1.1.0 run on the same database, and docs/OPERATIONS.md, "Going back to an older version", has the commands.

### Security

- **F77.** An account with about 40 files or more could not be ended, neither by the operator nor by its owner, so a stranger's session and links went on. docs/security/FINDINGS.md has the details (7e8b6be).

### Operators

- SQLite keeps its temporary files in memory. Ending an account or the links of a restored database takes about 3 KiB of memory for each file, for one to three seconds: 44 MiB in all with 10,000 files, 295 MiB with 100,000 (7e8b6be; D051).
- A restore needs v1.2.1 or later. docs/OPERATIONS.md says what to do when a step fails after the old data is gone (8805e4f).

### Client manifest

The release carries a new client-manifest.json and its attestation, as described in docs/VERIFYING.md. The client's files are those of v1.1.0 and v1.2.0.

### Remaining

As in 1.1.0.

## [1.2.0] - 2026-12-23

A restore from a backup no longer brings burned links back when one of its steps fails, and a probe of the server by its address no longer reads as healthy while vaultd is down. The web client, the API, the share format and the stored schema are unchanged. The new command `vaultd expire-links` makes this a minor version.

### Upgrading from v1.1.0

In the same directory, with the published images:

```bash
curl -fsSL -o compose.yaml https://github.com/sHyanorn/vault-share/releases/latest/download/compose.image.yaml &&
docker compose up -d
```

With a clone, `git pull && docker compose up --build -d`. Files, links, accounts and sessions stay. A monitor or load balancer that probes the server by its address sees it as down from now on and must use the name. A Caddyfile of your own needs the new block at its end for the same effect.

**Going back.** Going back in place keeps the links; restoring the backup keeps its accounts and ends every link. v1.1.0 runs on the same database, and docs/OPERATIONS.md, "Going back to an older version", has the commands.

### Security

- **F76.** Under Compose the restore installed sqlite from Alpine's servers to expire the links. Where that failed, the next line started vaultd all the same, and a one-download link that had been used could be downloaded again, with nothing in the log. The commands now stop at the first step that fails and do not start vaultd. If you restored a backup under v1.1.0 and that step failed, docs/security/FINDINGS.md says how to end the links (4fadccf).

### Operators

- `vaultd expire-links` ends every link in a restored database and every download already granted, and says how many links that were. It needs no network and no second image, takes backups of earlier versions, and refuses those of later ones and a database that a vaultd runs on. `-h` after a command prints the commands. The restore in docs/OPERATIONS.md uses it, is the same on a new host and starts Caddy there too (4fadccf; D050).
- The restore for Compose checks that the image has `expire-links` and that the backup is whole and holds `vault.db` before it empties the data directory. It used to empty it first, so a missing or cut backup cost the data that was there (D050).
- A request for a host other than the server's name, such as its address, gets an empty 421 from Caddy on both ports. It got an empty 200 over HTTPS, also while vaultd was down, and over HTTP a redirect there (1044a04; D033).
- The README puts a server up from the published images, with no clone and no build. docs/OPERATIONS.md has the way from a clone to the images, which keeps the data only in the same directory, and says how to keep a Caddyfile of your own beside them (4c7836e).

### Client manifest

The release carries a new client-manifest.json and its attestation, as described in docs/VERIFYING.md. The client's files are those of v1.1.0.

### Remaining

As in 1.1.0.

## [1.1.0] - 2026-12-23

A download that the network cuts off goes on where it stopped, several files or a folder go as one zip, and an operator can limit uploads to the accounts invited. The share format and every byte the crypto code produces are unchanged, and links shared with v1.0.1 keep working. An upgrade needs no change of settings, but it closes nothing by itself: anyone who reaches the server can upload until you set `VAULT_UPLOADS=accounts`.

CHANGELOG.md listed a part of these changes as 1.1.0 of 2026-12-19. That version was never tagged or released, so a build of main from before this section is upgraded like v1.0.1.

### Upgrading from v1.0.1

1. **Choose a quiet moment and back up**, with vaultd stopped or running, as docs/OPERATIONS.md describes. v1.0.1 cuts off the transfers still running 10 seconds after it is told to stop, and a link whose last download is cut off is gone.
2. **Carry your own changes over.** A Caddyfile of your own needs `read_body_idle 70s` in its `timeouts` and the new filter of `log default`; a log with an output of its own needs the same filter (F75, under Security). A compose.yaml of your own must pass `VAULT_UPLOADS` to vaultd.
3. **Upgrade** in the same directory, since Compose names the volumes after it: `git pull && docker compose up --build -d`. A clone that stands on a release's tag runs `git fetch --tags` and checks out the new tag in place of `git pull`. docs/OPERATIONS.md, "Upgrade", has the way from a clone to the published images.
4. **The database needs nothing from you.** At its first start vaultd adds a column, an index and a table. Files, links, accounts and sessions stay.
5. **Look at the log:** `docker compose logs vaultd` shows `listening` once vaultd is up. The warning `the quota is larger than the disk can hold` asks you to lower `VAULT_MAX_TOTAL_BYTES` or to add space.
6. **Decide who may upload.** To keep strangers out, set `VAULT_UPLOADS=accounts` and `VAULT_SIGNUP=closed` in `.env` and run `docker compose up -d`. If you have no account yet, `docker compose exec vaultd /vaultd invite` prints a link that makes one. Accounts that strangers made before stay: `vaultd accounts` lists them, and `vaultd remove` ends one. Downloads never need an account.

**Going back.** Going back in place keeps the links; restoring the backup keeps its accounts and ends every link. v1.0.1 and v1.0.0 start on the upgraded database, but know neither `VAULT_UPLOADS=accounts` nor invitations, so anyone who reaches the server can upload again. docs/OPERATIONS.md, "Going back to an older version", says what becomes of such files.

### What changes without a setting

- **Time limits.** A transfer is cut off once a minute passes without a whole 64 KiB record moving, or once it has run 3 hours, enough for 1 GiB at 1 Mbit/s. v1.0.1 set a deadline by the file's size, which needed an average of 512 KiB/s. With `VAULT_MAX_FILE_BYTES` above about 5.2 GiB on local storage, the largest files must now be faster than before: the 3 hours are fixed. S3, capped at 5 GiB, is not affected (8758bd7; D014).
- **Transfers at once.** One client, an IPv4 address or an IPv6 /64, may have 20 uploads and 75 downloads in progress. One more answers 429 `rate_limited` with `Retry-After: 60`. Both numbers are fixed in the code (75e92ec, bd23005; D014).
- **Files stay until a download is confirmed.** A download token is valid for 3 hours and 5 minutes, up from 5 minutes, and is spent when the page confirms that the whole file arrived, where v1.0.1 spent it before the first byte. A script of your own, or a page opened before the upgrade, never confirms, so a link's last download leaves the file, and its part of the quota, until the token expires. A script confirms with `DELETE /api/v1/files/{id}/content?token=`. Until a token is spent or expires it fetches the ciphertext again, so ciphertext can go out for up to 6 hours and 5 minutes after the token was issued (a14e7ad, 2b47797, 03744ca; D014).
- **A full disk.** Uploads leave 144 MiB of the disk free, 16 more than the health check asks for. An upload that does not fit gets 503 `capacity` before it starts, where it failed at its end with a 500 (0b2d9b8, 05f7b9f, c3b2646, 4f2312b; D046).
- **One vaultd per data directory.** A second one refuses to start, where both ran and each could delete what the other was receiving. On a filesystem without locks vaultd logs a warning and starts (80c9ac9; D048).
- **Arguments.** vaultd has three commands, `invite`, `accounts` and `remove`. Any other argument is an error, where v1.0.1 ignored it (02fa02e; D049).

### Security

F60 to F73 were settled in 1.0.0 and 1.0.1. Two findings are new, both Low and both fixed; docs/security/FINDINGS.md has the details.

- **F75.** Some mail programs send the # of a link on as `%23`, which puts the link's key into the path. While vaultd was down, Caddy wrote that path to its error log, and whoever read `docker compose logs caddy` could open the share once vaultd was back. The Caddyfile now cuts a logged URI at its first escaped character and leaves out the Referer. Logs of v1.0.1 that you keep can hold such links (ff9cc3b).
- **F74.** A client that sent its upload slowly, and again after each cut, kept a pending share and its charge against the storage quota until the share expired, up to seven days. The charge counts against the 4 GiB a client may store a day. An upload that starts an hour or more after its share was created now gets 404; the web client uploads right after the create and is not affected (6c3d8e1; D021).

### Web client

- A download that the network cuts off goes on from the first byte it lacks. The page says "Waiting for the connection" and keeps trying until the server refuses the token, also when a minute passes without a byte and the network reported no error (3d2ad13, ee815ff, 7538217; D014, D044).
- A tab closed halfway no longer loses a one-download link. The browser keeps the download token and the encrypted metadata until the file has arrived or the token expires, so the same browser opens the link again, says "Download not finished" and downloads from the start. The key is never stored, and any other browser gets a 404 as before. The browser asks before a tab with an upload or a download under way is closed (3b095d1; D045).
- The upload page takes several files, from the picker or a drop. Two or more go up as one zip, packed in the browser without compression and named after the first file, as in "report.pdf and 2 more.zip". A name already taken, in any letter case, gets " (2)" before its extension. The recipient's page is unchanged (cb2e9f7; D041).
- A folder, dropped or chosen with "Choose a folder", goes up as one zip named after it, with the paths inside it kept and empty folders left out. The page shows how many files it took: the browser skips symbolic links, and unreadable folders in a chosen folder (c15a230, 71ca779; D041).
- In a zip each entry keeps its file's modification time, and one dated before 1980 is dated to 1 January 1980. More than 65,535 files are refused (cb2e9f7, c15a230; D041).
- Chromium streams the encrypted upload over HTTP/2, so its memory no longer grows with the file, and shows no separate Encrypting step. Firefox, Safari and a connection over HTTP/1.1 send a Blob as before (0b5633f, 1abd8f4; D015).
- Safari, and Chromium-based browsers without the save dialog, write a download to disk as it is decrypted, through a service worker, where they collected the whole file in a Blob first. Firefox, browsers without Web Locks, and a browser where the worker cannot start save a Blob as before (aa4b9f1, 76370eb, 262daf7; D015).
- When a download written this way fails or is cancelled, the page says that the browser may have kept an incomplete part of the file in the downloads folder and asks to delete it. WebKit keeps the part verified before the failure, under the file's own name in WebKitGTK; Chromium deletes it (aa4b9f1, 76370eb; D015).
- The upload page shows the server's file limit and refuses a larger file when it is chosen, where it refused it after "Create link", without the limit (05f7b9f, 7538217; D044).
- Messages name the cause. An upload cut off by a limit says which one, and a file that was moved, changed or deleted after it was chosen says that it could not be read. "Too many uploads" and "Too many attempts" say how long to wait. A recipient is told a full disk, too many requests and an error of the server apart (e669800, 7538217, e4d2ab9, 83da4c1; D044).
- The link of an invitation opens a page that makes the account, or says that the invitation is used up, expired or unknown to the server (16f393a; D049).
- With sign-ups closed the sign-in page offers no account. Where uploads need an account, the upload page asks a visitor to sign in, and a session that ends after a file was chosen keeps the choice (159928c, f70f2b3; D047).

### Server

- `GET /api/v1/files/{id}/content` with `Range: bytes=N-` resumes a transfer with a 206; any other range answers 416 `invalid_range`. A new request with the token ends the transfer still running and takes over. S3 is asked for the bytes from N on (2b47797, f531cb7, bbae27a, a704e82; D014).
- An upload that is cut off answers 400 with `stalled`, `time_limit` or `expired`, the last when its share expired meanwhile. Through Caddy a stalled upload used to get an empty 502, since Caddy cuts off a silent body after a minute by default (8758bd7, 5f2f133; D014, D044).
- An upload that did not arrive whole no longer costs its whole size of the daily budget. Deleting its record, which the web client does at once, gives back the bytes that never came, less for each minute since the create and nothing after an hour. A second upload to the same record is charged for what the first one brought (0bb270e; D021).
- What an upload had written when vaultd stopped is deleted at the next start (42fd21a, 7d97c54; D046).
- An invitation makes one account, once, also while sign-ups are closed. Each has a sign-up budget of its own in place of its address's (87a1ec2; D049).
- Where uploads need an account, an account's end takes every file it made, and an upload that is still running is refused at its end (28c403d; D049).
- Both answers of `GET /api/v1/session` carry `max_file_bytes`, `uploads` and `signup`, and the 429 for the daily budget carries `Retry-After` (05f7b9f, f70f2b3, 159928c; D044, D047).
- vaultd answers 404 under `/dl/`, where the service worker answers downloads, instead of serving the web client's page (aa4b9f1; D015).

### Operators

- `VAULT_UPLOADS=accounts` lets only signed-in users upload. The default is `open`. The README's steps for a server and `.env.example` set it, with sign-ups closed and an invitation for the operator (f70f2b3, c9cac5b; D047, D049).
- `vaultd invite` prints a link that makes one account within 72 hours, `vaultd accounts` lists the accounts and the open invitations, and `vaultd remove` ends an account with its files or takes an invitation back (02fa02e, 75f76a1, 7ef0007; D049).
- Each release publishes the vaultd and Caddy images for amd64 and arm64 on GHCR, attested by the release workflow, and attaches a `compose.image.yaml` that runs them by digest without a clone (3bd69fc; D042).
- vaultd logs a warning at the start when the quota is larger than the disk can hold, and names the limit when it refuses an upload: the quota with its use, or the disk with its room. docs/OPERATIONS.md explains each message. With S3 only the quota is checked (0b2d9b8; D046).
- A restore now ends, before vaultd starts, with one sqlite3 command that expires every share and deletes the download tokens. Without it the restored database serves shares burned or deleted since the backup. With it, every link shared before the restore stops working. Under Compose the restore pulls alpine:3.25 by digest and installs sqlite in it, so it needs network access (868409f, 43fa123).
- The README has a section on putting vault-share on a server, from the domain to an upgrade (daeae0c).
- Go 1.27.5, for GO-2026-7037, GO-2026-7038, GO-2026-7039, GO-2026-7049, GO-2026-7051 and GO-2026-7052, which govulncheck reports as reachable, and Vite 8.4.4, for GHSA-p4f5-76q4-ffq7 (4e4f647; D008).
- The client packs zips with client-zip 2.6.0, its one new dependency. It builds with Node 22.23.5 and hash-wasm 4.13.0; the server uses golang.org/x/crypto 0.59.0 and aws-sdk-go-v2 1.48.0, compose.s3.yaml runs Versity S3 Gateway 1.12.0, and crosscheck uses cryptography 51.0.1 (cb2e9f7, dc84041, 65bc8f6, cb6ace1, 966fbdc).

### Client manifest

The release carries a new client-manifest.json and its attestation, as described in docs/VERIFYING.md. The client's files changed, and `sw.js`, the service worker of downloads, is new, so a deployment of v1.0.1 does not match it (aa4b9f1; D015, D038).

### Remaining

A streamed upload that fails after its first byte is reported as failed, with no second try (D015). After a button in the sign-out message is pressed and the message is replaced, no element has keyboard focus. The browser tests of the session states run in Chromium only. Findings F52 to F55 stay open and F22, F40 and F64 are accepted; see docs/security/FINDINGS.md.

## [1.0.1] - 2026-11-22

Fixes in the web client. The API, the share format and the stored schema are unchanged, and so is every byte the crypto code produces.

### Web client

- A sign-out that the server did not confirm is no longer shown as finished. The page keeps it pending, sends it again at every page load and says so until the server confirms it (e3c3b39; F71).
- A session check that fails at page load is no longer shown as a sign-out. The page says that the session could not be checked and offers to check again or to sign out (5c7a6d9; F72).
- A stored account key that the session does not open now starts a sign-out instead of only being dropped (bcf0295; F73).
- Only a 204 confirms a sign-out, and the buttons in the notices have more contrast (20d6577, 172fcb1).

### Server

No change to the API or the stored data. Two error messages read differently, one for a key file of the wrong length and one in webcheck, and the user queries no longer read an unused column (9f7378e, f1392fa).

### Client manifest

The release carries a new client-manifest.json and its attestation, as described in docs/VERIFYING.md. The client's files changed, so a deployment of v1.0.0 does not match it.

### Remaining

After a button in the sign-out message is pressed and the message is replaced, no element has keyboard focus. The browser tests of the session states run in Chromium only. Findings F52 to F55 stay open and F22, F40 and F64 are accepted; see docs/security/FINDINGS.md.

## [1.0.0] - 2026-11-14

First release.

[1.2.1]: https://github.com/sHyanorn/vault-share/compare/v1.2.0...v1.2.1
[1.2.0]: https://github.com/sHyanorn/vault-share/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/sHyanorn/vault-share/compare/v1.0.1...v1.1.0
[1.0.1]: https://github.com/sHyanorn/vault-share/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/sHyanorn/vault-share/releases/tag/v1.0.0

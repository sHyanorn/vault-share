# Changelog

Changes a user or an operator of vault-share sees, by release. Each line names its commits, and the decisions (D) in docs/DECISIONS.md and findings (F) in docs/security/FINDINGS.md behind it.

## [Unreleased]

- Dependency updates: the client builds with Node 22.23.5 and hash-wasm 4.13.0, the server uses golang.org/x/crypto 0.59.0 and aws-sdk-go-v2 1.48.0, and crosscheck uses cryptography 51.0.1 (dc84041, 65bc8f6, cb6ace1, 966fbdc).
- Each release publishes the vaultd and Caddy images for amd64 and arm64 on GHCR, attested by the release workflow, and attaches a `compose.image.yaml` that runs them by digest without a clone (3bd69fc; D042).

### Web client

- The link of an invitation opens a page that makes the account, or says that the invitation is used up, expired or unknown to the server (98a72ac; D049).
- A tab closed halfway no longer loses a one-download link. The browser keeps the download token and the encrypted metadata until the file has arrived or the token expires, 3 hours and 5 minutes at most, so the same browser opens the link again, says "Download not finished" and downloads from the start. The key is never stored, and any other browser gets a 404 as before. The browser asks before a tab with an upload or a download under way is closed (3b095d1; D045).
- A folder, dropped or chosen with "Choose a folder", goes up as one zip named after it, with the paths inside it kept and empty folders left out. The page shows how many files it took: the browser skips symbolic links, and unreadable folders in a chosen folder. A file dated before 1980 is dated to 1 January 1980 in a zip (c15a230, 71ca779; D041).
- The upload page shows the server's file limit and refuses a larger file when it is chosen. It used to refuse it after "Create link", without the limit (05f7b9f, 7538217; D044).
- A file that was moved, changed or deleted after it was chosen says that it could not be read, where the page blamed the connection. "Too many uploads" and "Too many attempts" say how long to wait, and "The service is full" says what may help (7538217, e4d2ab9; D044).
- A download whose connection dropped says "Waiting for the connection" and that it goes on by itself, where it stood at its percentage. After a minute without a byte it asks the server again, also when the network reported no error (7538217; D044).
- A recipient is told a full disk, too many requests with the wait, and an error of the server apart, where the page blamed the connection or the decryption. A download the browser saves by itself names a cancel and a full disk together, since the browser does not say which it was (83da4c1; D044).
- A failed upload deletes its record at once, and again before the next try (0bb270e; D021).
- With sign-ups closed the sign-in page no longer offers an account, and the sign-up address says that the server is not taking new accounts (159928c; D047).
- Where uploads need an account, the upload page asks a visitor to sign in, and a session that ends after a file was chosen keeps the choice (f70f2b3; D047).
- Safari, and Chromium-based browsers without the save dialog, hand a download to the browser through a service worker as it is decrypted, where they used to collect the whole file in a Blob first. A record that fails to decrypt fails the download in the browser's list of downloads, and so does closing the page. Firefox, browsers without Web Locks, and a browser where the worker cannot start save a Blob as before (aa4b9f1, 76370eb, 262daf7; D015).
- A download cancelled in the browser's list of downloads stops the page, which says so (aa4b9f1; D015).
- A download whose service worker the browser stops says the connection was interrupted, where the page used to wait for good. WebKit stops the worker when a download is cancelled while a record is on its way to it, and loads every page that shared the worker's process again (7c68aee, 56d1779; D015).
- When a download handed over this way fails or is cancelled, the page says that the browser may have kept an incomplete part of the file in the downloads folder and asks to delete it. WebKit keeps the part verified before the failure, under the file's own name in WebKitGTK, where earlier versions left nothing; Chromium deletes it (aa4b9f1, 76370eb; D015).
- A download that starts while another runs in the same browser uses the service worker already there and does not ask the server for a newer one. One that finds a newer worker waiting for a download in progress waits too, and its button says so; Chromium replaces the older worker after at most 5 minutes, and a download whose worker is replaced fails as interrupted (76370eb, 4bed403; D015).
- The page confirms a download to the server once its last record has decrypted, so the token is spent only when the recipient holds the whole file. The confirmation is delivered even if the page closes right after the download (a14e7ad, e5d6457, 4783e98; D014).

### Server

- An invitation makes one account, once, also while sign-ups are closed. Each has a sign-up budget of its own in place of its address's (ed59329; D049).
- An account's end takes every file it made where uploads need an account. One that could not be saved to My files used to stay until it expired. An upload that is still running is refused at its end (f6e250b; D049).
- An upload that did not arrive whole no longer costs its whole size of the daily budget. Deleting its record gives back the bytes that never came, less for each minute since the create and nothing after an hour. A second upload to the same record is charged for what the first one brought (0bb270e; D021).
- A create the disk cannot hold answers 503 `capacity` at once, where the upload failed at its end with a 500. Uploads leave 144 MiB of the disk free, 16 more than the health check asks for, so they no longer stop the database, the downloads or the health check. What an upload had written when vaultd stopped is deleted at the next start (0b2d9b8, 05f7b9f, 42fd21a, c3b2646, 7d97c54, 4f2312b; D046, D044).
- A second vaultd over the same data directory refuses to start. Before, both ran, and each could delete what the other was receiving. On a filesystem without locks vaultd logs a warning and starts (80c9ac9; D048).
- Both answers of `GET /api/v1/session` carry `max_file_bytes`, `uploads` and `signup`, and the 429 for the daily budget carries `Retry-After` (05f7b9f, f70f2b3, 159928c; D044, D047).
- vaultd answers 404 under `/dl/`, where the service worker answers downloads, instead of serving the web client's page, so a retry from the browser's list of downloads saves no page as the file (aa4b9f1; D015).
- A download token is spent when the recipient's browser confirms with `DELETE /api/v1/files/{id}/content?token=` that the file arrived whole, or when it expires, instead of once a transfer has sent the content, so a one-download link survives a cut at any point of the download. Until then the token fetches the ciphertext again, within the 6 hours 5 minutes after its issue that 1.1.0 already allowed. A client of 1.1.0 or before never confirms, and its file stays until the token expires, 3 hours and 5 minutes after it was issued (a14e7ad, 03744ca; D014).
- A download resumed from byte N reads the content from that byte. It used to read the first N bytes and drop them while the transfer's deadline ran, so on a slow S3 service a large file could not be resumed at all. S3 is now asked for `Range: bytes=N-`, and the disk store seeks (a704e82; D014).
- The 429 for too many uploads or downloads in progress carries `Retry-After: 60`, the longest a transfer that moves nothing keeps its place, as the 429 of the request budgets carries one (bd23005; D014).
- An upload that starts an hour or more after its share was created gets 404, as the share would have been purged by then. A client that sent the content again at once after each cut could keep a share pending, and its charge against the storage quota, until the share expired, up to seven days (6c3d8e1; D021).

### Operators

- `vaultd invite` prints a link that makes one account, `vaultd accounts` lists the accounts and the open invitations, and `vaultd remove` ends an account with its files or takes an invitation back. Any other argument is an error, where vaultd used to ignore it (ab6bf90, 5130ea1, d1032b2; D049).
- A link whose # arrived as `%23` no longer leaves its key in Caddy's error log while vaultd is down. A Caddyfile of your own, or a log with an output of its own, needs the filter of `log default` (ab30545; F75).
- docs/OPERATIONS.md says what an account's files leave behind for a while after `vaultd remove`, and what a return to an older version means (d505633).
- The README's steps and `.env.example` start with sign-ups closed and an invitation for the operator (9d14e3c; D049).
- The README has a section on putting vault-share on a server, from the domain to an upgrade, and CI runs its commands (daeae0c).
- `VAULT_UPLOADS=accounts` lets only signed-in users upload; downloads still need no account. The default, `open`, changes nothing. Together with `VAULT_SIGNUP=closed` it keeps strangers from filling the disk (f70f2b3; D047).
- vaultd logs a warning at the start when the quota is larger than the disk can hold, and names the limit when it refuses an upload: the quota with its use, or the disk with its room. docs/OPERATIONS.md explains each message. With S3 only the quota is checked (0b2d9b8; D046).
- A stalled upload is told so through Caddy too. Caddy 2.11 cut it off after the same minute as vaultd and answered an empty 502. A Caddyfile of your own needs `read_body_idle 70s` in its `timeouts` (5f2f133; D044).
- The database gets three small migrations at the first start: a column, an index and a table. Files, links and accounts stay.

### Client manifest

The client has a new file, `sw.js`, the service worker of downloads. The manifest lists it and webcheck compares it like the others (aa4b9f1; D015, D038).

## [1.1.0] - 2026-12-19

Downloads that the network cuts off resume, Chromium streams uploads, several files go as one zip, and a slow transfer is cut off only when it stalls or runs 3 hours. Breaking changes: none at the default size limit. With VAULT_MAX_FILE_BYTES above about 5.2 GiB on local storage, the largest files must now average more than 512 KiB/s, since no transfer runs past 3 hours; S3, capped at 5 GiB, is not affected. The configuration, the stored schema, the share format and every byte the crypto code produces are unchanged, and links shared with v1.0.1 keep working.

### Web client

- A download that the network cuts off resumes with the same token from the first byte it lacks, and keeps trying until the server refuses the token: after a network error, a 429 or a 5xx it waits a second, then twice as long after each attempt that brought no byte, up to 30 seconds (3d2ad13, ee815ff; D014).
- Chromium streams the encrypted upload over HTTP/2, so its memory no longer grows with the file. Firefox, Safari and a stream refused over HTTP/1.1 send a Blob as before (0b5633f, 1abd8f4; D015).
- A streamed upload shows Uploading without a separate Encrypting step, since it encrypts as it sends (0b5633f; D015).
- The upload page takes several files, from the picker or a drop. Two or more go up as one zip, packed in the browser without compression and named after the first file, as in "report.pdf and 2 more.zip". The recipient's page is unchanged (cb2e9f7; D041).
- In the zip, a name already taken, in any letter case, gets " (2)", " (3)" before its extension, and each entry keeps its file's modification time. More than 65,535 files are refused with "Choose at most 65,535 files." (cb2e9f7; D041).
- An upload cut off by a server limit says which one: less than 64 KiB in a minute, 3 hours in all, or the share's expiry. It used to say only "Something went wrong" (e669800).
- The client is built with Vite 8.4.4, for GHSA-p4f5-76q4-ffq7, and packs zips with client-zip 2.6.0, its one new dependency (4e4f647, cb2e9f7).

### Server

- A download token is spent once a transfer has sent the content, instead of before the first byte, so a one-download link cut off by the network resumes instead of being lost, unless the cut comes while about the last 4 MiB or more are in flight (see Remaining). Until then `GET /api/v1/files/{id}/content` with `Range: bytes=N-` resumes the transfer with a 206, any other range answers 416 `invalid_range`, and a new request with the token ends the transfer still running and takes over (2b47797, f531cb7, bbae27a; D014).
- A download token is valid for 5 minutes plus 3 hours, up from 5 minutes (2b47797, 8758bd7; D014).
- A transfer is cut off once a minute passes without a whole 64 KiB record moving, or once it has run 3 hours, enough for 1 GiB at 1 Mbit/s. It used to be cut off at a deadline from its size, which needed an average of 512 KiB/s. An upload also ends when its share expires, and an upload cut off answers 400 with `stalled`, `time_limit` or `expired` (8758bd7, 75e92ec; D014).
- One client, an IPv4 address or an IPv6 /64, may have 20 uploads and 75 downloads in progress. One more answers 429 `rate_limited`. Both numbers are fixed in the code (75e92ec; D014).
- Go 1.27.5, for GO-2026-7037, GO-2026-7038, GO-2026-7039, GO-2026-7049, GO-2026-7051 and GO-2026-7052, which govulncheck reports as reachable (4e4f647; D008).

### Operators

- No new setting and no schema change. An upgrade in place keeps the database, the stored files and every link shared.
- The 3-hour cap is fixed and does not follow VAULT_MAX_FILE_BYTES: a transfer of a file at the limit must finish within 3 hours, which for 5 GiB needs about 4 Mbit/s (8758bd7; D014).
- A restore now ends, before vaultd starts, with one sqlite3 command that expires every share and deletes the download tokens; docs/OPERATIONS.md gives it for a plain host and under Compose. Without it the restored database serves shares burned or deleted since the backup, and tokens granted before the backup fetch their files again. With it, every link shared before the restore stops working (868409f, 43fa123).
- Under Compose the restore pulls alpine:3.25 by digest and installs sqlite in it, so it needs network access (43fa123).
- Threat model: a client that moves 64 KiB a minute holds a connection for up to 3 hours. A download cut off and not resumed leaves the file in storage, and its token able to fetch the ciphertext, until the token expires, so ciphertext can go out for up to 6 hours 5 minutes after its token was issued (2b47797, 8758bd7, dbc6025; D014).

### Client manifest

The release carries a new client-manifest.json and its attestation, as described in docs/VERIFYING.md. The client's files changed, so a deployment of v1.0.1 does not match it.

### Remaining

A connection that breaks while about the last 4 MiB or more of a download are in flight spends its token although the recipient lacks the end of the file, so a one-download link to a file of 4 MiB or less is lost by any cut once its transfer has started (D014). A streamed upload that fails after its first byte is reported as failed, with no second try (D015). The 429 for too many transfers in progress carries no Retry-After header, unlike the 429 of the request budgets (75e92ec). After a button in the sign-out message is pressed and the message is replaced, no element has keyboard focus, and the browser tests of the session states run in Chromium only. Findings F52 to F55 stay open and F22, F40 and F64 are accepted; see docs/security/FINDINGS.md.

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

[1.1.0]: https://github.com/sHyanorn/vault-share/compare/v1.0.1...v1.1.0
[1.0.1]: https://github.com/sHyanorn/vault-share/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/sHyanorn/vault-share/releases/tag/v1.0.0

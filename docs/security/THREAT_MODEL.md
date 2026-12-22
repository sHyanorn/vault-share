# Threat Model

Method: STRIDE. It is revised with every feature change.

## 1. Assets

| Asset | Sensitivity |
|---|---|
| File plaintext and file names | Highest |
| Master key secret | Highest |
| Delete token | High |
| Ciphertext | Medium (unreadable without the key, but size and timing can be analyzed) |
| Audit log | Medium |
| Account password and account key (M7) | Highest: the key opens the entries, and through them every file an account keeps; neither reaches the server (D026) |
| Session token, device key and device cookie | High: a live session releases the device key that opens this browser's copy of the account key |
| TOTP secrets and recovery codes | High: each completes a sign-in whose password is known |
| Invitation token (D049) | High until it is used or expires: it makes an account, which may upload |
| Users table | Medium: Argon2id hashes of auth secrets and account keys sealed under passwords, guessable offline at Argon2id cost |

## 2. Trust Boundaries

1. Between the user's browser and the network
2. Between the network and the server
3. Between the server and storage
4. Frontend code delivery (the server serves JS to the browser)
5. Build and CI pipeline (GitHub Actions, npm and Go modules, container base images)
6. The browser's storage, which keeps the account key sealed between page loads (M7) and the token of a download that did not finish (D045)

## 3. Attackers

- A1 Network eavesdropper
- A2 Ordinary external attacker holding information other than the share link
- A3 Attacker who has obtained the database and storage
- A4 Attacker in full control of the server
- A5 Malicious uploader (abuses the service to spread malicious files or exhaust resources)
- A6 Account attacker (guesses or reuses passwords, phishes, or steals a session or a device; M7)

## 4. Threats and Mitigations

| Category | Threat | Mitigation | Status |
|---|---|---|---|
| S Spoofing | Someone without the link tries to download | authKey challenge signature | Done (M2) |
| T Tampering | Modifying or reordering ciphertext chunks | AES-GCM authentication, chunk index in the nonce, end marker | Done (M1, tests for tampering, truncation, reordering, duplication) |
| T Tampering | Compromised dependency, action or base image injects code at build time | Exact versions, commit SHAs and image digests; Dependabot; npm audit, govulncheck, gosec and Semgrep in CI | Done (M4) |
| R Repudiation | Uploader denies having uploaded | Audit log (hashed IPs) | Done (M4: keyed hashes, 30-day retention, D018) |
| I Information disclosure | Key leaks via Referer or logs | Key only in the URL fragment; Referrer-Policy: no-referrer; log filtering | Done (M4: no-referrer header, a test drives the whole flow and checks every log line; F65: a path is logged only up to its first escaped character, so a `#` sent on as `%23` leaves its key out; F68: Caddy's error log replaces the download token in a failed request's URI) |
| I Information disclosure | Probing file existence via 404 vs 403 responses | Always return 404 | Done (M2: every lookup, token and signature failure answers 404) |
| I Information disclosure | A3 reads the database and the storage, disk or S3 bucket | Ciphertext, token hashes and auth keys; nothing that decrypts | Covered by design (the auth keys pass the download check, so A3 can fetch ciphertext and spend download counts, F20; the audit key sits in the same data directory, so A3 can also invert IPv4 audit hashes, D018) |
| D Denial of service | Mass uploads exhaust disk space | Size limits, rate limiting, expiry cleanup, total storage quota; a create the disk cannot hold is refused, and 144 MiB stay free so that downloads go on (D046) | Done (M4, F17: quota with per-record overhead, per-client daily storage budget, D021) |
| D Denial of service | A stranger who finds the address of a private instance fills its quota | `VAULT_UPLOADS=accounts` with `VAULT_SIGNUP=closed`: a create needs a session, whose cookie another site cannot use (D022, D047). The README's steps start this way, and accounts come from the operator's invitations, so there is no time in which a stranger can sign up (D049) | Done, off by default |
| D Denial of service | Metadata requests create server state | Challenges are stateless, see D014 | Done (M2) |
| D Denial of service | Failures from many addresses fill the audit log | Process-wide budget for failure events, 1,000,000-row cap (D018); failed sign-ins and second steps share it, so their flood hides other failures for its duration (F40) | Done (M4, F16) |
| S Spoofing | A client names itself in X-Forwarded-For behind a proxy that appends a header line | Only the last entry of the last line counts (D017) | Done (M4, F15) |
| S Spoofing | A page on another site makes its visitors' browsers create files, each visitor counting as a separate client, or drain their budget with reads | Requests marked cross-site or same-site refused for every method, cross-origin writes also judged by Origin (D022) | Done (M5, F18, F24) |
| S Spoofing | A page rebinds its own name to a directly reachable vaultd and acts as same-origin | The API answers only for the host of `VAULT_BASE_URL` (D022) | Done (M5, F25) |
| T Tampering | A link to the content URL spends a download | The URL carries a 256-bit token that only the downloading browser holds; it serves one transfer at a time and is spent when that browser confirms the download arrived whole, or expires (D014) | Covered by design |
| D Denial of service | Slow clients hold connections open | Header timeout of 10 s and idle timeout of 2 minutes at Caddy, on both ports, and at vaultd; a transfer that moves less than 64 KiB in a minute, or runs 3 hours, is cut off, and a client may have 20 uploads and 75 downloads in progress (D014) | Done (M5, F19, F23) |
| D Denial of service | Password brute forcing | Browser-side Argon2id plus server-side lockout after failed authentication | Done (M4: Argon2id 64 MiB bounds offline guessing; the lockout bounds signature forgery, a guess never reaches the server, see D019; M5: passwords need 8 characters, F21) |
| D Denial of service | Many uploads at once, or deletes during uploads, fill vaultd's memory or the disk beyond the quota | One upload at a time per file, and no delete or purge while it runs, so the bytes in flight stay within the quota; S3 uploads stream without buffering (D025) | Done (M6, F26, F33) |
| I Information disclosure | Burned, expired or deleted ciphertext stays in the bucket after a failed delete, a crash or under versioning | Deletes at once and reports errors; cleanup deletes content without a record; a versioned bucket is refused at startup | Done (M6, F27, F29, F31) |
| D Denial of service | The database is lost, replaced or restored without its storage, and cleanup deletes the stored content as orphaned | vaultd refuses a new database over stored content; the first sweep waits an hour and each deletes at most 100 objects | Done (F47, D032) |
| D Denial of service | `account.key` is lost or left out of a restore, and a new key locks two-factor accounts out of their authenticator codes | vaultd creates the key only while there are no accounts and refuses to start otherwise; the operations manual covers backup and restore | Done (F49, D034) |
| T Tampering | An S3-compatible service ignores If-None-Match and lets stored content be replaced | One upload at a time per file; a startup probe refuses such a service | Done (M6, F30) |
| D Denial of service | A stalled S3 service holds requests and stops the cleanup job | One-minute timeouts on responses and on each write; each cleanup run has a deadline | Done (M6, F28, F35) |
| D Denial of service | Made-up download tokens make vaultd send requests to S3 | The token is checked before the object is opened | Done (M6, F32) |
| T Tampering | A1 between vaultd and the S3 service reads or alters ciphertext | https except to this machine or a single-label host; the browser's authenticated encryption detects any change to the unsigned payload | Covered by design |
| S Spoofing | A6 guesses passwords online or replays leaked ones | Failures counted per client and username, per username for browsers that never signed in, per known browser, with attempts admitted before they are checked (D027, F39); a browser stays known only while the account's password and second factor stay as they were, and an account knows at most eight (D036, F57); Argon2id in the browser makes every guess cost 64 MiB; 15-character passwords; optional TOTP | Done (M7) |
| D Denial of service | Failed sign-ins lock the owner out | A browser that signed in before carries a signed device cookie and is counted on its own at both steps of a sign-in, and a signed-in session confirms changes under a count of its own, so a campaign locks only unknown browsers (OWASP device cookies, D027, D035); an attempt refused only because others are in flight is told to retry in seconds (F42) | Done (M7, F42, F56) |
| I Information disclosure | Probing which usernames exist | A username without an account gets a stable salt and fails after the same work with the same answer | Partly: sign-up still tells a taken name, at five tries an hour per client (D027) |
| S Spoofing | Session theft or fixation | `__Host-` cookie, HttpOnly, Secure, SameSite=Strict; a new token at every sign-in and privilege change; an hour idle, a day in all; sign-out and password changes end sessions server-side, a change in its own transaction and a sign-out even when the client hangs up (F46); the client shows a sign-out the server did not confirm as pending and sends it again at every page load, signs out a stored key that the session does not open in the same way, and does not show a session check that failed as a sign-out (D040); a password change also ends the standing of every known browser (D036) | Done (M7, D027, D040, F46, F57, F71, F72, F73) |
| S Spoofing | Another site uses or plants a session (CSRF, login CSRF) | The Fetch Metadata and Origin checks of D022 on every account request; SameSite=Strict | Done (M7, D028) |
| S Spoofing | A6 with the password guesses or replays a second-step code | One step either way, each step usable once, five tries per ticket; five failures lock the second step per client, per known browser and for all other browsers together (D035), with attempts counted before they are checked so codes sent at once get no more; failures after a right password are reported at the next sign-in, even when the client hangs up (F45); a password or TOTP change ends pending tickets (F43) | Done (M7, D029, F38, F43, F56) |
| E Elevation of privilege | A stolen session turns off the second factor, changes the password or deletes the account | Each asks for the password again, and for a code while TOTP is on, which is spent only by a change that happened (F59); five wrong passwords or five wrong codes lock the session's changes for 15 minutes, so a stolen session gets at most five codes every 15 minutes for the day it can last (D035) | Done (M7, D029, F56, F59) |
| I Information disclosure | A3 reads the users table and the files' entries | A guess at a password costs one Argon2id at the browser's parameters (64 MiB, 2 passes), checked against the sealed account key; the server's hash of the auth secret adds nothing to that cost and keeps the copy from holding a value that signs in (D027, F62); entries and names open only with the account key; TOTP secrets are sealed under a server key | Covered by design (the key sits in the data directory, so A3 with all of it can produce codes) |
| I Information disclosure | A copy of the browser's storage | It holds the account key only sealed under a device key that the server derives from the session token and releases while the session lasts; the marker of a sign-out that waits for the server holds no secret (D040) | Done (M7, D026, D040) |
| D Denial of service | Sign-ins and sign-ups exhaust CPU, memory or the database | Four server-side Argon2id hashes at once with a bounded wait; five sign-ups an hour and a sign-in budget per client; 10,000 accounts and ten sessions per account | Done (M7, D027) |
| R Repudiation | An owner denies an account change | Sign-ins, failures, TOTP changes, password changes and deletions are audited with the account id and hashed client; an id is never given to a second account (D037) | Done (M7, F60) |
| E Elevation of privilege | Path traversal to read arbitrary files | Strict file id validation; storage paths never built from user input; static files served through `os.Root`, which refuses symlinks and dot segments that leave the web dir, with no directory listing | Done (M2: ids must be 22 base64url characters before any path is built) |
| T Tampering | A4 serves a changed client to steal keys | Reproducible build; a manifest of the client's files and CSP for each release, attested by the release workflow; `webcheck` compares a deployment with it (D038) | Partly: finds a changed client after the fact, and only in the responses the checker receives |
| S Spoofing | A forged manifest passes a changed client off as a release | Verification against the release workflow's identity with `gh attestation verify --signer-workflow`; the build runs in a job that cannot sign (D038) | Implemented in the release workflow; first run at the v1.0.0 tag. Anyone who can push a tag can still have the workflow attest a changed client |
| S Spoofing | A changed image passes as a release image | The release workflow pushes, by digest, the image archives its build job checked against the client manifest, and attests each digest with its own identity; `gh attestation verify oci://` checks them (D042) | Implemented in the release workflow; not yet run at a tag. Anyone who can push a tag can still have the workflow publish and attest a changed image |
| I Information disclosure | The service worker that writes downloads to disk (D015) sees plaintext and stays in the browser between visits | It is registered for `/dl/` alone, so it controls no page; it receives the sanitized file name and each record as the download takes it, never a key, password or token, and answers each random download id once; the page asks the server for a newer worker at each download that starts while no other runs in the browser; the manifest lists `sw.js` and webcheck compares it (D038) | Done (D015) |
| I Information disclosure | The next person at a shared computer finishes a download that someone left halfway (D045) | Only the token, the encrypted metadata and the size are stored, and nothing in the browser's storage opens the file: that takes the link, from the browser's history or elsewhere, and the password if there is one. The token goes once the file has arrived and works for 3 hours and 5 minutes at most | Covered by design |
| E Elevation of privilege | XSS stealing the key from the page | Strict CSP, no inline scripts, React default escaping, no rendering of user HTML | Done (M4: CSP without unsafe-inline or unsafe-eval, D016) |

## 5. Residual Risks

- A4 can serve malicious frontend code to steal keys. This limitation is shared by most web-based encryption tools and must be stated in the README. A signed manifest and a reproducible build let anyone detect, afterwards, a changed client in what the server sends them, not prevent it, and a server can serve the released client to the checker and a changed one to chosen visitors (D038). With an account the reach grows: a captured account password opens every file the account keeps
- There is no password reset: a forgotten account password loses the account and its list; shared links keep working (D026)
- The server knows which files belong to which account and when they were shared; anonymous shares stay unlinked (D030). Where uploads need an account, that is every file (D049)
- An invitation is worth one account, which may upload within the budgets of D021 until the operator removes it; it opens no file and no other account (D049). Guessing one means guessing 128 random bits at 120 requests a minute per client. The database holds only SHA-256 hashes of the tokens, so a copy of it makes no account. Whoever reads the mail that carries the link can use it first: the person invited then reads that it is used up and is asked to tell the sender, and the operator finds the unknown name with `vaultd accounts` and removes it with its files. The page takes the token out of the address, and the request carries it in its body, so neither vaultd's nor Caddy's log, nor a referrer, has it. An opened link stays in the browser's history on disk, which no page can clear, as a share link does: whoever uses that browser next can take the invitation until it is used, expired or taken back. A used one is worth nothing
- Someone who keeps failing for a username locks it for 15 minutes for browsers that never signed in to it, at 20 attempts every 15 minutes; the owner's known browsers keep working (D027). Someone who knows the password and keeps failing the second step locks it the same way, at 5 attempts every 15 minutes; the owner's known browsers and signed-in sessions keep working and can change the password (D035)
- TOTP does not stop a phishing page that relays a code within its step
- A sign-out or a session check whose requests keep failing leaves the session to end by itself, an hour after its last use. The page says that the session may still be open and sends a pending sign-out again at every page load, but someone who shares the client's address can keep its request budget empty and hold a browser there for that time. Whoever can write the browser's storage can remove the marker that causes the repeat, or plant it or a stored key that the session does not open, and sign the browser out once (D040, F71, F72, F73)
- File size and upload time are visible to the server. The metadata is padded to whole KiB, so a file name's length shows only beyond about 900 bytes, and then to within 1 KiB (D012); files shared before the padding keep their unpadded metadata until they expire
- The server can tell whether a file has a password in two cases. An entry kept in My files is sealed without padding, so it is 206 bytes with a password and 148 without. The download page asks for the metadata as soon as it opens a link without a password, but for a link with one only after the right password is entered, or never
- Once a link leaks, anyone holding it can download the file; with a password the holder can still guess it offline at Argon2id cost per attempt
- A copy of the database lets its holder fetch every live ciphertext and spend its download count through the API, without being able to decrypt (F20)
- A power loss can roll back the newest download decrement and so grant one extra download (D005)
- A download that fails or is cancelled in WebKit keeps the plaintext of the records verified before the failure on disk, where the Blob of earlier versions left nothing: WebKit writes a service worker's download straight into its destination, which WebKitGTK names after the file, so it can also replace an earlier file of that name, and deletes nothing when the download fails. The page says that part of the file may remain and asks to delete it; Chromium deletes its partial file, and Firefox still saves a Blob (D015)
- A download not confirmed, cut off before its end or made by a client that never confirms, leaves the file in storage, and its token able to fetch the ciphertext again, until the token expires: 5 minutes plus the longest transfer, 3 hours. A transfer started just before then runs for up to 3 more hours, so ciphertext can go out for up to 6 hours and 5 minutes after its token was issued (D014)
- On a shared computer, whoever uses the same browser profile after a recipient who did not finish a download gains two things for up to 3 hours and 5 minutes (D045). With the link, which the browser's history keeps, key included, they can download the file, where a used-up link was dead before; a password still protects it. With the stored token alone they can fetch the ciphertext, which they cannot decrypt, or confirm the download, which ends it. A finished download leaves nothing behind. A private window, or clearing the site's data, removes the token
- Rate limits and lockouts count one IPv4 address or one IPv6 /64 as one client; an attacker holding many of those is bounded only by the per-file download count and the total disk. Clients behind one address share their limits
- The server is a single instance; its in-memory limiter state resets on restart
- The S3 credentials in vaultd's environment can read and delete every object in the bucket, so the bucket must belong to vaultd alone; cleanup also deletes any object named like a file id that has no record
- A group of clients with upload bandwidth can fill the storage quota and keep uploads unavailable until their files expire, up to seven days; their creates also push older audit entries out, at most a few entries per record and quota / 64 KiB records at a time (D021)
- Sign-ups from many addresses can fill the account cap (`VAULT_MAX_ACCOUNTS`, 10,000 by default) for good: accounts never expire, and the operator's `vaultd remove` ends one at a time (D049), so sign-up answers 503 `capacity` until the operator raises the cap; existing accounts and anonymous sharing are unaffected (F64)
- An attacker with many IPv6 /64s can saturate the CPU and slow every other client down. Per-client limits cannot stop this; it needs protection upstream of the server

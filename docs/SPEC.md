# vault-share Specification

## 1. Summary

A zero-knowledge, end-to-end encrypted file sharing service: files are encrypted in the browser before upload, the share link carries the key, and the server stores only ciphertext. Supports expiry, download limits and burn-after-reading.

## 2. Skills Demonstrated

| Skill | Where it shows |
|---|---|
| Applied cryptography | Chunked AES-GCM, HKDF key derivation, password protection, key delivery via URL fragment |
| Backend development | Go service, streaming upload and download, database, scheduled cleanup, Docker deployment |
| Security engineering | Threat model, security response headers, rate limiting, audit logging, dependency scanning |
| Security testing | Self-assessment against the OWASP Top 10 with a written report |

## 3. Scope

### Must have

- Anonymous upload: choose a file, encrypt it in the browser, upload the ciphertext, get a share link
- Share link format: `https://host/f/{fileId}#{key}`; the browser never sends the key after `#` to the server. The key is 22 characters of base64url, or 80 with a password; a reader drops punctuation, closing brackets and quotation marks that follow it, and refuses a link where anything else does (D055)
- Set an expiry time (1 hour, 1 day, 7 days) and a maximum download count (1 to 100)
- Burn after reading: the ciphertext is deleted as soon as the recipient's browser confirms that the last permitted download arrived whole, or once its token expires if that download is never confirmed
- Optional password protection: the password derives a wrapping key in the browser, so the server never sees it either
- Delete token: the uploader receives a delete link, `https://host/d/{fileId}#{token}` with the token in 43 characters of base64url, to remove the file early
- File name and type are encrypted too; the server knows only the ciphertext size
- Scheduled background cleanup of expired files
- Per-file size limit of 1 GiB (configurable); large files are processed as streamed chunks and never loaded into memory all at once

### Nice to have

- User accounts (M7): Argon2id password hashing, HttpOnly session cookies, CSRF protection, TOTP two-factor authentication
- Logged-in users can view and manage their own uploads (M7, "My files")
- Share multiple files at once (M8, D041): two or more files go up as one zip, packed in the browser without compression and named after the first file, as in "report.pdf and 2 more.zip"; a repeated name gets " (2)", " (3)" before its extension. A folder goes up the same way, named after the folder and with the paths inside it kept, and one share takes at most 65,535 files

### Out of scope

- File preview
- Native mobile apps

## 4. Encryption Scheme

Based on the public Firefox Send design. When implementing it, work through each step against that design and make sure it is understood.

### Upload

1. The browser generates a 16-byte random master key `secret`
2. HKDF-SHA256 derives three keys from `secret`:
   - `fileKey`: encrypts the file content
   - `metaKey`: encrypts metadata such as file name and type
   - `authKey`: proves possession of the link at download time; the server keeps it to verify signatures, and it decrypts nothing
3. The file is encrypted with AES-256-GCM in 64 KiB records (65,536 bytes of ciphertext, 65,519 bytes of file data each); the nonce is a random base value combined with the record index; the last record carries an end marker to prevent truncation attacks
4. The metadata JSON is encrypted with `metaKey`
5. Upload the ciphertext, the encrypted metadata and the `authKey`
6. The link is `/f/{id}#{base64url(secret)}`

A folder, or two or more files, are first packed into one zip, which these steps then treat as a single file of type `application/zip` (D041).

### Password protection (optional)

- Argon2id (browser-side WebAssembly implementation) derives a wrapping key from the password and a random salt
- The wrapping key encrypts `secret`; the link no longer carries `secret` directly
- The recipient enters the password to recover `secret`

### Download

1. The browser reads `secret` from the URL fragment and derives the three keys
2. It signs a random challenge from the server with `authKey` to prove possession of the link
3. Once verification succeeds, the server takes one download from the count and issues a download token, in one transaction (D014). The token fetches the ciphertext, one transfer at a time, until the browser confirms that the file arrived whole, once its last record has decrypted, or the token expires; until then the browser resumes a transfer the network cut off with `Range: bytes=N-`
4. The browser decrypts while downloading. Chromium-based browsers write straight to the file the user picks (File System Access API); Firefox collects the decrypted file in a Blob, which it holds until it is saved; other browsers receive it through a service worker as a download that goes to disk as it is decrypted (D015)

### Parameters

The exact formats are in D012 and D019.

- Keys: `HKDF-SHA256(secret, salt = "", info, 32 bytes)` with info `vault-share/file`, `vault-share/meta` and `vault-share/auth`
- Content: the record format of RFC 8188 with a 256-bit key. Header `salt(16) | rs(4, always 65536) | idlen(1, always 0)`; each record is AES-256-GCM over `data | delimiter | padding`, the delimiter `0x01`, or `0x02` in the last record
- Nonces: per file, the content key is `HKDF-SHA256(fileKey, header salt, "Content-Encoding: aes256gcm\0", 32 bytes)` and the nonce base `HKDF-SHA256(fileKey, header salt, "Content-Encoding: nonce\0", 12 bytes)`; record `i`, from 0, uses the nonce base with `i` XORed into its last four bytes, big-endian, so no nonce repeats under a key. There is no associated data. An empty file has one record, and only the last record may be shorter than 65,536 bytes
- Metadata: `iv(12) | AES-256-GCM(JSON {name, type, size})` under `metaKey`, with a random IV; the JSON is padded with spaces to a multiple of 1024 bytes, at most to the 4068 bytes that keep the blob within the server's 4096
- Password: the link carries `salt(16) | iv(12) | AES-256-GCM(secret)`, 60 bytes, in place of `secret`; the key is `Argon2id(NFKC(password), salt, 64 MiB, 2 passes, 1 lane, 32 bytes)` over the password's UTF-8 bytes, the IV is random, and there is no associated data. Links wrapped before NFKC (D019) used the password as typed, so unwrapping tries NFKC first, then the password as typed, in NFC and in NFD

### Accounts (optional, D026)

1. The browser derives `master = Argon2id(password, salt)` with a random salt per account, then with HKDF-SHA256 the `authSecret` it sends at sign-in and the `wrappingKey` it keeps
2. A random 256-bit account key, sealed with AES-256-GCM under `wrappingKey`, is stored on the server; the server stores only an Argon2id hash of `authSecret` besides it, so neither the password nor anything that opens the account key reaches it
3. For each file shared while signed in, the browser seals an entry under the account key, bound to the file id: the share secret, the link key and the delete token. "My files" lists the entries and their encrypted metadata; only the browser opens them
4. Between page loads the browser keeps the account key sealed under a device key that the server derives from the session token, so it opens only while the session lasts. A sign-out removes that copy at once and counts as finished only when the server confirms it (D040)
5. Optional TOTP (RFC 6238) adds a second step at sign-in, with recovery codes (D029)
6. With sign-ups closed, an account is made with an invitation, the link `/invite#{token}` that the operator's `vaultd invite` prints. The token has 128 random bits, makes one account and expires; the page takes it out of the address and sends it in a request body (D049)

### Known limitations (to be documented in the threat model and README)

- The web client's encryption code is served by the server; if the server is compromised, an attacker can serve malicious code. Mitigations: a strict CSP, candid documentation of the risk, and a check after the fact: the client build is reproducible, each release publishes a manifest of the client's files and the CSP, attested by the release workflow, and `webcheck` compares a deployment with it (D038). The check covers only the responses the person running it receives, so a server can send them the released client and others a changed one, on any visit. Subresource Integrity does not help, because the same server serves the page that carries the hashes (D023)
- A leaked link means a leaked file; this is inherent to link-based sharing
- There is no password reset: the server cannot open an account key, so a forgotten password loses the account; shared links keep working

## 5. Architecture

```
Browser (React)                  Server (Go)                                                 Storage
┌──────────────┐      HTTPS      ┌──────────────────────────────────────────────────────┐
│ crypto/      │────────────────▶│ Middleware: rate limiting, security headers, logging │
│  Web Crypto  │ ciphertext only │ Handlers: upload, download, delete, accounts         │──▶ SQLite (metadata)
│  Streams API │◀────────────────│ Cleanup job (scheduled)                              │──▶ Local disk or S3-compatible storage (ciphertext)
└──────────────┘                 └──────────────────────────────────────────────────────┘
```

Server stack: Go standard library `net/http` with the `chi` router, hand-written parameterized SQL, and `slog` structured logging. The storage layer is defined as an interface, implemented for local disk and for S3-compatible storage (tested with Versity S3 Gateway, D025). The bucket must belong to vaultd alone, keep no old versions and honour conditional writes; vaultd checks the last two at startup, and files on S3 are capped at 5 GiB.

## 6. Data Model

```
files
  id               TEXT PRIMARY KEY  -- 128-bit random, base64url
  size_bytes       INTEGER
  meta_ciphertext  BLOB
  auth_key         BLOB              -- HMAC key that verifies download signatures
  owner_token_hash BLOB              -- SHA-256 of the delete token
  downloads_left   INTEGER
  expires_at       INTEGER           -- Unix seconds, like every time column
  created_at       INTEGER
  uploaded_at      INTEGER NULL      -- set once the ciphertext is stored
  charge           INTEGER           -- bytes counted against the storage quota
  user_id          INTEGER NULL      -- the account that keeps the file (D030), or made it where uploads need one (D049)
  entry            BLOB NULL         -- sealed by the browser under the account key

usage                                -- one row, kept by triggers on files
  id, charged                        -- the sum of files.charge, checked against the quota

download_tokens
  token_hash, file_id, expires_at

users                                -- D026, D027, D029
  id, username UNIQUE
  salt                               -- the browser's Argon2id salt
  auth_hash                          -- Argon2id of the auth secret, PHC string
  sealed_key                         -- the account key under the password
  totp_secret, totp_pending          -- sealed under a server key; NULL when off
  totp_step, totp_failures, created_at

account_ids                          -- one row: the next account id, above every id used before (D037)
  id, next

invitations                          -- D049; a row stays after its use
  id, token_hash UNIQUE, created_at, expires_at, used_at

sessions
  token_hash, user_id, created_at, seen_at

login_tickets                        -- a right password waiting for its code
  token_hash, user_id, expires_at, attempts

recovery_codes
  user_id, code_hash

audit_log
  id, event, file_id, user_id, ip_hash, ua_hash, created_at   -- user_id also at a create that needs an account (D052)
```

The server never sees a file's password (D019); the threat model lists how it can still tell that one exists. The audit log stores the client address and user agent only as keyed hashes, balancing traceability and privacy (D018). The server knows which files an account keeps and, where uploads need an account, which it made; the audit log keeps the second for 30 days, also when the file is gone (D052). Tokens, tickets, invitations and recovery codes are kept as SHA-256 hashes; the account password never reaches the server (D026).

## 7. API

| Method | Path | Description |
|---|---|---|
| POST | `/api/v1/files` | Create an upload; returns the id and upload URL. Needs a session with `VAULT_UPLOADS=accounts` |
| PUT | `/api/v1/files/{id}/content` | Stream the ciphertext upload |
| GET | `/api/v1/files/{id}/meta` | Return the encrypted metadata and an auth challenge |
| POST | `/api/v1/files/{id}/download` | Submit the challenge signature; returns a download token |
| GET | `/api/v1/files/{id}/content?token=` | Stream the ciphertext download; `Range: bytes=N-` resumes a transfer that was cut off (206) |
| DELETE | `/api/v1/files/{id}/content?token=` | Confirm that the download arrived whole: spends the token and, after the last permitted download, removes the file unless another download token is pending |
| DELETE | `/api/v1/files/{id}` | Delete using the delete token |
| POST | `/api/v1/account` | Sign up with a username, the browser's salt, the auth secret and the sealed account key, and an `invitation` where sign-ups are closed; starts a session |
| POST | `/api/v1/account/invitation` | 204 while an invitation can make an account, else 403 `invitation_used`, `invitation_expired` or `invitation_unknown` |
| POST | `/api/v1/account/salt` | The salt to derive with; a username without an account gets a stable one of its own |
| POST | `/api/v1/session` | Sign in; returns a session, or a ticket when the account has a second step |
| POST | `/api/v1/session/totp` | Complete a sign-in with a TOTP or recovery code |
| GET | `/api/v1/session` | The signed-in account and the device key, or 401. Both answers also carry `max_file_bytes`, the largest ciphertext a create accepts, `uploads`, `open` or `accounts`, and `signup`, `open` or `closed` (D047) |
| DELETE | `/api/v1/session` | Sign out; 204 with or without a live session |
| POST | `/api/v1/account/password` | Change the password, which ends every other session |
| DELETE | `/api/v1/account` | Delete the account and its files |
| POST | `/api/v1/account/totp/setup` | Draw a TOTP secret for an authenticator app |
| POST, DELETE | `/api/v1/account/totp` | Turn two-factor sign-in on or off |
| GET | `/api/v1/account/files` | List the account's files with their sealed entries |
| PUT | `/api/v1/account/files/{id}` | Keep a file in the account, with the session and its delete token |
| GET | `/healthz` | Health check: 200 while the database, the blob store and the free space on the data volume pass, 503 otherwise (D033) |

All errors use the format `{"error":{"code":"...","message":"..."}}`. Nonexistent files, expired files and wrong tokens all return the same 404, so file existence is not revealed.

### Requests of a client

What a client needs to upload, open and download. Binary values are base64url without padding, times are Unix seconds, and a JSON body holds the fields named here and no others. Keys and formats are in section 4.

1. **Create.** `POST /api/v1/files`

   | Field | Value |
   |---|---|
   | `size` | Bytes of ciphertext: 21 for the header, then the file's bytes and 17 for each record, of which there is at least one |
   | `meta` | The encrypted metadata, 28 to 4096 bytes |
   | `auth_key` | `authKey`, 32 bytes |
   | `expires_in` | 3600, 86400 or 604800 seconds |
   | `max_downloads` | 1 to 100 |

   201 with `id`, `owner_token` (the delete token), `upload_url` (a path) and `expires_at`.
2. **Upload.** `PUT` the ciphertext, exactly `size` bytes, to `upload_url` with `Authorization: Bearer {owner_token}`. It starts within an hour of the create. 204.
3. **Open.** `GET /api/v1/files/{id}/meta`: 200 with `meta`, `size`, `downloads_left`, `expires_at` and `challenge`, 32 bytes that hold for 2 minutes.
4. **Ask for a download.** `POST /api/v1/files/{id}/download` with `challenge` as it came and `signature`, the HMAC-SHA256 of its 32 bytes under `authKey`: 200 with `token` and `downloads_left`. This takes the download from the count.
5. **Fetch.** `GET /api/v1/files/{id}/content?token={token}`: 200 with the ciphertext, or 206 from byte N on with `Range: bytes=N-`. The token holds for 3 hours and 5 minutes, one transfer at a time.
6. **Confirm** once the last record has decrypted. `DELETE /api/v1/files/{id}/content?token={token}`: 204. Without it the file stays until the token expires.
7. **Delete.** `DELETE /api/v1/files/{id}` with `Authorization: Bearer {owner_token}`: 204. Downloads that run end within a minute.

Where `GET /api/v1/session` says `"uploads":"accounts"`, the create needs a session. `POST /api/v1/account/salt` with `username` answers `salt`. With `master = Argon2id(NFKC(password), salt, 64 MiB, 2 passes, 1 lane, 32 bytes)`, `POST /api/v1/session` with `username` and `auth`, the `HKDF-SHA256(master, "", "vault-share/account-auth", 32 bytes)`, sets the cookie `__Host-vault_session`, which the create sends back. An account with a second step gets `second_step` and a `ticket` in place of the cookie; `POST /api/v1/session/totp` with `ticket` and `code` then sets it.

Errors by status and `code`:

| Answer | Meaning |
|---|---|
| 400 `invalid_request` | A field, or the length of the content, is wrong |
| 400 `too_large` | `size` is above `max_file_bytes` of `GET /api/v1/session` |
| 400 `stalled`, `time_limit`, `expired` | The upload was cut off: less than 64 KiB in a minute, longer than 3 hours, or past the share's expiry |
| 401 `unauthenticated` | The create needs a session |
| 401 `login_failed` | Wrong username or password |
| 403 `cross_origin`, 421 `misdirected` | Sent by a page of another site, or to another host name than the server's |
| 404 `not_found` | No such file, or it expired, is used up or deleted, or a signature or token is wrong |
| 409 `conflict` | The content is there already, or an upload of it runs |
| 416 `invalid_range` | N is not below the size |
| 429 `rate_limited` | A limit of the client's address; `Retry-After` has the seconds |
| 429 `account_budget` | The account's storage budget is used up (D053); `Retry-After` has the seconds |
| 429 `locked` | Too many wrong sign-ins (D027) |
| 503 `capacity` | The quota or the disk is full |
| 503 `storage_unavailable` | The blob store does not answer. In step 4 no download was taken (D054) |
| 500 `internal`, 503 `busy` | Try again later |

## 8. Security Controls

- HTTPS (locally via Caddy automatic certificates or a self-signed certificate)
- Security response headers: strict CSP (no inline scripts), HSTS, X-Content-Type-Options, Referrer-Policy: no-referrer, Permissions-Policy
- Rate limiting: per-client token bucket (one IPv4 address or one IPv6 /64, D017), with separate limits for uploads and download authentication
- Lock a file for a period of time after repeated failed download authentication attempts
- Requests from other sites are refused, and the API answers only for its own host (D022); session cookies are `__Host-`, HttpOnly and SameSite=Strict (D027, D028)
- Sessions end after an hour without use or a day after sign-in; sign-in failures are counted per client, per account and per known browser (D027); second steps have their own lockout and cannot be replayed (D029)
- Request body size limits and timeouts
- Total storage quota and a daily storage budget, per account where only accounts upload and sign-ups are closed, else per client (D053)
- File ids and tokens use cryptographically secure random numbers
- CI runs gosec, govulncheck, npm audit, Semgrep, and an OWASP ZAP baseline scan
- Containers run as a non-root user, with a read-only filesystem and a minimal image

## 9. Security Documentation (key deliverable)

- `docs/security/THREAT_MODEL.md`: STRIDE analysis listing assets, trust boundaries, threats, mitigations and residual risks
- `docs/security/TEST_REPORT.md`: item-by-item self-assessment against the latest OWASP Top 10, covering test method, results, screenshot evidence and remediation status
- `docs/security/FINDINGS.md`: issues found during development and how they were fixed
- `SECURITY.md`: how to report vulnerabilities

## 10. Testing Strategy

- Go unit and integration tests (including expiry, exhausted download counts, and race tests for concurrent download decrements)
- Frontend crypto module unit tests: encrypting then decrypting yields the original plaintext; tampering with any byte makes decryption fail; truncated ciphertext makes decryption fail
- End-to-end tests (Playwright): the full upload, share, download and burn-after-reading flow, and an account from sign-up through two-factor sign-in to deletion
- Known test vectors for the account key derivation, computed with two independent implementations (D026), and the RFC 4226 and RFC 6238 vectors for TOTP
- Known test vectors: RFC 5869, RFC 8188 and NIST CAVP vectors under Node, and the Wycheproof AES-GCM (AES-256 with a 96-bit IV), HKDF-SHA256 and HMAC-SHA256 vectors under Node and in Chromium, Firefox and WebKit; the Wycheproof HMAC-SHA256 vectors with 256-bit keys also run against the server's signature check
- A second implementation of the share format in Python, written from section 4 and D012/D019, opens what the client makes and the reverse, and writes fixed vectors for malformed streams: no last record, two last records, trailing data, a header alone, reordered and changed records (D039)

## 11. Deliverables

- One-command startup with Docker Compose
- English README: summary, encryption flow diagram, demo GIF, threat model summary, known limitations
- All security documents listed in Section 9

## Accounts and security in brief

The README's summary of accounts and security as of commit e8da815.

### Accounts

Sharing needs no account. With one, every file you share on the web page appears under My files, with its name, its link and a delete button.

- **The password stays in the browser.** Argon2id turns it into a master key, from which the browser derives the secret it signs in with and the key that seals a random account key. The server hashes that secret again with Argon2id and stores the sealed account key; neither opens anything.
- **My files.** For each file the browser seals the share secret, the link key and the delete token under the account key, bound to the file id. The server lists these entries; only your browser opens them, and through them the names.
- **Sessions.** An HttpOnly `__Host-` cookie with SameSite=Strict, ending after an hour idle or a day in all. Between page loads the browser keeps the account key sealed under a key the server releases only to the live session. A sign-out the server did not confirm is shown as pending and sent again, and a session that could not be checked is shown as such, not as signed out.
- **Two-factor sign-in.** Optional TOTP with any authenticator app, and ten one-time recovery codes.

There is no password reset: a forgotten password loses the account and its list, while the links you shared keep working. `VAULT_SIGNUP=closed` leaves sign-ups to the operator's invitations, and `VAULT_UPLOADS=accounts` lets only signed-in users upload.

### Security

- **Browser hardening.** A strict Content Security Policy forbids inline script and eval, alongside HSTS, `no-referrer`, COOP, COEP and CORP.
- **Server answers.** Missing files, expired files, used-up files and wrong tokens all get the same 404. Requests from other sites are refused, and the API answers only for its own host.
- **Rate limits.** Each client, meaning one IPv4 address or one IPv6 /64, gets its own limits. Five wrong signatures lock that client out of a file for 15 minutes. A storage quota and a daily budget per client bound the storage, and a file takes one upload at a time.
- **Sign-in.** Failed sign-ins are counted per client, per account and per known browser, so guessing from many addresses is bounded while the owner's own browsers keep working. A second-step code works once, and changes to how an account signs in ask for the password again.
- **Supply chain.** Dependencies, CI actions and images are pinned by version or digest. The exception is the browser that Playwright installs in CI: its build follows the pinned Playwright release, and its system packages come from the runner. CI runs gosec, govulncheck, npm audit, Semgrep and a ZAP baseline scan, plus end-to-end tests on disk and on S3 and the security checks in [`scripts/`](../scripts).
- **Test vectors.** The browser's cryptography is checked against the Wycheproof vectors for AES-GCM, HKDF and HMAC in Chromium, Firefox and WebKit, and the share format against a second implementation in Python written from the specification, with fixed vectors for damaged and cut files.
- **Self-assessment.** The project was tested against the OWASP Top 10:2025: see the [test report](security/TEST_REPORT.md), the [threat model](security/THREAT_MODEL.md) and the [findings](security/FINDINGS.md) recorded along the way.

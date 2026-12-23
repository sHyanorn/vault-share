# Task List

## M0 Setup
- [x] Create `web/` with Vite (React + TypeScript); configure oxlint, Prettier, Vitest
- [x] Server directory layout: `internal/{api,store,blob,audit,config}`
- [x] Configuration loading (environment variables) and `.env.example`
- [x] Add frontend tests and dependency scanning to CI
- [x] Docker Compose: service plus Caddy reverse proxy (HTTPS)

## M1 Crypto Module (frontend; first and most important)
- [x] HKDF derivation of fileKey, metaKey, authKey
- [x] Chunked AES-GCM encryption and decryption (Streams API)
- [x] Nonce construction and end marker
- [x] Metadata encryption
- [x] Tests: round-trip correctness, tampering fails, truncation fails, reordering fails, standard test vectors
- [x] Document the ciphertext format in DECISIONS.md

## M2 Backend Core
- [x] Database tables and migrations
- [x] Storage interface and local disk implementation
- [x] Create-upload and streaming upload endpoints, with size limits
- [x] Metadata, challenge, download token and streaming download endpoints
- [x] Atomic download count decrement, with concurrency tests
- [x] Delete token
- [x] Expiry cleanup job

## M3 Frontend Pages
- [x] Upload page: drag and drop, progress bar, expiry and download-count options, copy link
- [x] Download page: read the key from the fragment, decryption progress, save file
- [x] Error states: invalid link, expired, wrong password
- [x] Clean, minimal UI

## M4 Security Hardening
- [x] Security response headers and strict CSP
- [x] Rate limiting middleware and lockout after failed authentication
- [x] Audit logging
- [x] Log redaction check
- [x] Optional password protection (Argon2id WebAssembly)
- [x] Add gosec, govulncheck, Semgrep and ZAP baseline scan to CI
- [x] Update the status column of the threat model
- [x] Delete link for the uploader (`/d/{id}#{token}`), so early deletion works after leaving the result page

## M5 Security Testing and Report
- [x] Self-assess against each OWASP Top 10 item and write `docs/security/TEST_REPORT.md`
- [x] Fix discovered issues and record them in FINDINGS.md
- [x] Write SECURITY.md

## M6 Showcase and Deployment
- [x] S3-compatible storage implementation (tested with Versity S3 Gateway)
- [x] Playwright end-to-end tests
- [x] English README: encryption flow diagram, GIF, threat model summary, known limitations

## Optional M7 User Accounts
- [x] Sign-up and login, Argon2id, session cookies, CSRF
- [x] TOTP two-factor authentication
- [x] "My files" list

## M8 Verifiable Client and Evidence
- [x] Reproducible web build, checked on four platforms in CI
- [x] Release workflow that attests a manifest of the client
- [x] `webcheck`: compare a deployment with a manifest, tested against a changed byte
- [x] Wycheproof vectors in Node, Chromium, Firefox and WebKit
- [x] Second implementation of the share format, with fixed vectors for malformed streams
- [x] Damaged downloads reported as such (F69)
- [x] Normalize share passwords (F70)
- [x] Failed sign-outs kept pending and sent again (F71)
- [x] Failed session checks shown as such (F72)
- [x] Stored keys the session does not open signed out (F73)
- [x] Downloads cut off by the network resume with the same token (D014)
- [x] Uploads stream from Chromium over HTTP/2 (D015)
- [x] Several files shared as one zip (D041)
- [x] Slow transfers cut off only when they stall or run 3 hours (D014)
- [x] Cut downloads resume until their token is refused (D014)
- [x] At most 20 uploads and 75 downloads in progress per client (D014)
- [x] Downloads stream to disk through a service worker outside Firefox (D015)
- [x] Release images on GHCR, checked against the client manifest and attested (D042)
- [x] Download tokens spent when the recipient confirms the whole file (D014)
- [x] Releases started by hand on GitHub's Actions page (D043)
- [x] Failures that name their cause (D044)
- [x] Downloads start over in the same browser after a closed tab (D045)
- [x] Budget given back for uploads that did not arrive (D021)
- [x] Free space checked before an upload (D046)
- [x] Uploads for accounts only (D047)
- [x] Folders shared as one zip (D041)
- [x] Server setup in the README, run in CI
- [x] Invitations, and commands that list and remove accounts (D049)
- [x] A command that ends every link of a restored database, and the manual's restore run in CI (D050)
- [x] Server setup in the README from the published images, run in CI
- [x] An error for hosts that are no site, so probes by address fail (D033)
- [x] Temporary files of SQLite kept in memory, with hundreds of shares in the restore checks (F77, D051)
- [x] Commands that look up and end one link (D052)
- [x] An upload budget for each account where sign-ups are closed (D053)
- [x] The storage asked before a download is counted, frozen and stopped in CI (D054)
- [x] Marks after a link's key ignored (D055)
- [x] The API's requests in SPEC.md, with a client written from it in CI
- [x] A backup under Compose while vaultd runs, run in CI, and compose.s3.yaml among the release's files

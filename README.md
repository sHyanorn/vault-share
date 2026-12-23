# vault-share

[![CI](https://github.com/sHyanorn/vault-share/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/sHyanorn/vault-share/actions/workflows/ci.yml?query=branch%3Amain)

End-to-end encrypted file sharing. The browser encrypts a file before upload, and the key travels only in the link, after the `#`, which browsers never send. The server stores ciphertext and cannot read file contents or names. A link can expire, allow a set number of downloads, or burn after reading. Several files or a folder go as one zip, which the browser packs before encrypting it. An optional account keeps a list of the files you shared, still without the server reading them. The project was tested against the OWASP Top 10:2025 in a self-assessment. A compromised server can still send JavaScript that steals keys.

![Sharing a file: upload, open the link, download once, the link is gone](docs/demo.gif)

## Results

- **Self-assessment.** Tested against the OWASP Top 10:2025: see the [test report](docs/security/TEST_REPORT.md), the [threat model](docs/security/THREAT_MODEL.md) and the [findings](docs/security/FINDINGS.md) recorded along the way.
- **Test vectors.** The browser's cryptography is checked against the Wycheproof vectors for AES-GCM, HKDF and HMAC in Chromium, Firefox and WebKit. The share format is checked against a second implementation in Python written from the specification, with fixed vectors for damaged and cut files.
- **CI.** gosec, govulncheck, npm audit, Semgrep and a ZAP baseline scan, end-to-end tests on disk and on S3, and the security checks in [`scripts/`](scripts).
- **Released client.** The client builds to the same bytes on every platform CI tests, and each release carries a signed manifest of the client's files ([verifying the client](docs/VERIFYING.md)).

## How it works

```mermaid
sequenceDiagram
    participant S as Sender's browser
    participant V as vaultd
    participant R as Recipient's browser
    S->>S: secret = 16 random bytes
    S->>S: HKDF-SHA256 derives the file, metadata and auth keys
    S->>S: AES-256-GCM encrypts the file in 64 KiB records, and its name
    S->>V: ciphertext, encrypted name, auth key
    V-->>S: file id, delete token
    Note over S,R: The link is /f/id#35;secret. Browsers never send the part after #35;.
    R->>V: ask for the metadata
    V-->>R: encrypted name, challenge
    R->>R: derive the keys, sign the challenge with the auth key
    R->>V: signature
    V-->>R: download token, one download spent
    R->>V: fetch the ciphertext
    R->>R: decrypt while downloading
```

- **Passwords.** With a password, the link carries the secret wrapped under a key that Argon2id derives from the password (64 MiB, 2 passes). The server never sees the password.
- **Integrity.** Each record carries its index and the last one is marked, so a changed, reordered or cut file fails to decrypt.
- **What the server keeps.** Ciphertext, the encrypted name, hashes of the tokens, and the auth key, which proves that a request comes from someone holding the link and decrypts nothing. An audit log keeps the times of each share for 30 days, and its account where uploads need one, also when the file is gone.
- **Accounts.** Argon2id turns the account password into a master key in the browser. The browser seals each file's share secret, link key and delete token under a random account key, and only the browser opens them. Sessions use an HttpOnly `__Host-` cookie with SameSite=Strict. Two-factor sign-in with TOTP is optional.
- **Hardening.** A strict Content Security Policy, HSTS, `no-referrer`, COOP, COEP and CORP. Missing, expired and used-up files and wrong tokens all get the same 404. Each client has its own rate limits and daily upload budget, or each account its own budget where only accounts upload and sign-ups are closed; all share a storage quota, and failed sign-ins are counted per client, per account and per known browser. Dependencies, CI actions and images are pinned by version or digest, except the browser that Playwright installs in CI.

Go 1.27.5 with chi and SQLite, React 19 with TypeScript and Vite, Caddy for TLS. Ciphertext lives on local disk or in an S3-compatible bucket.

## Run it

```bash
git clone https://github.com/sHyanorn/vault-share
cd vault-share
docker compose up --build
```

Open <https://localhost>. Caddy signs the certificate with its own local CA, so the browser warns once; accept it for local use. [.env.example](.env.example) lists every setting.

From v1.1.0, each release publishes the vaultd and Caddy images for amd64 and arm64, and a `compose.image.yaml` that runs them, named by digest:

```bash
mkdir vault-share && cd vault-share &&
curl -fsSL -o compose.yaml https://github.com/sHyanorn/vault-share/releases/latest/download/compose.image.yaml &&
docker compose up -d
```

[Verifying the client](docs/VERIFYING.md#check-an-image) shows how to check an image.

## Put it on a server

You need Docker, a domain whose A record points to the server, and ports 80 and 443 open. Caddy gets the certificate itself. The bare IP address does not work. With your domain in place of `share.example.com`:

```bash
mkdir vault-share && cd vault-share &&
curl -fsSL -o compose.yaml https://github.com/sHyanorn/vault-share/releases/latest/download/compose.image.yaml &&
cat > .env <<'END' &&
VAULT_DOMAIN=share.example.com
VAULT_MAX_FILE_BYTES=5000000000
VAULT_MAX_TOTAL_BYTES=40000000000
VAULT_UPLOADS=accounts
VAULT_SIGNUP=closed
END
docker compose up -d &&
docker compose exec vaultd /vaultd invite
```

The last command prints a link that makes one account, once, within 72 hours. Open it to make yours, and run the command again for each person who may upload.

To build the images yourself, put `git clone https://github.com/sHyanorn/vault-share && cd vault-share &&` in place of the first two lines. The clone's `compose.yaml` builds them.

- **Who may upload.** Only those accounts; recipients need none. [Two more commands](docs/OPERATIONS.md#who-may-upload) list the accounts and remove one, and [two](docs/OPERATIONS.md#a-report-about-a-link) look up and end a link that somebody reports. Without `VAULT_UPLOADS=accounts`, anyone who finds the address can fill the disk.
- **Sizes are in bytes.** With `2GB`, vaultd restarts in a loop, and `docker compose logs vaultd` says why. The second size is for all files together, so the disk needs that much free. Each account may upload 4 GiB a day, or one file of the largest size.
- **Upgrade.** Read the [changelog](CHANGELOG.md) first. Then, in the same directory, run the `curl` line and `docker compose up -d` again, or in a clone `git pull && docker compose up --build -d`: files, links and accounts stay. The operations manual has [the way from a clone to the images](docs/OPERATIONS.md#upgrade).

The [operations manual](docs/OPERATIONS.md) covers backups, S3 storage, a full disk, a Caddyfile of your own and older deployments.

## Develop

Development needs Go 1.27.5 and Node 22.12 or later. From the clone:

```bash
(cd server && go test -race ./...)
(cd server && VAULT_BASE_URL=http://localhost:5173 go run ./cmd/vaultd) &
cd web && npm ci && npm test && npm run dev
```

Vite serves the page at <http://localhost:5173> and passes its API requests to vaultd on port 8080; `kill %1` stops vaultd afterwards.

With the stack running, these commands in `web/` install Chromium for Playwright and run the end-to-end tests against `https://localhost`, or the address in `E2E_BASE_URL`. They leave out the damaged-download and streamed-download tests, which each need a fresh vaultd and run in CI's browsers job:

```bash
npx playwright install chromium
npm run e2e -- --grep-invert 'damaged download|streamed download'
```

The [test report](docs/security/TEST_REPORT.md#6-reproducing) shows how to run the security checks.

## Limits

- **A compromised server** can send JavaScript that steals keys. Most web-based encryption tools share this weakness. Checking the client against the release covers only what the server sends the person checking, after the fact: a server can send the released client to them and a changed one to others, on any visit.
- **A leaked link is a leaked file.** A password slows offline guessing down, but cannot stop it. The [threat model](docs/security/THREAT_MODEL.md) lists how the server can still tell that a password exists.
- **What the server sees.** It knows each file's size, when it was uploaded and downloaded, and which account keeps it or, where uploads need an account, made it. The audit log keeps the times and the account that made it for 30 days, also when the file is gone.
- **Accounts.** A captured account password opens all the account's files. There is no password reset: a forgotten password loses the account and its list, while the links you shared keep working.
- **Limits are per address.** They count one IPv4 address or one IPv6 /64 as one client. Only the daily upload budget is each account's own, with `VAULT_UPLOADS=accounts` and `VAULT_SIGNUP=closed`. An attacker with many addresses can fill the quota or load the CPU, which needs protection in front of the server.
- **Single instance.** It runs as one process; its rate limits and lockouts live in memory.
- **Slow and stalled transfers.** An upload or download is cut off once a minute passes without 64 KiB moving, and after 3 hours in all, which is enough for 1 GiB at 1 Mbit/s. An upload must also finish before its share expires. One address may have 20 uploads and 75 downloads in progress at once.
- **Unconfirmed downloads.** The page confirms a download once the whole file has decrypted. A download never confirmed, because the page closed first or the client left the confirmation out, keeps the file and its token until 3 hours 5 minutes after the token was issued, even when it took the link's last download. Until then the browser that began it can start it over from the link, also when someone else uses that browser, and a transfer started then can run for 3 hours more.
- **Large files outside Chromium.** Chromium-based browsers stream the encrypted file to the server over HTTP/2; other browsers hold it in browser storage until the upload is complete. Downloads go to disk as they are decrypted, except in Firefox, which collects the decrypted file in memory until the download is complete. In Safari and other WebKit browsers memory stays flat only while the network is slower than the disk: on a fast network WebKit holds what it has not yet written. The [operations manual](docs/OPERATIONS.md#large-files-in-the-browser) has measurements.
- **A failed download can leave part of the file.** Outside Firefox a download goes to disk as it is decrypted. When it fails or is cancelled, Chromium deletes what it wrote, while WebKit browsers keep the part decrypted before the failure, WebKitGTK under the file's own name in place of any earlier one, and the page asks to delete it. On a nearly full disk it can say "Downloaded." though the save failed.
- **Folders.** The browser skips symbolic links, and unreadable folders inside a chosen folder; the page shows how many files it took.
- **Monitoring and backups are the operator's.** `/healthz` checks the database, the storage and the free disk space, but not the integrity of the database, and there are no metrics or alerts.

To report a vulnerability, see [SECURITY.md](SECURITY.md).

## Docs and licence

[Specification](docs/SPEC.md) · [Design decisions](docs/DECISIONS.md) · [Operations](docs/OPERATIONS.md) · [Threat model](docs/security/THREAT_MODEL.md) · [Security test report](docs/security/TEST_REPORT.md) · [Verifying the client](docs/VERIFYING.md) · [Changelog](CHANGELOG.md)

MIT licence.

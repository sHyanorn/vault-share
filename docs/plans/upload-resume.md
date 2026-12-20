# Plan: resuming a cut upload

Status: a plan. Nothing in it is built, and the decisions it names are unchanged until an entry in DECISIONS.md says otherwise. Written 2026-12-19 against `e892faa`.

## What a user loses today

The web client sends the ciphertext in one request, `PUT /api/v1/files/{id}/content`. When the network cuts it, the upload fails and the page offers Try again, which draws a new secret, creates a new share and encrypts and sends the file from its first byte (`share.ts`, `UploadPage.tsx`). A streamed upload in Chromium that fails after its first byte is reported the same way, with no second try (D015). vaultd writes the body to `tmp/upload-<random>` and removes it when the request fails (`blob/disk.go`); on S3 a PutObject that did not end stores nothing (D025).

Measured on 2026-12-19 on Linux, with vaultd built from `e892faa` on the disk store at its default limits, and a Node 22 client on the same machine that sent a 1 GiB share (1,073,741,824 bytes of ciphertext) at a paced 20 Mbit/s and closed the connection at 90%:

| Step | Result |
|---|---|
| First request, cut by the client | 966,367,641 bytes sent in 386.5 s |
| vaultd's answer to it | 400 `invalid_request`, 200 ms after the cut; `tmp/` empty again |
| `GET /meta` of the share | 404: a share without content is not served |
| The same share sent again from byte 0, 8 ms after the cut | 409 `an upload is already in progress`, as vaultd had not yet ended the cut request |
| The same steps on a 1 MiB share, sent again one second after the cut | 204: the API already takes a pending share again, from byte 0 |
| Further 1 GiB creates by the same client | 3 accepted, then 429 `storage budget used up` |

At 20 Mbit/s the whole file takes 7 min 10 s, so a cut at 90% throws away 6 min 27 s and the file then takes 13 min 36 s in all. At 1 Mbit/s, where D014 puts a 1 GiB upload at 2 h 23 min, the same cut throws away 2 h 9 min. Each try also takes the file's size plus its metadata and 64 KiB from the client's storage budget of 4 GiB a day (D021) and holds that much of the quota until the pending record is purged, an hour after its creation; after four tries the client can create no 1 GiB share for about six hours, the time the budget takes to refill 1 GiB.

## A finding: a pending share can live until it expires

Read in vaultd at `e892faa`, not run for hours: `upload()` checks the owner token and the share's expiry and never compares the record's creation with `UploadGrace`; each request's deadline is the smaller of the time left before the share expires and 3 hours; and the purge, once a minute, skips a record whose upload holds the claim. So:

1. A client creates a share that expires in 7 days.
2. It sends the content at no less than 64 KiB a minute. After 3 hours vaultd ends the request with 400 `time_limit` and releases the claim.
3. Within milliseconds it sends the content again from byte 0, which takes the claim before the next purge and gets another 3 hours.
4. Repeating step 3 keeps the record pending, and its charge against the quota, until the share expires 7 days after its creation, for about 64 KiB a minute of upload.

Fixed since this plan was written: vaultd refuses with 404 an upload that starts an hour or more after the create, as the purge would have left the share, so a pending share lives at most that hour and the 3 hours of one transfer (D021). The window of the design below keeps a bound of 4 hours and lets a resumption start later.

## How other tools resume uploads

Read for this plan:

- tus protocol 1.0.0 (`protocol.md` of tus/tus-resumable-upload-protocol, version 1.0.0 of 2016-03-25). A POST with `Upload-Length` creates an upload resource; `HEAD` answers its `Upload-Offset`; `PATCH` with `Upload-Offset` and `Content-Type: application/offset+octet-stream` appends from there, and an offset that differs from the server's is refused with 409. Extensions add expiry (`Upload-Expires`), termination, checksums and concatenation of parts sent in parallel.
- tusd v2.10.4, the reference server: `pkg/handler/unrouted_handler.go` (409 for a mismatched offset; a lock per upload, so one request appends at a time), `pkg/filestore/filestore.go` (one file per upload that each request appends to, a `.info` JSON beside it, and the offset grows by what was written even when the request broke off), `pkg/s3store/s3store.go` (an `.info` object and one S3 multipart upload per upload; parts of at least 5 MiB, 50 MiB preferred, at most 10,000; a tail under 5 MiB is kept as a separate `.part` object until more arrives).
- tus-js-client v4.3.1, `lib/upload.js`: the whole file in one PATCH by default (`chunkSize: Infinity`), retries after 0, 1, 3 and 5 seconds, and a fingerprint of the file kept in `localStorage` with the upload's URL, so a reload or another tab can resume it.
- draft-ietf-httpbis-resumable-upload-16 (23 November 2026). Offset retrieval with `HEAD` and `Upload-Offset` (section 7); append with `PATCH`, `Content-Type: application/partial-upload`, `Upload-Offset` and `Upload-Complete` (section 8); 409 carrying the right offset when the client's is wrong (8.2, 14.1). A server should keep as much of an interrupted append as it can, without gaps (8.2). Appends to one upload never run in parallel, and the server must expect a resumption that overlaps a request it still thinks alive (section 10). The upload's URI is a credential (20.1), and servers should bound how long an upload resource lives and how slowly it may be fed (20.5).
- Amazon S3 user guide, pages on limits, conditional writes and lifecycle, read 2026-12-19: parts of 5 MiB to 5 GiB with no minimum for the last, at most 10,000 parts; `If-None-Match: *` is accepted on CompleteMultipartUpload as on PutObject; a lifecycle rule `AbortIncompleteMultipartUpload` with `DaysAfterInitiation` removes the parts of uploads never completed.
- Google Cloud Storage, "Resumable uploads" (last updated 2026-12-16): the session URI lets anyone holding it upload, expires after a week and can be cancelled; its client libraries send chunks in multiples of 256 KiB.

They agree on the shape: the server keeps the bytes that arrived, one request tells the client how many, the client sends the rest from there, a wrong offset is refused, an unfinished upload expires, and whoever holds the upload's address or token may continue it. None of them has to produce the same bytes twice, which vault-share does, because the client encrypts as it sends.

## Design

### Server

State. Two columns on `files`: `received`, the bytes the store holds for good (0 at create), and `upload_id`, the S3 multipart upload's id (NULL on disk). A record stays pending (`uploaded_at` NULL) until `received` equals `size_bytes`; then the content is put in place and marked uploaded as today.

Disk store. The body goes to `tmp/partial-<id>`, one name per file so that the next request finds it. A request opens it, truncates it to `received` and appends; when the request ends, complete or cut, the file is synced and `received` set to its length. The complete file is linked into place as today. Bytes written after the last sync are lost in a crash, and `received` never counts them.

S3 store. CreateMultipartUpload at the first byte, then the body is cut into parts of 5 MiB, each streamed as an UploadPart of known length, so nothing is buffered (D025, F26). `received` grows after each part S3 confirms. A part cut short is not stored, so a resumption starts after the last whole part and sends at most 5 MiB again; a 1 GiB file takes 205 parts. The last part and CompleteMultipartUpload with `If-None-Match: *` go only once the body has ended at the declared size and the request is still wanted, as the held-back last bytes do today (F34). Ten thousand parts of 5 MiB allow 48.8 GiB, above the 5 GiB that one PutObject allows.

API. Names follow the IETF draft where it has one, without claiming to implement it:

| Method | Path | Behaviour |
|---|---|---|
| HEAD | `/api/v1/files/{id}/content` | With the owner token: 204 with `Upload-Offset: <received>` and `Cache-Control: no-store`. 404 for a wrong token, an unknown file or one already uploaded, as everywhere (D004); 409 while a transfer holds the file |
| PATCH | `/api/v1/files/{id}/content` | With the owner token, `Upload-Offset: n` and `Content-Length` of size minus n: appends. 409 with the right `Upload-Offset` when n differs from `received`; 204 once the content is complete; the 400 codes of today when a limit cuts it |
| PUT | `/api/v1/files/{id}/content` | Unchanged for a share that holds nothing; it is a PATCH at offset 0, so on a share that holds bytes it answers 409 with the offset |

There is no `Upload-Complete`, `Upload-Limit` or 104: the size is fixed at create, and the only client is the web client.

Concurrency. The existing claim keeps one transfer per file (D025). A resumption that arrives while vaultd still runs the cut request gets 409, as the measurement saw for 200 ms; where the connection died without a close, the stall cutoff ends the old request within a minute of its last whole record (D014). The client asks again with its backoff.

Limits and expiry.

- Window: a pending record is purged 4 hours after its creation, and each request's deadline also stops at the end of the window, so no claim holds a record past it. Today a record that receives nothing goes after an hour (`UploadGrace`), and an upload that starts after that hour is refused (see the finding above); the window lifts that refusal, so a resumption may start at any time within it. Four hours allow an hour to start the upload and the 3 hours a transfer may run, and they let an upload at 1 Mbit/s that is cut after two hours be finished. The purge deletes the partial file or aborts the multipart upload.
- Unchanged: the stall cutoff of 64 KiB a minute and the 3-hour cap per request; the `expired` answer once the share expires; 20 uploads in progress per client, resumptions included (D014).
- Quota and budget: the charge is taken at create and kept as today; a resumption charges nothing, so a 1 GiB file costs 1 GiB of the day's budget however often it is cut.
- Leftovers: the disk sweep of `tmp/` moves its cutoff from 1 hour to the 4-hour window and so removes partials whose record went in a crash. Multipart uploads are not objects, so the orphan sweep (D032) does not see one whose id was lost in a crash; OPERATIONS.md asks operators for an `AbortIncompleteMultipartUpload` rule of one day, and D025's remark that a single request leaves no multipart state for a crash to strand no longer holds.

### Web client

What it keeps, in memory and for the life of the page only: the share's id and owner token and the secret, as today; the header salt, which the client now draws itself and passes to the encrypter (the option exists for tests); and, by transport:

- Blob path (Firefox and Safari): the ciphertext Blob, already held whole until the upload ends (D015). A resumption sends `blob.slice(n)`.
- Streamed path (Chromium): the source (the File, or the Files of a zip) and the 16-byte tag of every record it sealed, 256 KiB for a 1 GiB file.

Records and offsets. The ciphertext is a 21-byte header and then records of 65,536 bytes: record i starts at byte 21 + 65,536 × i and holds file bytes from 65,519 × i (D012). Given an offset n from the server:

- n < 21, where a disk partial holds part of the header: the client builds the header again from the kept salt and sends it from byte n, then the records.
- otherwise i = ⌊(n − 21) / 65,536⌋ and the client skips (n − 21) mod 65,536 bytes: it seals records from i with the same key and salt, drops the skipped bytes of record i and sends the rest. The same key, nonce (the nonce base XOR i) and plaintext give the same bytes, so the joined ciphertext equals what one request would have sent. A single file is read from `file.slice(65,519 × i)` into an encrypter that starts at record i without a header, a second new option in `ece.ts`. A zip (D041) is packed afresh and its first 65,519 × i bytes dropped before encryption; client-zip 2.6.0 writes the same bytes for the same File objects, which a test must show.

A changed file. Sealing record i again over other plaintext reuses its nonce, which shows the server the XOR of the two plaintexts and lets it forge a tag for that record under AES-GCM. Two guards cover it. The File API fails a read of a file that changed since it was picked with `NotReadableError` ("snapshot state"), and the client compares each record it seals again with the tag kept from the first pass and stops before sending one that differs. The page then says the file changed during the upload.

Retry. On a network failure, or a 409 while vaultd ends the old request, the page asks for the offset and sends the rest, waiting a second and then twice as long after each try that stored no new byte, up to 30 seconds, as downloads do (D014). It stops at a 400, 404 or 429, or when the user cancels. The progress bar carries on from the offset, and the page says it is reconnecting while it waits. Try again stays for uploads the server refused, and still makes a new share.

A first step needs no server change: on a cut, send the same share again from byte 0 once vaultd has ended the cut request, which the measurement shows it accepts. The encrypter draws a fresh salt for it, as it does today, so even a file changed in between seals no record under a nonce used before. That keeps the link and the storage budget, though not the time.

### Changes to the threat model

- Partial ciphertext stays on the server up to 4 hours after a cut, where today it goes at once. It is ciphertext, and its length was known from the create.
- A pending record holds its share of the quota for at most 4 hours after its creation, with or without a connection. Today it holds it an hour when nothing arrives, and up to 4 hours when an upload starts within that hour (the finding above). The per-client budget still bounds how much one client reserves (D021), and the window counts from creation, so no series of resumptions extends it (draft section 20.5).
- The owner token also reads the offset and appends. Whoever holds it can already delete the share or send its content (D014); appending garbage gives what sending garbage gives today, a file that fails to decrypt.
- A server that reports an offset too low receives the same bytes again and learns nothing; one that reports it too high gets a file with a gap, which fails to decrypt at download, as a file whose bytes a server dropped does today.
- Nonce reuse through a changed file is a new risk, closed by the two guards above. A new row records it.
- On S3, a multipart upload stranded by a crash outlives the orphan sweep until the lifecycle rule removes it.

## What it costs

Estimates from the size of today's code, with tests:

- Server, about 450 lines: the upload handler (75 lines today) becomes a shared append path with HEAD and PATCH; the disk store (157 lines) gains partial files; the S3 store (337 lines) gains multipart, which is the largest part; the store gains two columns, a migration and the 4-hour window; cleanup aborts multipart uploads.
- Server tests, about 450 lines: the blob contract test (288 lines) gains append, offset, abort and completion cases for both stores; an upload counterpart of `resume_test.go` covers offsets, 409s, the claim, the window, PUT after a partial and limits across requests. Whether Versity S3 Gateway, which CI uses, accepts `If-None-Match: *` on CompleteMultipartUpload is unknown until the contract test runs.
- Web client, about 200 lines: the encrypter's start at record i, HEAD and PATCH for both transports, the retry loop, the tag check and the reconnecting state.
- Web tests, about 330 lines: unit tests for offsets at 0, inside the header, on and inside a record boundary and at the end; the tag check; identical zip packings. One end-to-end test per engine sends a file through a proxy that cuts the connection part way and checks that the download decrypts whole, on the Blob path and on Chromium's streamed path.
- Documents: SPEC sections 4 and 7, the threat model rows, an update to D015 and to D021 and D025, the S3 lifecycle rule in OPERATIONS.md, and the changelog.

## What it leaves out

- Resuming after the page closes or reloads, or on another device. That needs the secret, the owner token, the salt and the tags in IndexedDB and the same file picked again; keeping the secret in the browser changes the threat model on its own. tus-js-client keeps only the upload's URL, as a tus upload carries no key.
- Parts sent in parallel (tus concatenation, parallel S3 parts): one stream per file fills an uplink.
- A resumption taking over a transfer vaultd still runs, as a download token does (D014): the stall cutoff ends a dead request within a minute.
- Conformance with tus or the IETF draft, and their clients.
- Keeping an S3 tail under 5 MiB, as tusd's `.part` object does: a cut sends up to 5 MiB again.
- Uploads of unknown length, and files above the configured limit.

## Draft amendment to D015

Draft, not in force; D015 is unchanged until an entry of this form is added to it.

- Update (draft): a cut upload was lost: vaultd removed what had arrived, and the page's Try again made a new share and sent the file from its first byte, so at 20 Mbit/s a cut at 90% of a 1 GiB file threw away 6 min 27 s and took a further 1 GiB of the day's 4 GiB storage budget. vaultd now keeps what it has stored of a pending share, on disk in a partial file and on S3 as the parts of a multipart upload, reports it with `HEAD /api/v1/files/{id}/content` as `Upload-Offset`, and takes the rest with `PATCH` at that offset under the owner token, answering any other offset with 409 and the right one; a pending share is purged 4 hours after its creation, and no transfer runs past that, where an upload had to start within an hour of the create. While the page stays open it resumes a cut upload from that offset, waiting a second and then twice as long after each try that stored nothing, up to 30 seconds, as downloads do. It slices the ciphertext Blob, or seals the file again from the record that holds the offset with the same key and salt and compares each record's tag with the first pass, so a file changed on disk stops the upload before a nonce carries other data. An upload is not resumed after the page closes, and Try again still makes a new share.

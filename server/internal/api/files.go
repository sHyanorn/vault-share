package api

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/sHyanorn/vault-share/server/internal/audit"
	"github.com/sHyanorn/vault-share/server/internal/blob"
	"github.com/sHyanorn/vault-share/server/internal/health"
	"github.com/sHyanorn/vault-share/server/internal/store"
)

const (
	maxJSONBody  = 16 << 10
	maxMetaBytes = 4096
	minMetaBytes = 12 + 16 // IV and tag of an empty AES-GCM message
	// A ciphertext is at least the 21-byte header and a 17-byte empty last
	// record, see web/src/crypto/ece.ts.
	minCiphertextBytes = 38
	maxDownloads       = 100
	idBytes            = 16
	tokenBytes         = 32
	challengeTTL       = 2 * time.Minute
	downloadTokenTTL   = 5 * time.Minute
	// A transfer is cut off once transferGrace passes without progressBytes,
	// one record of the share format, moving, or once it has run
	// maxTransferTime: a file at the default limit of 1 GiB takes 2 h 23 min
	// at 1 Mbit/s. A client may have maxUploadsPerClient uploads and
	// maxDownloadsPerClient downloads in progress, about what its budgets
	// let it hold under the deadlines that came before (D014).
	transferGrace         = time.Minute
	progressBytes         = 64 << 10
	maxTransferTime       = 3 * time.Hour
	maxUploadsPerClient   = 20
	maxDownloadsPerClient = 75
	// tokenCheckEvery spaces the looks a running download takes at its token,
	// which the operator or the sender may take back (D052).
	tokenCheckEvery = 5 * time.Second
)

var expiryOptions = map[int64]bool{3600: true, 86400: true, 604800: true}

// transferRetryAfter is the Retry-After of a 429 for transfers in progress:
// the longest a transfer that moves nothing keeps its place.
var transferRetryAfter = strconv.Itoa(int(transferGrace / time.Second))

var encoding = base64.RawURLEncoding.Strict()

type files struct {
	store      *store.Store
	blobs      blob.Store
	audit      *audit.Recorder
	challenges *challenger
	locks      *lockouts
	storage    *limiterSet
	// accountUploads tells that every create has an account.
	accountUploads bool
	maxFileBytes   int64
	quota          int64
	now            func() time.Time
	log            *slog.Logger

	// transfers maps the hash of a download token to its running transfer.
	transfers sync.Map
	// uploads and downloads count each client's transfers in progress.
	uploads, downloads *inProgress
}

type createRequest struct {
	Size         int64  `json:"size"`
	Meta         string `json:"meta"`
	AuthKey      string `json:"auth_key"`
	ExpiresIn    int64  `json:"expires_in"`
	MaxDownloads int64  `json:"max_downloads"`
}

type createResponse struct {
	ID         string `json:"id"`
	OwnerToken string `json:"owner_token"`
	UploadURL  string `json:"upload_url"`
	ExpiresAt  int64  `json:"expires_at"`
}

// create registers an upload: the ciphertext size, the encrypted metadata and
// the key that will verify download challenges. The owner token it returns
// authorizes the content upload and early deletion.
func (h *files) create(w http.ResponseWriter, r *http.Request) {
	var req createRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	meta, err := encoding.DecodeString(req.Meta)
	switch {
	case err != nil || len(meta) < minMetaBytes || len(meta) > maxMetaBytes:
		writeError(w, http.StatusBadRequest, "invalid_request", "meta must be base64url of 28 to 4096 bytes")
		return
	case req.Size > h.maxFileBytes:
		writeError(w, http.StatusBadRequest, "too_large", "file exceeds the size limit")
		return
	case req.Size < minCiphertextBytes:
		writeError(w, http.StatusBadRequest, "invalid_request", "size is below the minimum ciphertext size")
		return
	case !expiryOptions[req.ExpiresIn]:
		writeError(w, http.StatusBadRequest, "invalid_request", "expires_in must be 3600, 86400 or 604800")
		return
	case req.MaxDownloads < 1 || req.MaxDownloads > maxDownloads:
		writeError(w, http.StatusBadRequest, "invalid_request", "max_downloads must be between 1 and 100")
		return
	}
	authKey, ok := decodeFixed(req.AuthKey, tokenBytes)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid_request", "auth_key must be base64url of 32 bytes")
		return
	}

	ctx := r.Context()
	id := encoding.EncodeToString(randomBytes(idBytes))
	// The store holds nothing under a new id. That it says so shows, before
	// anything is reserved or sent, that it answers (D054).
	if _, err := h.blobs.Has(ctx, id); err != nil {
		storageDown(w, h.log, "ask the storage", err)
		return
	}
	user := sessionFrom(ctx).user.ID
	budget, charge := h.budgetOf(ctx, user), store.Charge(req.Size, len(meta))
	if !h.spend(w, budget, charge) {
		return
	}

	now := h.now()
	owner := randomBytes(tokenBytes)
	f := store.File{
		ID:             id,
		SizeBytes:      req.Size,
		MetaCiphertext: meta,
		AuthKey:        authKey,
		OwnerTokenHash: hashToken(owner),
		DownloadsLeft:  req.MaxDownloads,
		ExpiresAt:      now.Add(time.Duration(req.ExpiresIn) * time.Second),
		CreatedAt:      now,
		// Set where uploads need an account: the record goes with it, also
		// when the page could not add it to My files (D049).
		UserID: user,
	}
	admission, err := h.store.CreateFile(ctx, f, h.quota, func() (int64, error) {
		// On a full disk the database takes no writes, so downloads would
		// fail too (D046).
		room, err := h.blobs.Room(ctx)
		return room - health.UploadReserveBytes, err
	})
	if err != nil {
		h.storage.give(budget, charge)
		internalError(w, h.log, "create file", err)
		return
	}
	if !admission.Created {
		h.storage.give(budget, charge)
		h.logRefusal(charge, admission)
		storageFull(w)
		return
	}
	h.audit.RecordCreated(ctx, id, user, clientFrom(ctx))
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, createResponse{
		ID:         id,
		OwnerToken: encoding.EncodeToString(owner),
		UploadURL:  "/api/v1/files/" + id + "/content",
		ExpiresAt:  f.ExpiresAt.Unix(),
	})
}

// accountBudget starts the key of a budget that is an account's. No address
// starts this way.
const accountBudget = "account|"

// budgetOf is the key of the storage budget that pays for a file of the
// account userID, or of none. An account that the operator let in has its
// own: an invitation makes one account, so nobody else gains a second
// budget. Everybody else shares the one of their address, since a stranger
// can open accounts there at will (D053).
func (h *files) budgetOf(ctx context.Context, userID int64) string {
	if h.accountUploads && userID != 0 {
		invited, err := h.store.Invited(ctx, userID)
		if err != nil {
			h.log.Error("look for the account's invitation", "err", err)
		}
		if invited {
			return accountBudget + strconv.FormatInt(userID, 10)
		}
	}
	return bucketFrom(ctx)
}

// spend takes n bytes from the storage budget, or answers 429 and whose
// budget it is.
func (h *files) spend(w http.ResponseWriter, budget string, n int64) bool {
	wait, ok := h.storage.take(budget, n)
	if ok {
		return true
	}
	w.Header().Set("Retry-After", retryAfter(wait))
	if strings.HasPrefix(budget, accountBudget) {
		writeError(w, http.StatusTooManyRequests, "account_budget", "the account's storage budget is used up, try again later")
	} else {
		writeError(w, http.StatusTooManyRequests, "rate_limited", "storage budget used up, try again later")
	}
	return false
}

// logRefusal tells the operator which limit a create of charge bytes met.
func (h *files) logRefusal(charge int64, a store.Admission) {
	if a.Used+charge > h.quota {
		h.log.Warn("upload refused: the quota is full", "needed", charge, "used", a.Used, "limit", h.quota)
		return
	}
	h.log.Warn("upload refused: the disk is full", "needed", charge, "room", max(a.Room, 0), "kept_free", health.UploadReserveBytes)
}

// upload streams the ciphertext to blob storage. The body must be exactly the
// size declared at creation, a file takes one upload at a time and is not
// deleted while it runs, and content is stored once.
func (h *files) upload(w http.ResponseWriter, r *http.Request) {
	f, ok := h.ownerFile(w, r)
	if !ok {
		return
	}
	// The purge removes a record still pending UploadGrace after its
	// creation, and no upload starts later, so no pending record outlives
	// UploadGrace and one transfer (D021).
	if !h.now().Before(f.CreatedAt.Add(store.UploadGrace)) {
		notFound(w, r)
		return
	}
	if r.ContentLength >= 0 && r.ContentLength != f.SizeBytes {
		writeError(w, http.StatusBadRequest, "invalid_request", "body size differs from the declared size")
		return
	}
	done, ok := h.uploads.start(bucketFrom(r.Context()))
	if !ok {
		w.Header().Set("Retry-After", transferRetryAfter)
		writeError(w, http.StatusTooManyRequests, "rate_limited", "too many uploads in progress")
		return
	}
	defer done()
	if !h.store.Claim(f.ID) {
		writeError(w, http.StatusConflict, "conflict", "an upload is already in progress")
		return
	}
	defer h.store.Release(f.ID)
	ctx := r.Context()
	// Nothing deletes a claimed record, so what is read now holds until the
	// upload ends.
	f, err := h.store.GetFile(ctx, f.ID)
	if err != nil {
		h.lookupError(w, r, "load file", err)
		return
	}
	if f.Uploaded {
		writeError(w, http.StatusConflict, "conflict", "content already uploaded")
		return
	}
	// What an earlier upload brought is written again, so it is charged again.
	if !h.spend(w, h.budgetOf(ctx, f.UserID), f.Received) {
		return
	}
	// The body has until the share expires, and at most maxTransferTime.
	left := f.ExpiresAt.Sub(h.now())
	body := newUploadBody(w, http.MaxBytesReader(w, r.Body, f.SizeBytes), min(left, maxTransferTime))
	err = h.blobs.Put(ctx, f.ID, f.SizeBytes, body)
	if err != nil {
		// Also when the client is gone: remove needs it for the budget.
		if err := h.store.SetReceived(context.WithoutCancel(ctx), f.ID, body.received); err != nil {
			h.log.Error("record what arrived", "id", f.ID, "err", err)
		}
	}
	switch {
	case errors.Is(err, blob.ErrExists):
		writeError(w, http.StatusConflict, "conflict", "content already uploaded")
		return
	case errors.Is(body.err, os.ErrDeadlineExceeded):
		switch {
		case !body.atEnd:
			writeError(w, http.StatusBadRequest, "stalled", "less than 64 KiB arrived in a minute")
		case left < maxTransferTime:
			writeError(w, http.StatusBadRequest, "expired", "the share expired before the upload finished")
		default:
			writeError(w, http.StatusBadRequest, "time_limit", "the upload took longer than 3 hours")
		}
		return
	case errors.Is(err, blob.ErrSize), body.err != nil:
		writeError(w, http.StatusBadRequest, "invalid_request", "body size differs from the declared size")
		return
	case errors.Is(err, syscall.ENOSPC), errors.Is(err, syscall.EDQUOT):
		h.log.Error("store content", "err", err)
		storageFull(w)
		return
	case err != nil:
		storageDown(w, h.log, "store content", err)
		return
	}
	// The content is stored; a client hanging up now must not leave the
	// record waiting for it.
	ctx = context.WithoutCancel(ctx)
	marked, err := h.store.MarkUploaded(ctx, f.ID, h.now())
	if err != nil {
		internalError(w, h.log, "mark uploaded", err)
		return
	}
	if !marked {
		// The account that holds the file ended during the upload, and the
		// file expired with it (D049). Should the delete fail, cleanup takes
		// the content.
		if err := h.blobs.Delete(ctx, f.ID); err != nil {
			h.log.Error("discard orphaned content", "id", f.ID, "err", err)
		}
		notFound(w, r)
		return
	}
	h.audit.Record(ctx, audit.FileUploaded, f.ID, clientFrom(ctx))
	w.WriteHeader(http.StatusNoContent)
}

type metaResponse struct {
	Meta          string `json:"meta"`
	Size          int64  `json:"size"`
	DownloadsLeft int64  `json:"downloads_left"`
	ExpiresAt     int64  `json:"expires_at"`
	Challenge     string `json:"challenge"`
}

// meta returns the encrypted metadata and a challenge to sign for download.
func (h *files) meta(w http.ResponseWriter, r *http.Request) {
	f, ok := h.liveFile(w, r)
	if !ok {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, metaResponse{
		Meta:          encoding.EncodeToString(f.MetaCiphertext),
		Size:          f.SizeBytes,
		DownloadsLeft: f.DownloadsLeft,
		ExpiresAt:     f.ExpiresAt.Unix(),
		Challenge:     encoding.EncodeToString(h.challenges.issue(f.ID, h.now().Add(challengeTTL))),
	})
}

type downloadRequest struct {
	Challenge string `json:"challenge"`
	Signature string `json:"signature"`
}

type downloadResponse struct {
	Token         string `json:"token"`
	DownloadsLeft int64  `json:"downloads_left"`
}

// download verifies the signed challenge, takes one download from the count
// and issues a token for the content, both in one transaction. The count is
// taken here, not when the stream finishes, so parallel requests cannot take
// more downloads than allowed (F48), and only once the store has shown that
// it has the content (D054).
func (h *files) download(w http.ResponseWriter, r *http.Request) {
	var req downloadRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	challenge, okChallenge := decodeFixed(req.Challenge, challengeBytes)
	signature, okSig := decodeFixed(req.Signature, sha256.Size)
	if !okChallenge || !okSig {
		writeError(w, http.StatusBadRequest, "invalid_request", "challenge and signature must be base64url of 32 bytes")
		return
	}
	f, ok := h.liveFile(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	now := h.now()
	client := clientFrom(ctx)
	bucket := bucketFrom(ctx)
	try, _ := h.locks.admit(bucket + "|" + f.ID)
	if try == nil {
		notFound(w, r)
		return
	}
	defer try.end()
	if !h.challenges.valid(f.ID, challenge, now) || !validSignature(f.AuthKey, challenge, signature) {
		h.audit.Record(ctx, audit.DownloadDenied, f.ID, client)
		if try.fail() {
			h.audit.Record(ctx, audit.ClientLocked, f.ID, client)
		}
		notFound(w, r)
		return
	}
	try.pass(false)
	found, err := h.blobs.Has(ctx, f.ID)
	if err != nil {
		storageDown(w, h.log, "ask the storage", err)
		return
	}
	if !found {
		h.log.Error("the storage has no content for a live file", "id", f.ID)
		notFound(w, r)
		return
	}
	token := randomBytes(tokenBytes)
	// The longest transfer on top, so that one cut off at its end can still
	// be resumed (D014).
	expires := now.Add(downloadTokenTTL + maxTransferTime)
	left, granted, err := h.store.GrantDownload(ctx, f.ID, hashToken(token), now, expires)
	if err != nil {
		internalError(w, h.log, "grant download", err)
		return
	}
	if !granted {
		notFound(w, r)
		return
	}
	h.audit.Record(ctx, audit.DownloadGranted, f.ID, client)
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, downloadResponse{
		Token:         encoding.EncodeToString(token),
		DownloadsLeft: left,
	})
}

// content streams the ciphertext for a download token, from the start or,
// for a transfer that was cut off, from the byte that `Range: bytes=N-` names.
// A token that is not valid costs no storage request, and a token serves one
// transfer at a time. The token is checked again just before the content is
// opened; a confirmation or an expiry in between leaves the open nothing to
// find, which answers 404, or a reader that still delivers the whole content
// to the token's holder. A transfer spends nothing: bytes the server has sent
// may still be lost in flight, so the token serves until its holder confirms
// the download (received) or it expires (D014).
func (h *files) content(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	token, ok := decodeFixed(r.URL.Query().Get("token"), tokenBytes)
	if !blob.ValidID(id) || !ok {
		notFound(w, r)
		return
	}
	ctx := r.Context()
	f, err := h.store.GetFile(ctx, id)
	if err != nil {
		h.lookupError(w, r, "load file", err)
		return
	}
	// Only a valid token gets the deadlines of a transfer.
	tokenHash := hashToken(token)
	if _, ok := h.tokenExpiry(w, r, id, tokenHash); !ok {
		return
	}
	t := newTransfer(w)
	// One transfer per token: a new request comes from the token's holder, so
	// it ends the transfer still running and waits for it to stop (D014).
	if prev, running := h.transfers.Swap(string(tokenHash), t); running {
		prev.(*transfer).end()
		<-prev.(*transfer).done
	}
	defer func() {
		t.mu.Lock()
		t.rc = nil
		t.mu.Unlock()
		h.transfers.CompareAndDelete(string(tokenHash), t)
		close(t.done)
	}()
	// The token may have been confirmed, or have expired, while the earlier
	// transfer stopped.
	expires, ok := h.tokenExpiry(w, r, id, tokenHash)
	if !ok {
		return
	}
	// A token that is gone before its time was taken back. One that expires
	// leaves the transfer to end by itself (D014).
	t.revoked = func() bool {
		_, err := h.store.DownloadTokenExpiry(ctx, id, tokenHash)
		return errors.Is(err, store.ErrNotFound) && h.now().Before(expires)
	}
	done, ok := h.downloads.start(bucketFrom(r.Context()))
	if !ok {
		w.Header().Set("Retry-After", transferRetryAfter)
		writeError(w, http.StatusTooManyRequests, "rate_limited", "too many downloads in progress")
		return
	}
	defer done()
	ranged := r.Header.Get("Range")
	start, ok := rangeStart(ranged, f.SizeBytes)
	if !ok {
		w.Header().Set("Content-Range", "bytes */"+strconv.FormatInt(f.SizeBytes, 10))
		writeError(w, http.StatusRequestedRangeNotSatisfiable, "invalid_range", "range must be bytes=N- with N below the content size")
		return
	}
	rc, err := h.blobs.Open(ctx, id, start)
	if errors.Is(err, blob.ErrNotFound) {
		notFound(w, r)
		return
	}
	if err != nil {
		storageDown(w, h.log, "open content", err)
		return
	}
	defer rc.Close()

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", "attachment")
	w.Header().Set("Content-Length", strconv.FormatInt(f.SizeBytes-start, 10))
	w.Header().Set("Cache-Control", "no-store")
	status := http.StatusOK
	if ranged != "" {
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, f.SizeBytes-1, f.SizeBytes))
		status = http.StatusPartialContent
	}
	w.WriteHeader(status)
	if _, err := io.Copy(t, rc); err != nil {
		h.log.Debug("download interrupted", "id", id, "err", err)
	}
}

// received spends a download token once its holder has the whole content,
// which the web client confirms after the last record has decrypted, and on
// the last permitted download removes the file. The count may have reached
// zero since the token was issued, for a download granted meanwhile, so
// every confirmation asks; burn removes nothing while downloads or tokens
// are left (F58). A token never confirmed expires, and cleanup removes the
// file the same way (D014).
func (h *files) received(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	token, ok := decodeFixed(r.URL.Query().Get("token"), tokenBytes)
	if !blob.ValidID(id) || !ok {
		notFound(w, r)
		return
	}
	// A confirmation that has arrived is carried out even if its client goes
	// away meanwhile, as a page closed right after the download does.
	ctx := context.WithoutCancel(r.Context())
	now := h.now()
	spent, err := h.store.ConsumeDownloadToken(ctx, id, hashToken(token), now)
	if err != nil {
		internalError(w, h.log, "consume download token", err)
		return
	}
	if !spent {
		notFound(w, r)
		return
	}
	h.audit.Record(ctx, audit.DownloadConfirmed, id, clientFrom(ctx))
	h.burn(ctx, id, now)
	w.WriteHeader(http.StatusNoContent)
}

// tokenExpiry returns when the download token expires, and answers 404 unless
// it can fetch the file now.
func (h *files) tokenExpiry(w http.ResponseWriter, r *http.Request, id string, tokenHash []byte) (time.Time, bool) {
	expires, err := h.store.DownloadTokenExpiry(r.Context(), id, tokenHash)
	if err != nil {
		h.lookupError(w, r, "check download token", err)
		return time.Time{}, false
	}
	if !h.now().Before(expires) {
		notFound(w, r)
		return time.Time{}, false
	}
	return expires, true
}

// transfer is a content download in progress. Its writes have transferGrace
// from the start and again after each progressBytes, and none goes past
// maxTransferTime from the start. Deadlines are wall-clock, hence time.Now.
type transfer struct {
	w     http.ResponseWriter
	stop  time.Time
	moved int           // bytes written since the deadline was extended
	done  chan struct{} // closed when the handler returns
	// revoked reports whether the token was taken back; checked is the last
	// time it was asked.
	revoked func() bool
	checked time.Time

	mu sync.Mutex
	rc *http.ResponseController // nil once the transfer has ended or returned
}

func newTransfer(w http.ResponseWriter) *transfer {
	now := time.Now()
	t := &transfer{w: w, stop: now.Add(maxTransferTime), done: make(chan struct{}), checked: now,
		rc: http.NewResponseController(w)}
	// The server's read timeout would cancel the request while it writes.
	_ = t.rc.SetReadDeadline(t.stop)
	t.extend()
	return t
}

func (t *transfer) Write(p []byte) (int, error) {
	n, err := t.w.Write(p)
	if t.moved += n; t.moved >= progressBytes {
		t.moved = 0
		if now := time.Now(); now.Sub(t.checked) >= tokenCheckEvery {
			t.checked = now
			if t.revoked() {
				return n, errRevoked
			}
		}
		t.extend()
	}
	return n, err
}

var errRevoked = errors.New("the download token was taken back")

// extend gives the writes transferGrace more, unless the transfer has ended.
func (t *transfer) extend() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.rc != nil {
		_ = t.rc.SetWriteDeadline(time.Now().Add(min(transferGrace, time.Until(t.stop))))
	}
}

// end makes the transfer's next write fail, also one blocked on a client
// that went silent, and keeps extend from undoing that; once the handler
// has returned it does nothing.
func (t *transfer) end() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.rc != nil {
		_ = t.rc.SetWriteDeadline(time.Now())
		t.rc = nil
	}
}

// rangeStart reads a Range header of the one form a resumed download sends,
// bytes=N- with N inside the content, and returns N; no header means 0.
func rangeStart(header string, size int64) (int64, bool) {
	if header == "" {
		return 0, true
	}
	first, ok := strings.CutPrefix(header, "bytes=")
	first, dash := strings.CutSuffix(first, "-")
	n, err := strconv.ParseUint(first, 10, 63)
	return int64(n), ok && dash && err == nil && int64(n) < size
}

// burn removes a file whose downloads are used up, unless another download
// token is still pending for it, and otherwise does nothing. The record goes first so the content can
// never be taken from a download in progress; a failed content deletion is
// logged, and cleanup deletes the content once it finds no record for it.
func (h *files) burn(ctx context.Context, id string, now time.Time) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	deleted, err := h.store.DeleteIfBurned(ctx, id, now)
	if err != nil {
		h.log.Error("delete burned record", "id", id, "err", err)
		return
	}
	if !deleted {
		return
	}
	h.audit.Record(ctx, audit.FileUsedUp, id, audit.Client{})
	if err := h.blobs.Delete(ctx, id); err != nil {
		h.log.Error("delete burned content", "id", id, "err", err)
	}
}

// remove deletes the file early with the owner token. A record whose content
// did not arrive whole gives its client budget back (D021).
func (h *files) remove(w http.ResponseWriter, r *http.Request) {
	f, ok := h.ownerFile(w, r)
	if !ok {
		return
	}
	// While its upload runs a file stays, or the bytes in flight would no
	// longer count against the quota.
	if !h.store.Claim(f.ID) {
		writeError(w, http.StatusConflict, "conflict", "an upload is in progress")
		return
	}
	defer h.store.Release(f.ID)
	ctx := r.Context()
	// An upload or another delete may have ended since the lookup.
	f, err := h.store.GetFile(ctx, f.ID)
	if err != nil {
		h.lookupError(w, r, "load file", err)
		return
	}
	if err := h.blobs.Delete(ctx, f.ID); err != nil {
		storageDown(w, h.log, "delete content", err)
		return
	}
	if err := h.store.DeleteFile(ctx, f.ID); err != nil {
		internalError(w, h.log, "delete file", err)
		return
	}
	h.storage.give(h.budgetOf(ctx, f.UserID), unspent(f, h.now()))
	h.audit.Record(ctx, audit.FileDeleted, f.ID, clientFrom(ctx))
	w.WriteHeader(http.StatusNoContent)
}

// unspent is the budget a deleted record gives back: the content that never
// arrived, less for each minute the record held its place in the quota and
// nothing after UploadGrace. Without that factor a client that sends nothing
// could hold its whole budget all day by reserving it anew (D021).
func unspent(f store.File, now time.Time) int64 {
	left := 1 - now.Sub(f.CreatedAt).Seconds()/store.UploadGrace.Seconds()
	if f.Uploaded || left <= 0 {
		return 0
	}
	return int64(float64(f.SizeBytes-f.Received) * min(left, 1))
}

// liveFile loads the file named in the path if it can be downloaded now.
func (h *files) liveFile(w http.ResponseWriter, r *http.Request) (store.File, bool) {
	id := chi.URLParam(r, "id")
	if !blob.ValidID(id) {
		notFound(w, r)
		return store.File{}, false
	}
	f, err := h.store.GetFile(r.Context(), id)
	if err != nil {
		h.lookupError(w, r, "load file", err)
		return store.File{}, false
	}
	if !f.Live(h.now()) {
		notFound(w, r)
		return store.File{}, false
	}
	return f, true
}

// ownerFile loads the unexpired file named in the path if the bearer token is
// its owner token. Every failure is a 404, so nothing reveals whether an id exists.
func (h *files) ownerFile(w http.ResponseWriter, r *http.Request) (store.File, bool) {
	id := chi.URLParam(r, "id")
	bearer, hasBearer := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	token, okToken := decodeFixed(bearer, tokenBytes)
	if !blob.ValidID(id) || !hasBearer || !okToken {
		notFound(w, r)
		return store.File{}, false
	}
	f, err := h.store.GetFile(r.Context(), id)
	if err != nil {
		h.lookupError(w, r, "load file", err)
		return store.File{}, false
	}
	if !hmac.Equal(hashToken(token), f.OwnerTokenHash) || !h.now().Before(f.ExpiresAt) {
		notFound(w, r)
		return store.File{}, false
	}
	return f, true
}

// decodeJSON reads a body of one JSON value into v, with nothing after it
// but white space (F67), and answers 400 otherwise.
func decodeJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxJSONBody))
	dec.DisallowUnknownFields()
	err := dec.Decode(v)
	if err == nil {
		if _, next := dec.Token(); next != io.EOF {
			err = errors.New("data after the JSON value")
		}
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "malformed JSON body")
		return false
	}
	return true
}

// storageFull answers that the quota or the disk has no room.
func storageFull(w http.ResponseWriter) {
	writeError(w, http.StatusServiceUnavailable, "capacity", "storage is full, try again later")
}

// storageDown logs err and answers that the blob store failed or did not
// answer, which passes, where a 404 would say that the file is gone.
func storageDown(w http.ResponseWriter, log *slog.Logger, what string, err error) {
	log.Error(what, "err", err)
	writeError(w, http.StatusServiceUnavailable, "storage_unavailable", "the storage does not answer, try again later")
}

func (h *files) lookupError(w http.ResponseWriter, r *http.Request, what string, err error) {
	if errors.Is(err, store.ErrNotFound) {
		notFound(w, r)
		return
	}
	internalError(w, h.log, what, err)
}

// uploadBody reads an upload's body. It has transferGrace from the start and
// again after each progressBytes, and none goes past the end of the time the
// upload has; the response may take transferGrace more. It remembers whether
// the body itself failed, so a storage error is not reported as the client's
// fault. Deadlines are wall-clock, hence time.Now.
type uploadBody struct {
	r        io.Reader
	rc       *http.ResponseController
	end      time.Time
	received int64
	moved    int // bytes read since the deadline was extended
	err      error
	atEnd    bool // whether the deadline is end
}

func newUploadBody(w http.ResponseWriter, r io.Reader, limit time.Duration) *uploadBody {
	b := &uploadBody{r: r, rc: http.NewResponseController(w), end: time.Now().Add(limit)}
	_ = b.rc.SetWriteDeadline(b.end.Add(transferGrace))
	b.extend()
	return b
}

// extend gives the body transferGrace more, up to end.
func (b *uploadBody) extend() {
	left := time.Until(b.end)
	b.atEnd = left <= transferGrace
	_ = b.rc.SetReadDeadline(time.Now().Add(min(transferGrace, left)))
}

func (b *uploadBody) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	b.received += int64(n)
	if b.moved += n; b.moved >= progressBytes {
		b.moved = 0
		b.extend()
	}
	if err != nil && err != io.EOF {
		b.err = err
	}
	return n, err
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand never fails on supported platforms
	}
	return b
}

// validSignature reports whether signature is the HMAC-SHA256 of challenge
// under the file's auth key, in constant time.
func validSignature(authKey, challenge, signature []byte) bool {
	mac := hmac.New(sha256.New, authKey)
	mac.Write(challenge)
	return hmac.Equal(mac.Sum(nil), signature)
}

func hashToken(token []byte) []byte {
	sum := sha256.Sum256(token)
	return sum[:]
}

func decodeFixed(s string, n int) ([]byte, bool) {
	b, err := encoding.DecodeString(s)
	return b, err == nil && len(b) == n
}

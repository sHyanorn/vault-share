package api

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/sHyanorn/vault-share/server/internal/blob"
	"github.com/sHyanorn/vault-share/server/internal/store"
)

// resumeSize is the content size of the tests below: large enough that the
// half after a pause takes many writes, so a hung-up client makes one fail.
const resumeSize = maxTestFileBytes

// pausedBlobs holds the first content download after cut bytes, closing
// paused, until release is closed, and closes ended once the handler has
// closed its reader. Later downloads pass through.
type pausedBlobs struct {
	blob.Store
	cut     int
	once    sync.Once
	paused  chan struct{}
	release chan struct{}
	ended   chan struct{}
}

func (p *pausedBlobs) Open(ctx context.Context, id string, offset int64) (io.ReadCloser, error) {
	rc, err := p.Store.Open(ctx, id, offset)
	first := false
	p.once.Do(func() { first = true })
	if err != nil || !first {
		return rc, err
	}
	return &pausedReader{ReadCloser: rc, blobs: p, left: p.cut}, nil
}

type pausedReader struct {
	io.ReadCloser
	blobs *pausedBlobs
	left  int // bytes before the pause; negative once past it
}

func (r *pausedReader) Read(p []byte) (int, error) {
	if r.left == 0 {
		close(r.blobs.paused)
		<-r.blobs.release
		r.left = -1
	}
	if r.left > 0 && len(p) > r.left {
		p = p[:r.left]
	}
	n, err := r.ReadCloser.Read(p)
	if r.left > 0 {
		r.left -= n
	}
	return n, err
}

func (r *pausedReader) Close() error {
	defer close(r.blobs.ended)
	return r.ReadCloser.Close()
}

func newPausedEnv(t *testing.T) (*env, *pausedBlobs) {
	t.Helper()
	paused := &pausedBlobs{cut: resumeSize / 2, paused: make(chan struct{}),
		release: make(chan struct{}), ended: make(chan struct{})}
	e := newEnvWith(t, func(o *Options) {
		paused.Store = o.Blobs
		o.Blobs = paused
	})
	return e, paused
}

// cutDownload starts the first transfer with token, resets the connection
// after the first half of the content as a dropped network would, and returns
// what arrived once the server has ended the transfer. When that half does
// not arrive within 10 s, as when a token spent in the middle leaves bytes
// in the handler's buffers while the transfer is paused, it fails and says
// whether the token is still valid.
func cutDownload(t *testing.T, e *env, paused *pausedBlobs, id, token string) []byte {
	t.Helper()
	// Closing the server waits for the paused handler, so a failure lets it go.
	release := sync.OnceFunc(func() { close(paused.release) })
	defer release()
	conn, err := net.Dial("tcp", e.srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	fmt.Fprintf(conn, "GET /api/v1/files/%s/content?token=%s HTTP/1.1\r\nHost: %s\r\n\r\n", id, token, testHost)
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("first transfer: %d", resp.StatusCode)
	}
	got := make([]byte, paused.cut)
	if n, err := io.ReadFull(resp.Body, got); err != nil {
		raw, _ := encoding.DecodeString(token)
		expires, _ := e.store.DownloadTokenExpiry(context.Background(), id, hashToken(raw))
		t.Fatalf("first transfer: %d of the %d bytes before the cut arrived (%v); token expires %v", n, paused.cut, err, expires)
	}
	// A reset, unlike the HTTP client's close, is in effect when Close
	// returns, so the server's next write fails.
	if err := conn.(*net.TCPConn).SetLinger(0); err != nil {
		t.Fatal(err)
	}
	conn.Close()
	release()
	<-paused.ended
	return got
}

// contentFrom fetches the content with token and a Range header.
func (e *env) contentFrom(id, token string, from int) (int, []byte, http.Header) {
	e.t.Helper()
	req, err := http.NewRequest(http.MethodGet, e.srv.URL+"/api/v1/files/"+id+"/content?token="+token, nil)
	if err != nil {
		e.t.Fatal(err)
	}
	req.Header.Set("Range", fmt.Sprintf("bytes=%d-", from))
	resp, err := e.srv.Client().Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, data, resp.Header
}

func TestCutDownloadResumesWithItsToken(t *testing.T) {
	e, paused := newPausedEnv(t)
	sh := e.shared(resumeSize, 1, 3600)
	dl, status := e.token(sh)
	if status != http.StatusOK {
		t.Fatalf("token: %d", status)
	}
	first := cutDownload(t, e, paused, sh.id, dl.Token)

	status, rest, headers := e.contentFrom(sh.id, dl.Token, len(first))
	if status != http.StatusPartialContent {
		t.Fatalf("resume with the same token: %d, want 206", status)
	}
	want := fmt.Sprintf("bytes %d-%d/%d", len(first), resumeSize-1, resumeSize)
	if got := headers.Get("Content-Range"); got != want {
		t.Errorf("Content-Range = %q, want %q", got, want)
	}
	if got := headers.Get("Content-Length"); got != fmt.Sprint(resumeSize-len(first)) {
		t.Errorf("Content-Length = %q", got)
	}
	if !bytes.Equal(append(first, rest...), sh.content) {
		t.Error("the cut transfer and its resumption do not join into the content")
	}
}

// The server cannot tell bytes in its socket buffers, or a proxy's, from
// bytes the recipient holds. Here it sends the whole of a 1 MiB file, and the
// recipient keeps only the first record, as when the network breaks after
// it: the token resumes the rest until the recipient confirms (D014).
func TestDownloadResumesUntilConfirmed(t *testing.T) {
	e := newEnv(t)
	sh := e.shared(maxTestFileBytes, 1, 3600)
	dl, _ := e.token(sh)
	status, sent, _ := e.content(sh.id, dl.Token)
	if status != http.StatusOK || !bytes.Equal(sent, sh.content) {
		t.Fatalf("download: %d, %d bytes", status, len(sent))
	}
	first := sent[:progressBytes]

	status, rest, _ := e.contentFrom(sh.id, dl.Token, len(first))
	if status != http.StatusPartialContent {
		t.Fatalf("resume of a transfer whose end was lost in flight: %d, want 206", status)
	}
	if !bytes.Equal(append(first, rest...), sh.content) {
		t.Error("the first record and the resumption do not join into the content")
	}
	if !e.blobExists(sh.id) {
		t.Fatal("content removed before the download was confirmed")
	}

	if status := e.received(sh.id, dl.Token); status != http.StatusNoContent {
		t.Fatalf("confirmation: %d, want 204", status)
	}
	if status, _, _ := e.contentFrom(sh.id, dl.Token, len(first)); status != http.StatusNotFound {
		t.Errorf("resume after the confirmation: %d, want 404", status)
	}
	if status := e.received(sh.id, dl.Token); status != http.StatusNotFound {
		t.Errorf("second confirmation: %d, want 404", status)
	}
	if e.blobExists(sh.id) {
		t.Error("content survived the confirmation of the last download")
	}
	if _, err := e.store.GetFile(context.Background(), sh.id); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("record survived the confirmation of the last download: %v", err)
	}
}

// A confirmation that has reached vaultd is carried out when its client
// hangs up while it waits for the database, as a page closed right after the
// download does: the token is spent and the file removed (D014).
func TestConfirmationOutlivesItsClient(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.db")
	st, err := store.Open(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	e := newEnvWith(t, func(o *Options) { o.Store = st })
	sh := e.shared(1000, 1, 3600)
	dl, _ := e.token(sh)
	if status, _, _ := e.content(sh.id, dl.Token); status != http.StatusOK {
		t.Fatalf("download: %d", status)
	}

	// Another writer holds the database's write lock for a moment.
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(5000)&_txlock=immediate")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	tx, err := db.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodDelete,
		e.srv.URL+"/api/v1/files/"+sh.id+"/content?token="+dl.Token, nil)
	if resp, err := e.srv.Client().Do(req); err == nil {
		resp.Body.Close()
		t.Fatalf("confirmation answered %d while the write lock was held", resp.StatusCode)
	}
	time.Sleep(200 * time.Millisecond) // the server sees the hang-up
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}

	raw, _ := encoding.DecodeString(dl.Token)
	valid := true
	for end := time.Now().Add(5 * time.Second); valid && time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		_, err := st.DownloadTokenExpiry(context.Background(), sh.id, hashToken(raw))
		if valid = err == nil; !valid && !errors.Is(err, store.ErrNotFound) {
			t.Fatal(err)
		}
	}
	if valid {
		t.Fatal("token still valid 5 s after a confirmation that reached vaultd and lost its client")
	}
	if status, _, _ := e.content(sh.id, dl.Token); status != http.StatusNotFound {
		t.Errorf("content after the confirmation: %d, want 404", status)
	}
	if e.blobExists(sh.id) {
		t.Error("content survived the confirmation of the last download")
	}
}

// memS3 answers the S3 requests of vaultd from memory, and counts the bytes
// of content it sends and the Range of each content request.
type memS3 struct {
	mu      sync.Mutex
	objects map[string][]byte
	ranges  []string
	sent    int
	// broken makes every answer a 500.
	broken bool
}

func (m *memS3) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := r.URL.Path
	switch {
	case m.broken:
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusInternalServerError)
	case r.Method == http.MethodHead, r.URL.Query().Has("versioning"):
		// The bucket is there, without versioning.
	case r.Method == http.MethodPut:
		if _, ok := m.objects[key]; ok && r.Header.Get("If-None-Match") == "*" {
			w.WriteHeader(http.StatusPreconditionFailed)
			io.WriteString(w, `<Error><Code>PreconditionFailed</Code><Message>exists</Message></Error>`)
			return
		}
		m.objects[key], _ = io.ReadAll(r.Body)
		w.Header().Set("ETag", `"etag"`)
	case r.Method == http.MethodDelete:
		delete(m.objects, key)
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodGet:
		data, ok := m.objects[key]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			io.WriteString(w, `<Error><Code>NoSuchKey</Code><Message>missing</Message></Error>`)
			return
		}
		m.ranges = append(m.ranges, r.Header.Get("Range"))
		from, to := 0, len(data)-1
		if n, _ := fmt.Sscanf(r.Header.Get("Range"), "bytes=%d-%d", &from, &to); n > 0 {
			w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", from, to, len(data)))
			w.WriteHeader(http.StatusPartialContent)
		}
		n, _ := w.Write(data[from : to+1])
		m.sent += n
	}
}

func newS3Env(t *testing.T) (*env, *memS3) {
	t.Helper()
	fake := &memS3{objects: map[string][]byte{}}
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)
	s3, err := blob.NewS3(context.Background(), blob.S3Config{Endpoint: srv.URL, Region: "us-east-1", Bucket: "vault",
		AccessKeyID: "k", SecretAccessKey: "s", PathStyle: true})
	if err != nil {
		t.Fatal(err)
	}
	return newEnvWith(t, func(o *Options) { o.Blobs = s3 }), fake
}

// While the storage fails, nobody loses a download to it, and everybody is
// told that it is the storage (D054).
func TestAStorageThatFailsCostsNoDownload(t *testing.T) {
	e, fake := newS3Env(t)
	sh, waiting := e.shared(1000, 1, 3600), e.create(1000, 1, 3600)
	set := func(change func()) {
		fake.mu.Lock()
		defer fake.mu.Unlock()
		change()
	}
	refused := func(what, method, path string, body any, owner string) {
		t.Helper()
		status, answer := e.request(method, path, body, map[string]string{"Authorization": "Bearer " + owner}, nil)
		if status != http.StatusServiceUnavailable || errorCode(answer) != "storage_unavailable" {
			t.Errorf("%s: %d %s, want 503 storage_unavailable", what, status, answer)
		}
	}
	set(func() { fake.broken = true })
	m, _ := e.meta(sh.id)
	refused("download", http.MethodPost, "/api/v1/files/"+sh.id+"/download", downloadRequest{m.Challenge, sign(sh.authKey, m.Challenge)}, "")
	refused("create", http.MethodPost, "/api/v1/files", validCreate(1000), "")
	refused("upload", http.MethodPut, "/api/v1/files/"+waiting.id+"/content", waiting.content, waiting.owner)
	refused("delete", http.MethodDelete, "/api/v1/files/"+sh.id, nil, sh.owner)
	set(func() { fake.broken = false })

	if status := e.upload(waiting, waiting.owner, waiting.content); status != http.StatusNoContent {
		t.Errorf("the same upload once the storage is back: %d", status)
	}
	dl, status := e.token(sh)
	if status != http.StatusOK || dl.DownloadsLeft != 0 {
		t.Fatalf("the one download once the storage is back: %d", status)
	}
	if status, body, _ := e.content(sh.id, dl.Token); status != http.StatusOK || !bytes.Equal(body, sh.content) {
		t.Errorf("content: %d, %d bytes", status, len(body))
	}

	// Content that the storage says it does not have is gone, and is still
	// not worth a download.
	set(func() { clear(fake.objects) })
	if _, status := e.token(waiting); status != http.StatusNotFound {
		t.Errorf("download of lost content: %d", status)
	}
	if m, _ := e.meta(waiting.id); m.DownloadsLeft != 1 {
		t.Errorf("%d downloads left after a refused one, want 1", m.DownloadsLeft)
	}
}

// A resumption reads the content from S3 at its offset, so a large one does
// not first read and drop what the client has, while its deadline runs.
func TestResumptionReadsS3FromItsOffset(t *testing.T) {
	e, fake := newS3Env(t)
	sh := e.shared(maxTestFileBytes, 1, 3600)
	dl, _ := e.token(sh)
	fake.mu.Lock()
	// The question before the grant costs one byte (D054).
	if fake.sent != 1 {
		t.Errorf("S3 sent %d bytes for a grant, want 1", fake.sent)
	}
	fake.ranges, fake.sent = nil, 0
	fake.mu.Unlock()
	from := maxTestFileBytes - progressBytes
	status, rest, _ := e.contentFrom(sh.id, dl.Token, from)
	if status != http.StatusPartialContent || !bytes.Equal(rest, sh.content[from:]) {
		t.Fatalf("resumption: %d, %d bytes; want 206 and the content from byte %d", status, len(rest), from)
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if want := fmt.Sprintf("bytes=%d-", from); len(fake.ranges) != 1 || fake.ranges[0] != want {
		t.Errorf("content requests to S3 with Range %q, want one with %q", fake.ranges, want)
	}
	if fake.sent != len(rest) {
		t.Errorf("S3 sent %d bytes for a resumption of %d", fake.sent, len(rest))
	}
}

// smallBuffers makes a server's writes block once a few KiB wait for a
// client that does not read.
type smallBuffers struct{ net.Listener }

func (l smallBuffers) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		_ = c.(*net.TCPConn).SetWriteBuffer(16 << 10)
	}
	return c, err
}

func TestNewRedemptionTakesOverTheTransfer(t *testing.T) {
	e := newEnv(t)
	slow := httptest.NewUnstartedServer(e.srv.Config.Handler)
	slow.Listener = smallBuffers{slow.Listener}
	slow.Start()
	t.Cleanup(slow.Close)
	sh := e.shared(resumeSize, 1, 3600)
	dl, _ := e.token(sh)

	// The first transfer's client stops reading after 1000 bytes, as one
	// whose network went silent, so the server's writes block.
	conn, err := net.Dial("tcp", slow.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.(*net.TCPConn).SetReadBuffer(16 << 10)
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	fmt.Fprintf(conn, "GET /api/v1/files/%s/content?token=%s HTTP/1.1\r\nHost: %s\r\n\r\n", sh.id, dl.Token, testHost)
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	first := make([]byte, 1000)
	if _, err := io.ReadFull(resp.Body, first); err != nil {
		t.Fatal(err)
	}

	began := time.Now()
	status, rest, _ := e.contentFrom(sh.id, dl.Token, len(first))
	if status != http.StatusPartialContent {
		t.Fatalf("takeover: %d, want 206", status)
	}
	if waited := time.Since(began); waited > transferGrace {
		t.Errorf("takeover waited %v for the first transfer to stop", waited)
	}
	if !bytes.Equal(append(first, rest...), sh.content) {
		t.Error("the first transfer and the one that took over do not join into the content")
	}
	tail, _ := io.ReadAll(resp.Body)
	if len(first)+len(tail) == resumeSize {
		t.Error("the first transfer went on after the takeover")
	}
}

// closeHook runs hook when the reader of the first content download closes,
// which is before the request that took the transfer over goes on.
type closeHook struct {
	blob.Store
	once sync.Once
	hook func()
}

func (c *closeHook) Open(ctx context.Context, id string, offset int64) (io.ReadCloser, error) {
	rc, err := c.Store.Open(ctx, id, offset)
	if err == nil {
		c.once.Do(func() { rc = &hookedReader{ReadCloser: rc, hook: c.hook} })
	}
	return rc, err
}

type hookedReader struct {
	io.ReadCloser
	hook func()
}

func (r *hookedReader) Close() error {
	r.hook()
	return r.ReadCloser.Close()
}

// The token is confirmed while the request that takes a transfer over waits
// for it to stop. The file has another download left, so its content is
// still there to be found.
func TestTakeoverChecksTheTokenAgain(t *testing.T) {
	blobs := &closeHook{}
	e := newEnvWith(t, func(o *Options) {
		blobs.Store = o.Blobs
		o.Blobs = blobs
	})
	slow := httptest.NewUnstartedServer(e.srv.Config.Handler)
	slow.Listener = smallBuffers{slow.Listener}
	slow.Start()
	t.Cleanup(slow.Close)
	sh := e.shared(resumeSize, 2, 3600)
	dl, _ := e.token(sh)
	confirmed := 0
	blobs.hook = func() { confirmed = e.received(sh.id, dl.Token) }

	// The first transfer's client reads only the headers, so the server's
	// writes block until the second request ends them.
	conn, err := net.Dial("tcp", slow.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.(*net.TCPConn).SetReadBuffer(16 << 10)
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	fmt.Fprintf(conn, "GET /api/v1/files/%s/content?token=%s HTTP/1.1\r\nHost: %s\r\n\r\n", sh.id, dl.Token, testHost)
	if _, err := http.ReadResponse(bufio.NewReader(conn), nil); err != nil {
		t.Fatal(err)
	}

	status, body, _ := e.content(sh.id, dl.Token)
	if confirmed != http.StatusNoContent {
		t.Fatalf("confirmation during the takeover: %d", confirmed)
	}
	if status != http.StatusNotFound {
		t.Errorf("takeover with a token confirmed meanwhile: %d and %d bytes, want 404", status, len(body))
	}
}

// A client that never confirms, as those of 1.0.1 and before, leaves the
// file until its token expires, and cleanup then removes it (D014).
func TestUnconfirmedDownloadIsPurgedWhenItsTokenExpires(t *testing.T) {
	e := newEnv(t)
	sh := e.shared(1000, 1, 3600)
	dl, _ := e.token(sh)
	if status, body, _ := e.content(sh.id, dl.Token); status != http.StatusOK || !bytes.Equal(body, sh.content) {
		t.Fatalf("download: %d, %d bytes", status, len(body))
	}
	ctx := context.Background()
	if err := e.job.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if !e.blobExists(sh.id) {
		t.Fatal("content removed before its download was confirmed")
	}

	// The token is valid for 5 minutes and the longest a transfer may run.
	e.advance(downloadTokenTTL + maxTransferTime - time.Second)
	if err := e.job.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if !e.blobExists(sh.id) {
		t.Fatal("content removed while its token was valid")
	}

	e.advance(2 * time.Second)
	if err := e.job.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if e.blobExists(sh.id) {
		t.Error("content survived the expiry of its last token")
	}
	if _, err := e.store.GetFile(ctx, sh.id); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("record survived the expiry of its last token: %v", err)
	}
	if status, _, _ := e.contentFrom(sh.id, dl.Token, 500); status != http.StatusNotFound {
		t.Errorf("resume after the token expired: %d, want 404", status)
	}
}

func TestRangesOtherThanAResumptionAreRefused(t *testing.T) {
	e := newEnv(t)
	sh := e.shared(1000, 1, 3600)
	dl, _ := e.token(sh)
	for _, header := range []string{"bytes=1000-", "bytes=0-99", "bytes=-100", "bytes=+5-", "bytes=x-", "bytes=0-,5-", "items=0-"} {
		req, _ := http.NewRequest(http.MethodGet, e.srv.URL+"/api/v1/files/"+sh.id+"/content?token="+dl.Token, nil)
		req.Header.Set("Range", header)
		resp, err := e.srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusRequestedRangeNotSatisfiable || resp.Header.Get("Content-Range") != "bytes */1000" {
			t.Errorf("%q: %d, Content-Range %q", header, resp.StatusCode, resp.Header.Get("Content-Range"))
		}
	}
	if status, body, _ := e.contentFrom(sh.id, dl.Token, 999); status != http.StatusPartialContent || !bytes.Equal(body, sh.content[999:]) {
		t.Errorf("last byte: %d, %d bytes", status, len(body))
	}
}

// A token that was never issued gets no longer deadline than any other
// request, here one that announces a body it never sends.
func TestUnknownTokenKeepsTheReadTimeout(t *testing.T) {
	e := newEnv(t)
	srv := httptest.NewUnstartedServer(e.srv.Config.Handler)
	srv.Config.ReadTimeout = time.Second
	srv.Start()
	t.Cleanup(srv.Close)
	sh := e.shared(resumeSize, 1, 3600)

	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	token := encoding.EncodeToString(randomBytes(tokenBytes))
	fmt.Fprintf(conn, "GET /api/v1/files/%s/content?token=%s HTTP/1.1\r\nHost: %s\r\nContent-Length: 1000\r\n\r\n", sh.id, token, testHost)
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("unknown token: no answer within 10 s, with a read timeout of 1 s: %v", err)
	}
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("unknown token: %d, want 404", resp.StatusCode)
	}
}

// Whoever acts on a report ends the downloads that run too (D052). A token
// that only expires leaves its transfer to end by itself (D014).
func TestATokenTakenBackEndsItsTransfer(t *testing.T) {
	for _, tc := range []struct {
		name string
		end  func(e *env, id string) error
		cut  bool
	}{
		{"by the operator", func(e *env, id string) error {
			_, err := e.store.EndFile(context.Background(), id, e.clock())
			return err
		}, true},
		{"expired", func(e *env, _ string) error {
			e.advance(downloadTokenTTL + maxTransferTime)
			return e.job.Run(context.Background())
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			slow := httptest.NewUnstartedServer(e.srv.Config.Handler)
			slow.Listener = smallBuffers{slow.Listener}
			slow.Start()
			t.Cleanup(slow.Close)
			sh := e.shared(resumeSize, 1, 3600)
			dl, _ := e.token(sh)
			conn, err := net.Dial("tcp", slow.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.(*net.TCPConn).SetReadBuffer(16 << 10)
			fmt.Fprintf(conn, "GET /api/v1/files/%s/content?token=%s HTTP/1.1\r\nHost: %s\r\n\r\n", sh.id, dl.Token, testHost)
			resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := tc.end(e, sh.id); err != nil {
				t.Fatal(err)
			}
			time.Sleep(tokenCheckEvery) // while the server's writes block
			got, err := io.ReadAll(resp.Body)
			if cut := err != nil && len(got) < resumeSize/2; cut != tc.cut {
				t.Errorf("%d of %d bytes arrived (%v), want the transfer cut: %v", len(got), resumeSize, err, tc.cut)
			}
			if status, _, _ := e.content(sh.id, dl.Token); status != http.StatusNotFound {
				t.Errorf("the token fetches the content again: %d", status)
			}
		})
	}
}

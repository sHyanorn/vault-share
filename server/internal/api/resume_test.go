package api

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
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

func (p *pausedBlobs) Open(ctx context.Context, id string) (io.ReadCloser, error) {
	rc, err := p.Store.Open(ctx, id)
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
// what arrived once the server has ended the transfer.
func cutDownload(t *testing.T, e *env, paused *pausedBlobs, id, token string) []byte {
	t.Helper()
	conn, err := net.Dial("tcp", e.srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprintf(conn, "GET /api/v1/files/%s/content?token=%s HTTP/1.1\r\nHost: %s\r\n\r\n", id, token, testHost)
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("first transfer: %d", resp.StatusCode)
	}
	got := make([]byte, paused.cut)
	if _, err := io.ReadFull(resp.Body, got); err != nil {
		t.Fatal(err)
	}
	// A reset, unlike the HTTP client's close, is in effect when Close
	// returns, so the server's next write fails.
	if err := conn.(*net.TCPConn).SetLinger(0); err != nil {
		t.Fatal(err)
	}
	conn.Close()
	close(paused.release)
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

func TestFinishedTransferSpendsTheToken(t *testing.T) {
	e, paused := newPausedEnv(t)
	sh := e.shared(resumeSize, 1, 3600)
	dl, _ := e.token(sh)
	first := cutDownload(t, e, paused, sh.id, dl.Token)
	if status, _, _ := e.contentFrom(sh.id, dl.Token, len(first)); status != http.StatusPartialContent {
		t.Fatalf("resume: %d, want 206", status)
	}

	if status, _, _ := e.content(sh.id, dl.Token); status != http.StatusNotFound {
		t.Errorf("token after a transfer that reached the end: %d, want 404", status)
	}
	if status, _, _ := e.contentFrom(sh.id, dl.Token, len(first)); status != http.StatusNotFound {
		t.Errorf("resume after a transfer that reached the end: %d, want 404", status)
	}
	if e.blobExists(sh.id) {
		t.Error("content survived the last download")
	}
	if _, err := e.store.GetFile(context.Background(), sh.id); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("record survived the last download: %v", err)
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
	if status, _, _ := e.content(sh.id, dl.Token); status != http.StatusNotFound {
		t.Errorf("token after the transfer that took over: %d, want 404", status)
	}
	if e.blobExists(sh.id) {
		t.Error("content survived the last download")
	}
}

func TestCutDownloadIsPurgedWhenItsTokenExpires(t *testing.T) {
	e, paused := newPausedEnv(t)
	sh := e.shared(resumeSize, 1, 3600)
	dl, _ := e.token(sh)
	cutDownload(t, e, paused, sh.id, dl.Token)
	ctx := context.Background()
	if err := e.job.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if !e.blobExists(sh.id) {
		t.Fatal("content removed while its cut transfer could still resume")
	}

	// The token is valid for 5 minutes and the longest a transfer may run.
	e.advance(downloadTokenTTL + maxTransferTime - time.Second)
	if err := e.job.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if !e.blobExists(sh.id) {
		t.Fatal("content removed while its cut transfer could still resume")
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
	if status, _, _ := e.contentFrom(sh.id, dl.Token, paused.cut); status != http.StatusNotFound {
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
	if status, _, _ := e.content(sh.id, dl.Token); status != http.StatusNotFound {
		t.Errorf("token after the last byte: %d, want 404", status)
	}
}

// Content that fits in the server's buffers goes out in the final flush. When
// that fails, as it does on a client that reset its connection, the token
// stays to fetch the content again.
func TestFailedFinalFlushKeepsTheToken(t *testing.T) {
	e, paused := newPausedEnv(t)
	paused.cut = 200
	sh := e.shared(400, 1, 3600)
	dl, _ := e.token(sh)
	conn, err := net.Dial("tcp", e.srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprintf(conn, "GET /api/v1/files/%s/content?token=%s HTTP/1.1\r\nHost: %s\r\n\r\n", sh.id, dl.Token, testHost)
	<-paused.paused
	if err := conn.(*net.TCPConn).SetLinger(0); err != nil {
		t.Fatal(err)
	}
	conn.Close()
	close(paused.release)
	<-paused.ended

	if status, body, _ := e.content(sh.id, dl.Token); status != http.StatusOK || !bytes.Equal(body, sh.content) {
		t.Errorf("token after a transfer whose final flush failed: %d, %d bytes; want 200 and the content", status, len(body))
	}
}

// heldDelete holds the removal of burned content until the client has read
// the whole content, or a second has passed, and records which came first.
type heldDelete struct {
	blob.Store
	read    chan struct{}
	deleted chan struct{}
	early   bool
}

func (b *heldDelete) Delete(ctx context.Context, id string) error {
	defer close(b.deleted)
	select {
	case <-b.read:
		b.early = true
	case <-time.After(time.Second):
	}
	return b.Store.Delete(ctx, id)
}

func TestLastByteWaitsForTheTokenToBeSpent(t *testing.T) {
	held := &heldDelete{read: make(chan struct{}), deleted: make(chan struct{})}
	e := newEnvWith(t, func(o *Options) {
		held.Store = o.Blobs
		o.Blobs = held
	})
	sh := e.shared(resumeSize, 1, 3600)
	dl, _ := e.token(sh)
	status, body, _ := e.content(sh.id, dl.Token)
	close(held.read)
	<-held.deleted
	if status != http.StatusOK || !bytes.Equal(body, sh.content) {
		t.Fatalf("download: %d, %d bytes", status, len(body))
	}
	if held.early {
		t.Error("the whole content arrived before the token was spent and the file burned")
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

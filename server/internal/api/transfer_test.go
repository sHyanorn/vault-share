package api

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/sHyanorn/vault-share/server/internal/blob"
)

// A transfer is cut off when it stalls, not when it is slow (D014). The
// deadlines are wall-clock, so the tests that wait for them take a minute or
// more and run in parallel.

type answer struct {
	status int
	code   string
	at     time.Time
}

// rawUpload sends the headers of an upload of sh's content and returns the
// connection for its body, and a channel that gets the answer as soon as it
// arrives, also while the body is still being sent. The headers ask for
// 100 Continue, so an upload refused before its body is read is answered at
// once, where without it the server would wait for the whole body.
func rawUpload(t *testing.T, e *env, sh share) (net.Conn, <-chan answer) {
	t.Helper()
	conn, err := net.Dial("tcp", e.srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	fmt.Fprintf(conn, "PUT /api/v1/files/%s/content HTTP/1.1\r\nHost: %s\r\nAuthorization: Bearer %s\r\nContent-Length: %d\r\nExpect: 100-continue\r\n\r\n",
		sh.id, testHost, sh.owner, len(sh.content))
	answers := make(chan answer, 1)
	go func() {
		r := bufio.NewReader(conn)
		resp, err := http.ReadResponse(r, nil)
		for err == nil && resp.StatusCode == http.StatusContinue {
			resp, err = http.ReadResponse(r, nil)
		}
		if err != nil {
			close(answers)
			return
		}
		defer resp.Body.Close()
		var body errorBody
		_ = json.NewDecoder(resp.Body).Decode(&body)
		answers <- answer{resp.StatusCode, body.Error.Code, time.Now()}
	}()
	return conn, answers
}

func TestSlowUploadCompletes(t *testing.T) {
	t.Parallel()
	e := newEnvWith(t, func(o *Options) { o.MaxFileBytes = 4 << 20 })
	e.shortWrites()
	sh := e.create(4<<20, 1, 3600)
	conn, answers := rawUpload(t, e, sh)

	// 48 KiB/s, about 400 kbit/s: 4 MiB takes 85 s.
	const step = 6 << 10
	tick := time.NewTicker(125 * time.Millisecond)
	defer tick.Stop()
	began := time.Now()
	for sent := 0; sent < len(sh.content); sent += step {
		select {
		case a := <-answers:
			t.Fatalf("answered %d %s after %d of %d bytes, %v in", a.status, a.code, sent, len(sh.content), a.at.Sub(began).Round(time.Second))
		case <-tick.C:
		}
		_, _ = conn.Write(sh.content[sent:min(sent+step, len(sh.content))])
	}
	if a := <-answers; a.status != http.StatusNoContent {
		t.Fatalf("4 MiB at 48 KiB/s: %d %s after %v, want 204", a.status, a.code, a.at.Sub(began).Round(time.Second))
	}
	dl, _ := e.token(sh)
	if status, body, _ := e.content(sh.id, dl.Token); status != http.StatusOK || !bytes.Equal(body, sh.content) {
		t.Errorf("download of the slow upload: %d, %d bytes", status, len(body))
	}
}

func TestTrickleUploadIsCut(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.shortWrites()
	sh := e.create(1000, 1, 3600)
	// The server starts the minute once it has the headers, which can be
	// before rawUpload returns, so the wait counts from before they are sent.
	began := time.Now()
	conn, answers := rawUpload(t, e, sh)

	// A byte every 10 s: no whole record arrives within a minute.
	tick := time.NewTicker(10 * time.Second)
	defer tick.Stop()
	for sent := 0; time.Since(began) < transferGrace+20*time.Second; sent++ {
		_, _ = conn.Write(sh.content[sent : sent+1])
		select {
		case a := <-answers:
			if a.status != http.StatusBadRequest || a.code != "stalled" {
				t.Errorf("trickling upload: %d %s, want 400 stalled", a.status, a.code)
			}
			if waited := a.at.Sub(began); waited < transferGrace || waited > transferGrace+15*time.Second {
				t.Errorf("trickling upload cut after %v, want the first minute without a record", waited)
			}
			if e.blobExists(sh.id) {
				t.Error("partial content kept")
			}
			return
		case <-tick.C:
		}
	}
	t.Fatalf("an upload sending a byte every 10 s still ran after %v", time.Since(began).Round(time.Second))
}

// putSignal reports on started each time an upload reaches the store.
type putSignal struct {
	blob.Store
	started chan struct{}
}

func (p putSignal) Put(ctx context.Context, id string, size int64, r io.Reader) error {
	p.started <- struct{}{}
	return p.Store.Put(ctx, id, size, r)
}

// inProgressRetryAfter is the wait a 429 for transfers in progress asks for:
// the longest a transfer that moves nothing keeps its place.
var inProgressRetryAfter = strconv.Itoa(int(transferGrace / time.Second))

func TestUploadsInProgressPerClient(t *testing.T) {
	started := make(chan struct{}, maxUploadsPerClient+2)
	e := newEnvWith(t, func(o *Options) { o.Blobs = putSignal{o.Blobs, started} })

	// Uploads that have sent half their body and wait for the rest.
	type held struct {
		sh      share
		conn    net.Conn
		answers <-chan answer
	}
	var uploads []held
	for range maxUploadsPerClient {
		sh := e.create(1000, 1, 3600)
		conn, answers := rawUpload(t, e, sh)
		_, _ = conn.Write(sh.content[:500])
		select {
		case <-started:
		case a := <-answers:
			t.Fatalf("upload refused before it reached storage: %d %s", a.status, a.code)
		}
		uploads = append(uploads, held{sh, conn, answers})
	}

	next := e.create(1000, 1, 3600)
	req, err := http.NewRequest(http.MethodPut, e.srv.URL+"/api/v1/files/"+next.id+"/content", bytes.NewReader(next.content))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+next.owner)
	resp, err := e.srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests || !bytes.Contains(body, []byte(`"rate_limited"`)) || resp.Header.Get("Retry-After") != inProgressRetryAfter {
		t.Fatalf("upload past %d in progress: %d %s, Retry-After %q; want 429 rate_limited, Retry-After %s",
			maxUploadsPerClient, resp.StatusCode, body, resp.Header.Get("Retry-After"), inProgressRetryAfter)
	}

	first := uploads[0]
	_, _ = first.conn.Write(first.sh.content[500:])
	if a := <-first.answers; a.status != http.StatusNoContent {
		t.Fatalf("held upload: %d %s", a.status, a.code)
	}
	if status := e.upload(next, next.owner, next.content); status != http.StatusNoContent {
		t.Errorf("upload once one has ended: %d, want 204", status)
	}
}

// heldReads reports each content download on opened and holds it at its
// first read until a value arrives on release, or the test ends.
type heldReads struct {
	blob.Store
	opened  chan struct{}
	release chan struct{}
	done    chan struct{}
}

func (g *heldReads) Open(ctx context.Context, id string, offset int64) (io.ReadCloser, error) {
	rc, err := g.Store.Open(ctx, id, offset)
	if err != nil {
		return nil, err
	}
	g.opened <- struct{}{}
	return &heldRead{ReadCloser: rc, g: g}, nil
}

type heldRead struct {
	io.ReadCloser
	g      *heldReads
	passed bool
}

func (r *heldRead) Read(p []byte) (int, error) {
	if !r.passed {
		select {
		case <-r.g.release:
		case <-r.g.done:
		}
		r.passed = true
	}
	return r.ReadCloser.Read(p)
}

func TestDownloadsInProgressPerClient(t *testing.T) {
	gate := &heldReads{opened: make(chan struct{}, maxDownloadsPerClient+2),
		release: make(chan struct{}), done: make(chan struct{})}
	e := newEnvWith(t, func(o *Options) {
		gate.Store = o.Blobs
		o.Blobs = gate
	})
	e.shortWrites()
	releaseAll := sync.OnceFunc(func() { close(gate.done) })
	defer releaseAll()
	sh := e.shared(100, maxDownloads, 3600)
	token := func() string {
		dl, status := e.token(sh)
		if status != http.StatusOK {
			t.Fatalf("token: %d", status)
		}
		return dl.Token
	}

	type result struct {
		status     int
		body       []byte
		retryAfter string
	}
	fetch := func(token string, results chan<- result) {
		go func() {
			status, body, header := e.content(sh.id, token)
			results <- result{status, body, header.Get("Retry-After")}
		}()
	}
	held := make(chan result, maxDownloadsPerClient)
	for range maxDownloadsPerClient {
		fetch(token(), held)
		<-gate.opened
	}

	extra := token()
	refused := make(chan result, 1)
	fetch(extra, refused)
	select {
	case r := <-refused:
		if r.status != http.StatusTooManyRequests || !bytes.Contains(r.body, []byte(`"rate_limited"`)) || r.retryAfter != inProgressRetryAfter {
			t.Fatalf("download past %d in progress: %d %s, Retry-After %q; want 429 rate_limited, Retry-After %s",
				maxDownloadsPerClient, r.status, r.body, r.retryAfter, inProgressRetryAfter)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("download past %d in progress was not refused", maxDownloadsPerClient)
	}

	gate.release <- struct{}{}
	if r := <-held; r.status != http.StatusOK || !bytes.Equal(r.body, sh.content) {
		t.Fatalf("held download: %d, %d bytes", r.status, len(r.body))
	}
	again := make(chan result, 1)
	fetch(extra, again)
	select {
	case <-gate.opened:
	case r := <-again:
		t.Fatalf("download once one has ended: %d %s", r.status, r.body)
	}
	releaseAll()
	if r := <-again; r.status != http.StatusOK || !bytes.Equal(r.body, sh.content) {
		t.Errorf("download once one has ended: %d, %d bytes; want 200 and the content", r.status, len(r.body))
	}
}

func TestUploadEndsWhenItsShareExpires(t *testing.T) {
	e := newEnv(t)
	e.shortWrites()
	sh := e.create(1000, 1, 3600)
	e.advance(time.Hour - 2*time.Second)
	conn, answers := rawUpload(t, e, sh)

	began := time.Now()
	if _, err := conn.Write(sh.content[:500]); err != nil {
		t.Fatal(err)
	}
	select {
	case a := <-answers:
		if a.status != http.StatusBadRequest || a.code != "expired" {
			t.Errorf("upload past the expiry: %d %s, want 400 expired", a.status, a.code)
		}
		if waited := a.at.Sub(began); waited > 10*time.Second {
			t.Errorf("upload cut %v in, for a share that expired 2 s in", waited)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("an upload went on 30 s past the expiry of its share")
	}
}

func TestStalledDownloadIsCut(t *testing.T) {
	t.Parallel()
	// cut -1: the reader never pauses, and ended closes when the handler
	// closes it.
	ended := make(chan struct{})
	e := newEnvWith(t, func(o *Options) {
		o.Blobs = &pausedBlobs{Store: o.Blobs, cut: -1, ended: ended}
	})
	slow := httptest.NewUnstartedServer(e.srv.Config.Handler)
	slow.Listener = smallBuffers{slow.Listener}
	slow.Start()
	t.Cleanup(slow.Close)
	sh := e.shared(resumeSize, 1, 3600)
	dl, _ := e.token(sh)

	// The client stops reading after 1000 bytes, so the server's writes block.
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
	first := make([]byte, 1000)
	if _, err := io.ReadFull(resp.Body, first); err != nil {
		t.Fatal(err)
	}
	began := time.Now()
	select {
	case <-ended:
		if waited := time.Since(began); waited < transferGrace-5*time.Second {
			t.Errorf("stalled download cut after %v, before the grace of %v", waited, transferGrace)
		}
	case <-time.After(transferGrace + 15*time.Second):
		t.Fatalf("a download whose client stopped reading still ran %v later", transferGrace+15*time.Second)
	}

	status, rest, _ := e.contentFrom(sh.id, dl.Token, len(first))
	if status != http.StatusPartialContent || !bytes.Equal(append(first, rest...), sh.content) {
		t.Errorf("resume after the cut: %d, %d bytes", status, len(rest))
	}
}

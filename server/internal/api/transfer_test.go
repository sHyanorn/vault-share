package api

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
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
// arrives, also while the body is still being sent.
func rawUpload(t *testing.T, e *env, sh share) (net.Conn, <-chan answer) {
	t.Helper()
	conn, err := net.Dial("tcp", e.srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	fmt.Fprintf(conn, "PUT /api/v1/files/%s/content HTTP/1.1\r\nHost: %s\r\nAuthorization: Bearer %s\r\nContent-Length: %d\r\n\r\n",
		sh.id, testHost, sh.owner, len(sh.content))
	answers := make(chan answer, 1)
	go func() {
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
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

func TestStalledUploadIsCut(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	sh := e.create(1000, 1, 3600)
	conn, answers := rawUpload(t, e, sh)

	// One byte, and the next would follow 70 s later.
	began := time.Now()
	if _, err := conn.Write(sh.content[:1]); err != nil {
		t.Fatal(err)
	}
	select {
	case a := <-answers:
		if a.status != http.StatusBadRequest || a.code != "stalled" {
			t.Errorf("stalled upload: %d %s, want 400 stalled", a.status, a.code)
		}
		if waited := a.at.Sub(began); waited < transferGrace {
			t.Errorf("stalled upload cut after %v, before the grace of %v", waited, transferGrace)
		}
	case <-time.After(70 * time.Second):
		t.Fatal("an upload that sent nothing for 70 s was not cut")
	}
	if e.blobExists(sh.id) {
		t.Error("partial content kept")
	}
}

func TestUploadEndsWhenItsShareExpires(t *testing.T) {
	e := newEnv(t)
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

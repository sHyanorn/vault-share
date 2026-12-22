package api

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sHyanorn/vault-share/server/internal/audit"
	"github.com/sHyanorn/vault-share/server/internal/testenv"
)

func (e *env) invite(valid time.Duration) string {
	e.t.Helper()
	token, hash := NewInvitation()
	if _, err := e.store.CreateInvitation(context.Background(), hash, e.clock(), e.clock().Add(valid)); err != nil {
		e.t.Fatal(err)
	}
	return token
}

// signupWith signs up with an invitation and returns the status and the
// error code.
func (b *browser) signupWith(c creds, invitation string) (int, string) {
	status, body := b.send(http.MethodPost, "/api/v1/account", signupRequest{
		Username: c.username, Salt: encoding.EncodeToString(c.salt), Auth: encoding.EncodeToString(c.auth),
		SealedKey: encoding.EncodeToString(c.sealed), Invitation: invitation,
	}, nil)
	return status, errorCode(body)
}

func newInvitedEnv(t *testing.T) *env {
	return newEnvWith(t, func(o *Options) {
		o.TrustedProxies = loopbackProxies
		o.SignupClosed, o.AccountUploads = true, true
	})
}

func TestAnInvitationOpensClosedSignUpsOnce(t *testing.T) {
	e := newInvitedEnv(t)
	token, late := e.invite(time.Hour), e.invite(time.Minute)
	e.advance(time.Minute)
	check := func(what, invitation, want string) {
		t.Helper()
		status, body := e.browser().send(http.MethodPost, "/api/v1/account/invitation", invitationRequest{invitation}, nil)
		if want == "" && status != http.StatusNoContent || want != "" && (status != http.StatusForbidden || errorCode(body) != want) {
			t.Errorf("asked about %s: %d %s, want %q", what, status, body, want)
		}
		if want == "" {
			return
		}
		if status, code := e.browser().signupWith(newCreds("mallory"), invitation); status != http.StatusForbidden || code != want {
			t.Errorf("sign-up with %s: %d %s, want %s", what, status, code, want)
		}
	}
	check("one never made", encoding.EncodeToString(randomBytes(16)), "invitation_unknown")
	check("one that goes on", token+"A", "invitation_unknown")
	check("an expired one", late, "invitation_expired")
	check("an open one", token, "")
	if status, code := e.browser().signupWith(newCreds("mallory"), ""); status != http.StatusForbidden || code != "signup_closed" {
		t.Errorf("without an invitation: %d %s", status, code)
	}

	alice := e.browser()
	if status, code := alice.signupWith(newCreds("alice"), token); status != http.StatusCreated {
		t.Fatalf("invited: %d %s", status, code)
	}
	if status, resp := alice.current(); status != http.StatusOK || resp.Username != "alice" {
		t.Errorf("session after an invited sign-up: %d %+v", status, resp)
	}
	check("a used one", token, "invitation_used")
	second := e.invite(time.Hour)
	if status, code := e.browser().signupWith(newCreds("alice"), second); status != http.StatusConflict || code != "username_taken" {
		t.Errorf("a taken name: %d %s", status, code)
	}
	check("one refused for its name", second, "")
}

// Made-up tokens must not take the few places for password hashing.
func TestARefusedInvitationCostsNoHash(t *testing.T) {
	e := newInvitedEnv(t)
	a := &accounts{store: e.store, hasher: newHasher(testAuthParams), signups: newLimiterSet(DefaultLimits.Signup, e.clock),
		now: e.clock, log: slog.New(slog.DiscardHandler)}
	for range hashSlots {
		a.hasher.slots <- struct{}{}
	}
	c := newCreds("mallory")
	rec := httptest.NewRecorder()
	a.signupHandler(rec, httptest.NewRequest(http.MethodPost, "/api/v1/account", bytes.NewReader(mustJSON(signupRequest{
		Username: c.username, Salt: encoding.EncodeToString(c.salt), Auth: encoding.EncodeToString(c.auth),
		SealedKey: encoding.EncodeToString(c.sealed), Invitation: encoding.EncodeToString(randomBytes(16)),
	}))))
	if code := errorCode(rec.Body.Bytes()); code != "invitation_unknown" {
		t.Errorf("with every hash slot taken: %d %s, want invitation_unknown", rec.Code, code)
	}
}

func TestTwoSignUpsAtOnceWithOneInvitation(t *testing.T) {
	e := newInvitedEnv(t)
	token := e.invite(time.Hour)
	codes := parallel(8, func(i int) []byte {
		b := &browser{e: e, addr: fmt.Sprintf("203.0.113.%d", i+1), cookies: map[string]string{}}
		_, code := b.signupWith(newCreds(fmt.Sprintf("user-%d", i)), token)
		return mustJSON(newErrorBody(code, ""))
	})
	if codes[""] != 1 || codes["invitation_used"] != 7 {
		t.Errorf("8 sign-ups at once: %v, want one made and 7 refused", codes)
	}
}

// Ten colleagues behind one address make their accounts in one go, while one
// invitation tries no more names than an address may.
func TestSignUpBudgets(t *testing.T) {
	e := newEnvWith(t, func(o *Options) {
		o.TrustedProxies = loopbackProxies
		o.Limits.Signup = DefaultLimits.Signup
	})
	office := e.browser()
	for i := range 10 {
		office.cookies = map[string]string{}
		if status, code := office.signupWith(newCreds(fmt.Sprintf("colleague-%d", i)), e.invite(time.Hour)); status != http.StatusCreated {
			t.Fatalf("colleague %d: %d %s", i, status, code)
		}
	}
	// None of them spent what the address may do without an invitation.
	token := e.invite(time.Hour)
	for _, invitation := range []string{token, ""} {
		for range DefaultLimits.Signup.Burst {
			if status, code := office.signupWith(newCreds("colleague-1"), invitation); status != http.StatusConflict {
				t.Fatalf("invitation %t: %d %s, want the name taken", invitation != "", status, code)
			}
		}
		if status, code := office.signupWith(newCreds("colleague-1"), invitation); status != http.StatusTooManyRequests {
			t.Errorf("invitation %t, one more name: %d %s", invitation != "", status, code)
		}
		if office.last.Get("Retry-After") != "720" {
			t.Errorf("Retry-After %q, want 720", office.last.Get("Retry-After"))
		}
	}
}

// The token of an invitation reaches the page and the request body, and
// nothing the server writes: not its log, not the database and its audit log.
func TestInvitationTokensAreNotWritten(t *testing.T) {
	var logs bytes.Buffer
	dir, st, _ := testenv.Open(t)
	e := newEnvWith(t, func(o *Options) {
		o.TrustedProxies = loopbackProxies
		o.SignupClosed = true
		o.Logger = slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
		auditor, err := audit.New(dir, st, o.Logger, o.Now)
		if err != nil {
			t.Fatal(err)
		}
		o.Store, o.Audit = st, auditor
	})
	e.store = st
	token := e.invite(time.Hour)
	e.browser().send(http.MethodPost, "/api/v1/account/invitation", invitationRequest{token}, nil)
	for _, want := range []int{http.StatusCreated, http.StatusForbidden} {
		if status, code := e.browser().signupWith(newCreds("alice"), token); status != want {
			t.Fatalf("sign-up: %d %s, want %d", status, code, want)
		}
	}
	written := map[string][]byte{"log": logs.Bytes()}
	files, _ := filepath.Glob(filepath.Join(dir, "*.db*"))
	for _, path := range files {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		written[filepath.Base(path)] = data
	}
	if len(files) < 2 || !strings.Contains(logs.String(), "/api/v1/account/invitation") {
		t.Fatalf("nothing to search: %v, log %d bytes", files, logs.Len())
	}
	raw, _ := encoding.DecodeString(token)
	for name, data := range written {
		for _, form := range []string{token, string(raw), hex.EncodeToString(raw)} {
			if bytes.Contains(data, []byte(form)) {
				t.Errorf("%s holds the token as %q", name, form)
			}
		}
	}
}

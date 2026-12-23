package api

import (
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sHyanorn/vault-share/server/internal/store"
)

// overhead is what a record of e.create costs besides its content.
var overhead = store.Charge(0, 64)

// budgetEnv is a server whose clients have a budget of n bytes that takes
// years to grow back.
func budgetEnv(t *testing.T, n int64) *env {
	return newEnvWith(t, func(o *Options) {
		limits := *o.Limits
		limits.Storage = Budget{PerMinute: 0.001, Burst: int(n)}
		o.Limits = &limits
	})
}

// budgetHolds reports whether a file of size bytes still fits the budget,
// and gives back what it took to find out.
func (e *env) budgetHolds(size int64) bool {
	e.t.Helper()
	var resp createResponse
	switch status, body := e.request(http.MethodPost, "/api/v1/files", validCreate(size), nil, &resp); status {
	case http.StatusTooManyRequests:
		return false
	case http.StatusCreated:
	default:
		e.t.Fatalf("create: %d %s", status, body)
	}
	if status := e.remove(resp.ID, resp.OwnerToken); status != http.StatusNoContent {
		e.t.Fatalf("delete: %d", status)
	}
	return true
}

// uploadPart sends the first n bytes of the content and hangs up.
func (e *env) uploadPart(sh share, n int) answer {
	e.t.Helper()
	conn, answers := rawUpload(e.t, e, sh)
	if _, err := conn.Write(sh.content[:n]); err != nil {
		e.t.Fatal(err)
	}
	if err := conn.(*net.TCPConn).CloseWrite(); err != nil {
		e.t.Fatal(err)
	}
	return <-answers
}

// Two uploads that broke off halfway cost one file, so a third try fits
// where the budget holds two. What arrived stays charged (D021).
func TestFailedUploadGivesBackWhatNeverArrived(t *testing.T) {
	const size = maxTestFileBytes
	e := budgetEnv(t, 2*(size+overhead)+overhead)
	for range 2 {
		sh := e.create(size, 1, 3600)
		if got := e.uploadPart(sh, size/2); got.status != http.StatusBadRequest {
			t.Fatalf("half an upload: %d", got.status)
		}
		if status := e.remove(sh.id, sh.owner); status != http.StatusNoContent {
			t.Fatalf("delete: %d", status)
		}
	}
	sh := e.create(size, 1, 3600)
	if status := e.upload(sh, sh.owner, sh.content); status != http.StatusNoContent {
		t.Fatalf("third upload: %d", status)
	}
	// The budget is spent to the byte.
	if e.budgetHolds(minCiphertextBytes) {
		t.Error("a budget of two files and an overhead held more than two halves and a whole")
	}
}

// Without the factor a client that sends nothing could delete its record
// just before the purge and reserve again, and hold its budget all day.
func TestWaitingRecordGivesBackLessEachMinute(t *testing.T) {
	const size = maxTestFileBytes
	for _, tc := range []struct {
		name     string
		wait     time.Duration
		received int
		back     int64
	}{
		{"at once", 0, 0, size},
		{"after a quarter of an hour", 15 * time.Minute, 0, size * 3 / 4},
		{"after a quarter of an hour, half of it received", 15 * time.Minute, size / 2, size * 3 / 8},
		{"after an hour", store.UploadGrace, 0, 0},
		{"after two hours", 2 * store.UploadGrace, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The budget holds one file of size and its overhead twice.
			e := budgetEnv(t, size+2*overhead)
			sh := e.create(size, 1, 24*3600)
			if tc.received > 0 {
				e.uploadPart(sh, tc.received)
			}
			e.advance(tc.wait)
			if status := e.remove(sh.id, sh.owner); status != http.StatusNoContent {
				t.Fatalf("delete: %d", status)
			}
			if tc.back < minCiphertextBytes {
				if e.budgetHolds(minCiphertextBytes) {
					t.Error("the budget came back")
				}
				return
			}
			// The bucket grows by less than a byte meanwhile. A file larger
			// than size is over the limit anyway.
			if tc.back < size && e.budgetHolds(tc.back+2) {
				t.Errorf("more than %d bytes came back", tc.back)
			}
			if !e.budgetHolds(tc.back) {
				t.Errorf("less than %d bytes came back", tc.back)
			}
		})
	}
}

// The purge gives nothing back: by then the factor is zero.
func TestPurgedRecordGivesNothingBack(t *testing.T) {
	e := budgetEnv(t, maxTestFileBytes+2*overhead)
	sh := e.create(maxTestFileBytes, 1, 24*3600)
	e.advance(store.UploadGrace)
	if err := e.job.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if status := e.remove(sh.id, sh.owner); status != http.StatusNotFound {
		t.Fatalf("delete after the purge: %d", status)
	}
	if e.budgetHolds(minCiphertextBytes) {
		t.Error("the budget came back")
	}
}

// A second delete that found the record before the first removed it must not
// give the budget back again. The hook runs the first delete inside the
// second one, right after its lookup, where ownerFile reads the clock.
func TestDeletesAtOnceGiveBackOnce(t *testing.T) {
	const size = maxTestFileBytes
	var hook atomic.Pointer[func()]
	e := newEnvWith(t, func(o *Options) {
		limits := *o.Limits
		limits.Storage = Budget{PerMinute: 0.001, Burst: 3 * (size + int(overhead))}
		o.Limits = &limits
		now := o.Now
		o.Now = func() time.Time {
			if f := hook.Load(); f != nil {
				(*f)()
			}
			return now()
		}
	})
	e.shared(size, 1, 3600)
	e.shared(size, 1, 3600)
	sh := e.create(size, 1, 3600)

	first := make(chan int, 1)
	reads := 0
	f := func() {
		// The first read is the rate limiter's.
		if reads++; reads < 2 {
			return
		}
		hook.Store(nil)
		go func() { first <- e.remove(sh.id, sh.owner) }()
		select {
		case status := <-first:
			first <- status
		case <-time.After(10 * time.Second):
		}
	}
	hook.Store(&f)
	second := e.remove(sh.id, sh.owner)
	if status := <-first; status != http.StatusNoContent {
		t.Fatalf("first delete: %d", status)
	}
	if second != http.StatusNotFound {
		t.Errorf("second delete: %d, want 404", second)
	}
	if e.budgetHolds(size) {
		t.Error("two deletes of one record gave back its overhead or its content twice")
	}
	if !e.budgetHolds(size - overhead) {
		t.Error("the deleted record gave nothing back")
	}
}

// A record can be sent again within its hour. The bytes that arrived before
// are written once more, so they are charged once more (D021).
func TestRepeatedUploadIsCharged(t *testing.T) {
	const size = maxTestFileBytes
	e := budgetEnv(t, size+overhead+size/2)
	sh := e.create(size, 1, 3600)
	for range 2 {
		if got := e.uploadPart(sh, size/2); got.status != http.StatusBadRequest {
			t.Fatalf("half an upload: %d", got.status)
		}
	}
	got := e.uploadPart(sh, size/2)
	if got.status != http.StatusTooManyRequests || got.code != "rate_limited" {
		t.Fatalf("third half within a budget for one file and a half: %d %s", got.status, got.code)
	}
}

// Colleagues who were invited each have a budget of their own, wherever they
// upload from. An account that anybody could open brings none, nor does an
// invited one where uploads need no account (D053).
func TestAnInvitedAccountHasABudgetOfItsOwn(t *testing.T) {
	const size = maxTestFileBytes
	for _, accountsOnly := range []bool{true, false} {
		e := newEnvWith(t, func(o *Options) {
			o.TrustedProxies = loopbackProxies
			o.AccountUploads = accountsOnly
			limits := *o.Limits
			// One file and what its record costs three times.
			limits.Storage = Budget{PerMinute: 0.001, Burst: int(size + 3*overhead)}
			o.Limits = &limits
		})
		join := func(name string, invited bool) *browser {
			t.Helper()
			e.advance(time.Second)
			b := e.browser()
			b.addr = "192.0.2.1"
			token := ""
			if invited {
				token = e.invite(time.Hour)
			}
			if status, code := b.signupWith(newCreds(name), token); status != http.StatusCreated {
				t.Fatalf("sign-up: %d %s", status, code)
			}
			return b
		}
		create := func(who string, b *browser, want string) (made createResponse) {
			t.Helper()
			status, body := b.send(http.MethodPost, "/api/v1/files", validCreate(size), &made)
			if code := errorCode(body); want == "" && status != http.StatusCreated || want != "" && (status != http.StatusTooManyRequests || code != want) {
				t.Errorf("uploads for accounts only: %v, %s: %d %s, want %q", accountsOnly, who, status, code, want)
			}
			return made
		}
		alice, bob := join("alice", true), join("bob", true)
		carol, dave := join("carol", false), join("dave", false)
		file := create("alice", alice, "")
		if !accountsOnly {
			create("bob, on alice's address", bob, "rate_limited")
			// Their address paid, also for a file that alice keeps.
			if status, body := alice.keep(share{id: file.ID}, file.OwnerToken, randomBytes(100)); status != http.StatusNoContent {
				t.Fatalf("keep: %d %s", status, body)
			}
			alice.headers = map[string]string{"Authorization": "Bearer " + file.OwnerToken}
			if status, body := alice.send(http.MethodDelete, "/api/v1/files/"+file.ID, nil, nil); status != http.StatusNoContent {
				t.Fatalf("delete: %d %s", status, body)
			}
			create("bob after alice's file is deleted", bob, "")
			continue
		}
		create("alice again", alice, "account_budget")
		create("bob, on alice's address", bob, "")
		create("carol, who was not invited", carol, "")
		create("dave, who was not either", dave, "rate_limited")
		alice.addr = "192.0.2.2"
		create("alice from another address", alice, "account_budget")
		// What never arrived goes back to who paid, whoever's address deletes.
		if status := e.remove(file.ID, file.OwnerToken); status != http.StatusNoContent {
			t.Fatalf("delete: %d", status)
		}
		create("alice after her file is deleted", alice, "")
	}
}

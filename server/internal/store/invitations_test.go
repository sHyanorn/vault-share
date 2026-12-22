package store

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestAnInvitationMakesOneAccount(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	invite := func(token string, expires time.Time) int64 {
		t.Helper()
		id, err := s.CreateInvitation(ctx, []byte(token), t0, expires)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	first, late := invite("first", t0.Add(time.Hour)), invite("late", t0.Add(time.Minute))
	for _, tc := range []struct {
		name, token string
		max         int
		later       time.Duration
		want        error
	}{
		{"alice", "never made", 10, 0, ErrNotFound},
		{"alice", "late", 10, time.Minute, ErrInvitationExpired},
		{"taken", "first", 10, 0, ErrUsernameTaken},
		{"alice", "first", 1, 0, ErrCapacity},
		// Neither refusal used it up.
		{"alice", "first", 10, 0, nil},
		{"bob", "first", 10, 0, ErrInvitationUsed},
		{"bob", "first", 10, time.Hour, ErrInvitationUsed},
	} {
		if tc.name == "taken" {
			if _, err := s.CreateUser(ctx, user("taken"), 10); err != nil {
				t.Fatal(err)
			}
		}
		u := user(tc.name)
		u.CreatedAt = t0.Add(tc.later)
		if _, err := s.CreateInvitedUser(ctx, u, tc.max, []byte(tc.token)); !errors.Is(err, tc.want) {
			t.Errorf("%s with %q, %v later: %v, want %v", tc.name, tc.token, tc.later, err, tc.want)
		}
	}
	if _, err := s.UserByName(ctx, "bob"); !errors.Is(err, ErrNotFound) {
		t.Errorf("a refused invitation made an account: %v", err)
	}

	open, err := s.OpenInvitations(ctx, t0)
	if want := []Invitation{{late, t0, t0.Add(time.Minute)}}; err != nil || !reflect.DeepEqual(open, want) {
		t.Errorf("open: %v %v, want %v", open, err, want)
	}
	if ok, err := s.DeleteInvitation(ctx, first, t0); ok || err != nil {
		t.Errorf("a used invitation was taken back: %t %v", ok, err)
	}
	if ok, err := s.DeleteInvitation(ctx, late, t0); !ok || err != nil {
		t.Errorf("an open invitation was not taken back: %t %v", ok, err)
	}
	if err := s.CheckInvitation(ctx, []byte("late"), t0); !errors.Is(err, ErrNotFound) {
		t.Errorf("taken back: %v", err)
	}
	// invite:N on the operator's list never comes to mean another one.
	if next := invite("next", t0.Add(time.Hour)); next <= late {
		t.Errorf("invitation %d after %d was taken back", next, late)
	}
}

func TestOneOfTwoUsesAtOnceMakesTheAccount(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	if _, err := s.CreateInvitation(ctx, []byte("token"), t0, t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	// All of them wait for the write lock before the first can use it up.
	lock, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	var made atomic.Int32
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Go(func() {
			_, err := s.CreateInvitedUser(ctx, user(fmt.Sprintf("user-%d", i)), 100, []byte("token"))
			if err == nil {
				made.Add(1)
			} else if !errors.Is(err, ErrInvitationUsed) {
				t.Error(err)
			}
		})
	}
	time.Sleep(50 * time.Millisecond)
	if err := lock.Rollback(); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	if made.Load() != 1 {
		t.Errorf("%d accounts with one invitation", made.Load())
	}
}

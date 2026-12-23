package api

import (
	"math"
	"net/http"
	"strconv"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

// Budget is a per-client token bucket: sustained rate plus burst.
type Budget struct {
	PerMinute float64
	Burst     int
}

// Limits are the per-client budgets. Uploads, download authentication,
// sign-up and sign-in get their own pools on top of the general one, as
// SPEC section 8 asks. Storage counts bytes charged against the quota
// rather than requests.
type Limits struct {
	General  Budget
	Create   Budget
	Download Budget
	Storage  Budget
	Signup   Budget
	Login    Budget
}

// DefaultLimits suit a small public instance. The storage budget lets one
// client reserve 4 GiB a day, so filling the default 20 GiB quota takes
// several clients rather than one; where the operator lets every sender in,
// each account has it for itself (D053). A client may open five accounts an hour,
// and an invitation has the same budget of its own (D049); the sign-in
// budget covers the salt lookup, the sign-in and the account changes that
// ask for the password again.
var DefaultLimits = Limits{
	General:  Budget{PerMinute: 120, Burst: 60},
	Create:   Budget{PerMinute: 10, Burst: 10},
	Download: Budget{PerMinute: 30, Burst: 15},
	Storage:  Budget{PerMinute: float64(4<<30) / (24 * 60), Burst: 4 << 30},
	Signup:   Budget{PerMinute: 5.0 / 60, Burst: 5},
	Login:    Budget{PerMinute: 10, Burst: 20},
}

const (
	// Past sweepAbove entries a table drops idle ones, at most once per
	// sweepEvery; at maxEntries an arbitrary entry makes room. Memory and
	// the cost of an insert therefore stay bounded whatever the key space.
	sweepAbove = 10_000
	maxEntries = 50_000
	sweepEvery = time.Minute
	idleAfter  = 30 * time.Minute
)

// table is a map that never holds more than maxEntries entries besides those
// keep names. Callers hold the lock.
type table[V any] struct {
	entries map[string]V
	stale   func(V, time.Time) bool
	// keep, when set, names entries that must not be evicted to make room.
	keep      func(V) bool
	lastSweep time.Time
}

func newTable[V any](stale func(V, time.Time) bool) table[V] {
	return table[V]{entries: map[string]V{}, stale: stale}
}

// makeRoom runs before an insert. Evicting an arbitrary entry can hand a
// client a fresh bucket or end its lockout early; reaching that takes tens
// of thousands of distinct keys, each of which is rate limited itself.
func (t *table[V]) makeRoom(now time.Time) {
	if len(t.entries) < sweepAbove {
		return
	}
	if now.Sub(t.lastSweep) >= sweepEvery {
		t.lastSweep = now
		// Rebuilding rather than deleting in place also releases the storage
		// that eviction churn leaves behind: Go maps never shrink.
		kept := make(map[string]V, len(t.entries))
		for key, v := range t.entries {
			if !t.stale(v, now) {
				kept[key] = v
			}
		}
		t.entries = kept
	}
	for key, v := range t.entries { // map order is randomised
		if len(t.entries) < maxEntries {
			break
		}
		if t.keep != nil && t.keep(v) {
			continue
		}
		delete(t.entries, key)
	}
}

// limiterSet keeps one token bucket per key.
type limiterSet struct {
	mu    sync.Mutex
	table table[*limiterEntry]
	limit rate.Limit
	burst int
	now   func() time.Time
}

type limiterEntry struct {
	limiter *rate.Limiter
	seen    time.Time
}

func newLimiterSet(b Budget, now func() time.Time) *limiterSet {
	stale := func(e *limiterEntry, now time.Time) bool { return now.Sub(e.seen) > idleAfter }
	return &limiterSet{table: newTable(stale), limit: rate.Limit(b.PerMinute / 60), burst: b.Burst, now: now}
}

// lookup returns key's bucket, creating it. The caller holds s.mu.
func (s *limiterSet) lookup(key string, now time.Time) *rate.Limiter {
	entry, ok := s.table.entries[key]
	if !ok {
		s.table.makeRoom(now)
		entry = &limiterEntry{limiter: rate.NewLimiter(s.limit, s.burst)}
		s.table.entries[key] = entry
	}
	entry.seen = now
	return entry.limiter
}

func (s *limiterSet) allow(key string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	return s.lookup(key, now).AllowN(now, 1)
}

// take spends n tokens from key's bucket if they are there now. Refused, it
// returns how long until they are; n must not exceed the bucket.
func (s *limiterSet) take(key string, n int64) (wait time.Duration, ok bool) {
	if n > int64(s.burst) {
		return rate.InfDuration, false
	}
	s.mu.Lock()
	now := s.now()
	lim := s.lookup(key, now)
	s.mu.Unlock()
	r := lim.ReserveN(now, int(n)) // #nosec G115 -- n is at most s.burst, an int
	if !r.OK() {
		return rate.InfDuration, false
	}
	if wait := r.DelayFrom(now); wait > 0 {
		r.CancelAt(now)
		return wait, false
	}
	return 0, true
}

// give puts n tokens that take spent back into key's bucket, up to its
// burst. A limiter takes a negative count as tokens that arrive; Reservation
// has no way to give back a part, or after more was taken.
func (s *limiterSet) give(key string, n int64) {
	s.mu.Lock()
	now := s.now()
	lim := s.lookup(key, now)
	s.mu.Unlock()
	lim.AllowN(now, -int(n)) // #nosec G115 -- take spent n, an int
}

// retryAfter is wait as a Retry-After header, in whole seconds.
func retryAfter(wait time.Duration) string {
	return strconv.FormatInt(int64(math.Ceil(wait.Seconds())), 10)
}

// inProgress counts each client's transfers of one direction in progress.
type inProgress struct {
	mu    sync.Mutex
	count map[string]int
	limit int
}

func newInProgress(limit int) *inProgress {
	return &inProgress{count: map[string]int{}, limit: limit}
}

// start counts a transfer for key unless key already has limit of them, and
// returns the function that counts it out.
func (p *inProgress) start(key string) (done func(), ok bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.count[key] >= p.limit {
		return nil, false
	}
	p.count[key]++
	return func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.count[key]--; p.count[key] == 0 {
			delete(p.count, key)
		}
	}, true
}

// admit takes one token from key's bucket, or answers 429 when it is empty.
func (s *limiterSet) admit(w http.ResponseWriter, key string) bool {
	if s.allow(key) {
		return true
	}
	w.Header().Set("Retry-After", retryAfter(time.Duration(float64(time.Second)/float64(s.limit))))
	writeError(w, http.StatusTooManyRequests, "rate_limited", "too many requests")
	return false
}

// rateLimit answers 429 once the client's bucket is empty.
func rateLimit(set *limiterSet) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if set.admit(w, bucketFrom(r.Context())) {
				next.ServeHTTP(w, r)
			}
		})
	}
}

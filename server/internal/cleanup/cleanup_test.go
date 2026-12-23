package cleanup

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sHyanorn/vault-share/server/internal/audit"
	"github.com/sHyanorn/vault-share/server/internal/blob"
	"github.com/sHyanorn/vault-share/server/internal/store"
	"github.com/sHyanorn/vault-share/server/internal/testenv"
)

// stalledBlobs never finishes a sweep, as a storage service that stopped
// answering would.
type stalledBlobs struct {
	blob.Store
	runs atomic.Int32
}

func (s *stalledBlobs) Sweep(ctx context.Context, _ time.Time) error {
	s.runs.Add(1)
	<-ctx.Done()
	return ctx.Err()
}

func TestLoopOutlivesAStalledStore(t *testing.T) {
	job, disk, _ := newJob(t, slog.New(slog.DiscardHandler))
	blobs := &stalledBlobs{Store: disk}
	job.blobs = blobs

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	job.Loop(ctx, 20*time.Millisecond)
	if n := blobs.runs.Load(); n < 3 {
		t.Errorf("%d runs in a second: a stalled store stopped cleanup", n)
	}
}

func TestRunEndsUnusableSessions(t *testing.T) {
	dir, st, disk := testenv.Open(t)
	logger := slog.New(slog.DiscardHandler)
	t0 := time.Date(2026, 11, 7, 12, 0, 0, 0, time.UTC)
	idle := func() time.Time { return t0.Add(store.SessionIdle) }
	auditor, err := audit.New(dir, st, logger, idle)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	id, err := st.CreateUser(ctx, store.User{Username: "alice", Salt: []byte("s"), AuthHash: "h", SealedKey: []byte("k"), CreatedAt: t0}, 10)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.CreateSession(ctx, []byte("token"), id, t0, 10); err != nil {
		t.Fatal(err)
	}
	job := New(st, disk, auditor, logger, idle)
	if err := job.Run(ctx); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", filepath.Join(dir, "vault.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM sessions`).Scan(&n); err != nil || n != 0 {
		t.Errorf("%d idle sessions left after cleanup: %v", n, err)
	}
}

// newJob is a job over a new database and disk store whose clock the
// returned function moves.
func newJob(t *testing.T, logger *slog.Logger) (*Job, *blob.Disk, func(time.Duration)) {
	t.Helper()
	dir, st, disk := testenv.Open(t)
	now := time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	auditor, err := audit.New(dir, st, logger, clock)
	if err != nil {
		t.Fatal(err)
	}
	return New(st, disk, auditor, logger, clock), disk, func(d time.Duration) { now = now.Add(d) }
}

// The operator reads in the log how a link ended (D052).
func TestAUsedUpFileIsNotRecordedAsExpired(t *testing.T) {
	job, _, advance := newJob(t, slog.New(slog.DiscardHandler))
	ctx := context.Background()
	for _, id := range []string{"used-up", "expired"} {
		f := store.File{ID: strings.Repeat("A", 22-len(id)) + id, SizeBytes: 1, DownloadsLeft: 1, MetaCiphertext: []byte{1}, AuthKey: []byte{1}, OwnerTokenHash: []byte{1},
			CreatedAt: job.now(), ExpiresAt: job.now().Add(time.Hour)}
		if _, err := job.store.CreateFile(ctx, f, 1<<30, func() (int64, error) { return 1 << 30, nil }); err != nil {
			t.Fatal(err)
		}
		if _, err := job.store.MarkUploaded(ctx, f.ID, job.now()); err != nil {
			t.Fatal(err)
		}
		if id == "used-up" { // and never confirmed
			if _, _, err := job.store.GrantDownload(ctx, f.ID, []byte("token"), job.now(), job.now().Add(time.Minute)); err != nil {
				t.Fatal(err)
			}
		}
	}
	advance(time.Hour)
	if err := job.Run(ctx); err != nil {
		t.Fatal(err)
	}
	entries, err := job.store.RecentAudit(ctx, 10)
	if err != nil || len(entries) != 2 {
		t.Fatalf("entries %+v, %v; want two", entries, err)
	}
	for _, e := range entries {
		if want := map[bool]string{true: audit.FileUsedUp, false: audit.FilePurged}[strings.HasSuffix(e.FileID, "used-up")]; e.Event != want {
			t.Errorf("%s: %s, want %s", e.FileID, e.Event, want)
		}
	}
}

// putOrphans stores n blobs that have no record.
func putOrphans(t *testing.T, disk *blob.Disk, n int) {
	t.Helper()
	for i := range n {
		id := fmt.Sprintf("orphan%016d", i)
		if err := disk.Put(context.Background(), id, 1, strings.NewReader("x")); err != nil {
			t.Fatal(err)
		}
	}
}

func stored(t *testing.T, disk *blob.Disk) int {
	t.Helper()
	n := 0
	for _, err := range disk.IDs(context.Background()) {
		if err != nil {
			t.Fatal(err)
		}
		n++
	}
	return n
}

// A vaultd started on the wrong database sees all stored content as
// orphaned; nothing is deleted before the operator had an interval to notice.
func TestFirstRunsDeleteNoOrphans(t *testing.T) {
	job, disk, advance := newJob(t, slog.New(slog.DiscardHandler))
	putOrphans(t, disk, 3)
	ctx := context.Background()
	for _, wait := range []time.Duration{0, time.Minute, orphanInterval - 2*time.Minute} {
		advance(wait)
		if err := job.Run(ctx); err != nil {
			t.Fatal(err)
		}
		if n := stored(t, disk); n != 3 {
			t.Fatalf("%d of 3 blobs left within the first interval", n)
		}
	}
	advance(time.Minute)
	if err := job.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if n := stored(t, disk); n != 0 {
		t.Errorf("%d orphans left after the first interval", n)
	}
}

func TestOrphanSweepDeletesAtMostItsLimit(t *testing.T) {
	var logs bytes.Buffer
	job, disk, advance := newJob(t, slog.New(slog.NewJSONHandler(&logs, nil)))
	const extra = 7
	putOrphans(t, disk, maxOrphanDeletes+extra)
	ctx := context.Background()
	if err := job.Run(ctx); err != nil {
		t.Fatal(err)
	}
	advance(orphanInterval)
	if err := job.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if n := stored(t, disk); n != extra {
		t.Errorf("%d blobs left after one sweep, want %d", n, extra)
	}
	want := fmt.Sprintf(`"found":%d,"deleted":%d,"limit":%d`, maxOrphanDeletes+extra, maxOrphanDeletes, maxOrphanDeletes)
	if !strings.Contains(logs.String(), `"level":"WARN"`) || !strings.Contains(logs.String(), want) {
		t.Errorf("no warning with %s in the log: %s", want, logs.String())
	}
	// The rest goes with the next sweep, not with the next run.
	if err := job.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if n := stored(t, disk); n != extra {
		t.Errorf("%d blobs left before the next sweep was due, want %d", n, extra)
	}
	advance(orphanInterval)
	if err := job.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if n := stored(t, disk); n != 0 {
		t.Errorf("%d blobs left after the second sweep", n)
	}
}

// stuckBlobs cannot delete the first content it is asked to, ever.
type stuckBlobs struct {
	blob.Store
	stuck string
}

func (s *stuckBlobs) Delete(ctx context.Context, id string) error {
	if s.stuck == "" {
		s.stuck = id
	}
	if id == s.stuck {
		return fmt.Errorf("delete %s: refused", id)
	}
	return s.Store.Delete(ctx, id)
}

// A sweep that fails must not come back a minute later with a new limit:
// that would delete the limit per run instead of per interval.
func TestFailedOrphanSweepWaitsItsIntervalToo(t *testing.T) {
	job, disk, advance := newJob(t, slog.New(slog.DiscardHandler))
	job.blobs = &stuckBlobs{Store: disk}
	const extra = 150
	putOrphans(t, disk, maxOrphanDeletes+extra)
	ctx := context.Background()
	if err := job.Run(ctx); err != nil {
		t.Fatal(err)
	}
	advance(orphanInterval)
	if err := job.Run(ctx); err == nil {
		t.Fatal("a sweep with a failed delete reported no error")
	}
	left := extra + 1 // the one that cannot be deleted took a place in the limit
	for range 3 {
		advance(time.Minute)
		_ = job.Run(ctx)
		if n := stored(t, disk); n != left {
			t.Fatalf("%d blobs left a few runs after a failed sweep, want %d", n, left)
		}
	}
}

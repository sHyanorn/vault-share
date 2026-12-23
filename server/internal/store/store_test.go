package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"
)

var t0 = time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)

const noLimit = 1 << 50

// free is a storage with n bytes of free space.
func free(n int64) func() (int64, error) {
	return func() (int64, error) { return n, nil }
}

func openTest(t *testing.T) *Store {
	t.Helper()
	s, err := Open(context.Background(), filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func sample(id string) File {
	return File{
		ID:             id,
		SizeBytes:      1234,
		MetaCiphertext: []byte("meta"),
		AuthKey:        []byte("auth-key-32-bytes-long-exactly!!"),
		OwnerTokenHash: []byte("owner-hash"),
		DownloadsLeft:  3,
		ExpiresAt:      t0.Add(24 * time.Hour),
		CreatedAt:      t0,
	}
}

func mustCreate(t *testing.T, s *Store, f File, uploaded bool) {
	t.Helper()
	ctx := context.Background()
	if a, err := s.CreateFile(ctx, f, noLimit, free(noLimit)); err != nil || !a.Created {
		t.Fatalf("CreateFile: %+v, %v", a, err)
	}
	if uploaded {
		if ok, err := s.MarkUploaded(ctx, f.ID, f.CreatedAt); err != nil || !ok {
			t.Fatalf("MarkUploaded: ok=%v err=%v", ok, err)
		}
	}
}

// grant takes one download at t0 and stores its token.
func grant(t *testing.T, s *Store, id, token string, tokenExpires time.Time) {
	t.Helper()
	if _, ok, err := s.GrantDownload(context.Background(), id, []byte(token), t0, tokenExpires); err != nil || !ok {
		t.Fatalf("%s: download not granted: %v", id, err)
	}
}

// tokens counts the download tokens stored for a file.
func tokens(t *testing.T, s *Store, id string) int {
	t.Helper()
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM download_tokens WHERE file_id = ?`, id).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestOpenIsIdempotentAndPrivate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.db")
	for i := 0; i < 2; i++ {
		s, err := Open(context.Background(), path)
		if err != nil {
			t.Fatalf("open %d: %v", i, err)
		}
		// SQLite removes the WAL and shared-memory files on close.
		for _, suffix := range []string{"", "-wal", "-shm"} {
			info, err := os.Stat(path + suffix)
			if err != nil {
				t.Fatalf("open %d: %v", i, err)
			}
			if mode := info.Mode().Perm(); mode != 0o600 {
				t.Errorf("%s has mode %o, want 600", path+suffix, mode)
			}
		}
		s.Close()
	}
}

func TestFileRoundTrip(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	f := sample("file-a")
	mustCreate(t, s, f, false)

	got, err := s.GetFile(ctx, f.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Uploaded || got.Live(t0) {
		t.Errorf("new file must not be uploaded or live: %+v", got)
	}
	if string(got.MetaCiphertext) != "meta" || got.SizeBytes != 1234 || got.DownloadsLeft != 3 ||
		!got.ExpiresAt.Equal(f.ExpiresAt) || !got.CreatedAt.Equal(f.CreatedAt) {
		t.Errorf("got %+v, want %+v", got, f)
	}

	if ok, err := s.MarkUploaded(ctx, f.ID, t0); err != nil || !ok {
		t.Fatalf("first MarkUploaded: ok=%v err=%v", ok, err)
	}
	if ok, err := s.MarkUploaded(ctx, f.ID, t0); err != nil || ok {
		t.Fatalf("second MarkUploaded must report false: ok=%v err=%v", ok, err)
	}
	got, _ = s.GetFile(ctx, f.ID)
	if !got.Uploaded || !got.Live(t0) || got.Live(t0.Add(25*time.Hour)) {
		t.Errorf("liveness wrong: %+v", got)
	}

	if _, err := s.GetFile(ctx, "missing"); err != ErrNotFound {
		t.Errorf("missing file: %v", err)
	}
	if ok, err := s.FileExists(ctx, f.ID); err != nil || !ok {
		t.Errorf("FileExists of a record: %v %v", ok, err)
	}
	if err := s.DeleteFile(ctx, f.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetFile(ctx, f.ID); err != ErrNotFound {
		t.Errorf("after delete: %v", err)
	}
	if ok, err := s.FileExists(ctx, f.ID); err != nil || ok {
		t.Errorf("FileExists after delete: %v %v", ok, err)
	}
}

func TestReceivedFollowsTheLastUpload(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	mustCreate(t, s, sample("x"), false)
	for _, n := range []int64{0, 700, 300} {
		if n > 0 {
			if err := s.SetReceived(ctx, "x", n); err != nil {
				t.Fatal(err)
			}
		}
		if f, err := s.GetFile(ctx, "x"); err != nil || f.Received != n {
			t.Errorf("received %d (%v), want %d", f.Received, err, n)
		}
	}
}

func TestDeleteIfPending(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	mustCreate(t, s, sample("pending"), false)
	mustCreate(t, s, sample("uploaded"), true)
	if ok, err := s.DeleteIfPending(ctx, "uploaded"); err != nil || ok {
		t.Errorf("uploaded file deleted as pending: ok=%v err=%v", ok, err)
	}
	if ok, err := s.DeleteIfPending(ctx, "pending"); err != nil || !ok {
		t.Errorf("pending file not deleted: ok=%v err=%v", ok, err)
	}
	if ok, _ := s.DeleteIfPending(ctx, "pending"); ok {
		t.Error("deleted twice")
	}
}

func TestDeleteIfBurned(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	f := sample("file-a")
	f.DownloadsLeft = 2
	mustCreate(t, s, f, true)
	if ok, _ := s.DeleteIfBurned(ctx, "file-a", t0); ok {
		t.Error("deleted with downloads left")
	}
	grant(t, s, "file-a", "used", t0.Add(-time.Minute))
	// The last download: from its grant on, its token keeps the file.
	grant(t, s, "file-a", "pending", t0.Add(5*time.Minute))
	if ok, _ := s.DeleteIfBurned(ctx, "file-a", t0); ok {
		t.Error("deleted while a token was pending")
	}
	if ok, _ := s.DeleteIfBurned(ctx, "file-a", t0.Add(6*time.Minute)); !ok {
		t.Error("not deleted after the pending token expired")
	}
}

func TestDeleteCascadesToTokens(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	mustCreate(t, s, sample("file-a"), true)
	hash := []byte("token-hash")
	grant(t, s, "file-a", string(hash), t0.Add(5*time.Minute))
	if err := s.DeleteFile(ctx, "file-a"); err != nil {
		t.Fatal(err)
	}
	if ok, _ := s.ConsumeDownloadToken(ctx, "file-a", hash, t0); ok {
		t.Error("token survived the deletion of its file")
	}
}

func TestGrantDownloadIsAtomic(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	mustCreate(t, s, sample("file-a"), true)

	const workers = 64
	var wg sync.WaitGroup
	var granted atomic.Int64
	for i := range workers {
		wg.Go(func() {
			_, ok, err := s.GrantDownload(ctx, "file-a", []byte{byte(i)}, t0, t0.Add(5*time.Minute))
			if err != nil {
				t.Error(err)
				return
			}
			if ok {
				granted.Add(1)
			}
		})
	}
	wg.Wait()
	if n := granted.Load(); n != 3 {
		t.Errorf("%d downloads granted, want 3", n)
	}
	f, _ := s.GetFile(ctx, "file-a")
	if f.DownloadsLeft != 0 {
		t.Errorf("downloads_left = %d", f.DownloadsLeft)
	}
	if n := tokens(t, s, "file-a"); n != 3 {
		t.Errorf("%d tokens stored, want 3", n)
	}
}

// The count and the token are one transaction: when the token cannot be
// stored, the download is not taken.
func TestGrantDownloadKeepsTheCountWhenTheTokenFails(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	mustCreate(t, s, sample("file-a"), true)
	grant(t, s, "file-a", "token", t0.Add(5*time.Minute))
	if _, ok, err := s.GrantDownload(ctx, "file-a", []byte("token"), t0, t0.Add(5*time.Minute)); err == nil || ok {
		t.Fatalf("a token hash was stored twice: ok=%v err=%v", ok, err)
	}
	if f, _ := s.GetFile(ctx, "file-a"); f.DownloadsLeft != 2 {
		t.Errorf("downloads_left = %d after a failed grant, want 2", f.DownloadsLeft)
	}
	if n := tokens(t, s, "file-a"); n != 1 {
		t.Errorf("%d tokens stored, want 1", n)
	}
}

func TestGrantDownloadRequiresLiveFile(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	mustCreate(t, s, sample("pending"), false)
	mustCreate(t, s, sample("live"), true)
	expires := t0.Add(5 * time.Minute)
	if _, ok, _ := s.GrantDownload(ctx, "pending", []byte("a"), t0, expires); ok {
		t.Error("download granted before upload")
	}
	if _, ok, _ := s.GrantDownload(ctx, "live", []byte("b"), t0.Add(48*time.Hour), expires); ok {
		t.Error("download granted after expiry")
	}
	if n := tokens(t, s, "pending") + tokens(t, s, "live"); n != 0 {
		t.Errorf("%d tokens stored for refused downloads", n)
	}
	if left, ok, _ := s.GrantDownload(ctx, "live", []byte("c"), t0, expires); !ok || left != 2 {
		t.Errorf("live download: ok=%v left=%d", ok, left)
	}
}

func TestDownloadTokensAreOneTime(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	mustCreate(t, s, sample("file-a"), true)
	hash := []byte("token-hash")
	grant(t, s, "file-a", string(hash), t0.Add(5*time.Minute))
	if ok, _ := s.ConsumeDownloadToken(ctx, "other", hash, t0); ok {
		t.Error("token accepted for another file")
	}
	if ok, _ := s.ConsumeDownloadToken(ctx, "file-a", hash, t0.Add(6*time.Minute)); ok {
		t.Error("expired token accepted")
	}
	for _, c := range []struct {
		file string
		at   time.Time
		want bool
	}{{"file-a", t0, true}, {"other", t0, false}, {"file-a", t0.Add(6 * time.Minute), false}} {
		if expires, err := s.DownloadTokenExpiry(ctx, c.file, hash); c.at.Before(expires) != c.want || (err != nil) != (c.file == "other") {
			t.Errorf("DownloadTokenExpiry(%s) = %v %v, want it valid at %v: %v", c.file, expires, err, c.at, c.want)
		}
	}
	if ok, _ := s.ConsumeDownloadToken(ctx, "file-a", hash, t0); !ok {
		t.Error("valid token rejected after the checks")
	}
	if ok, _ := s.ConsumeDownloadToken(ctx, "file-a", hash, t0); ok {
		t.Error("token accepted twice")
	}
	if _, err := s.DownloadTokenExpiry(ctx, "file-a", hash); !errors.Is(err, ErrNotFound) {
		t.Errorf("a used token is still there: %v", err)
	}
}

// After a restore, ExpireFiles ends every share of the backup, those burned
// or deleted since it was made included, and their download tokens.
func TestExpireFilesEndsTheBackupsShares(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path, backup := filepath.Join(dir, "vault.db"), filepath.Join(dir, "backup.db")
	s, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	f := sample("burned")
	f.CreatedAt, f.ExpiresAt = now.Add(-time.Hour), now.Add(24*time.Hour)
	mustCreate(t, s, f, true)
	hash := []byte("token-before-the-backup")
	if _, granted, err := s.GrantDownload(ctx, f.ID, hash, now, now.Add(time.Hour)); err != nil || !granted {
		t.Fatalf("grant: %v", err)
	}
	// An account's file, one still without its content, and an invitation.
	uid, err := s.CreateUser(ctx, User{Username: "alice", Salt: []byte("salt"), AuthHash: "hash", SealedKey: []byte("sealed"), CreatedAt: now}, 1)
	if err != nil {
		t.Fatal(err)
	}
	others := []File{sample("kept"), sample("pending")}
	others[0].UserID = uid
	for i := range others {
		others[i].CreatedAt, others[i].ExpiresAt = f.CreatedAt, f.ExpiresAt
		mustCreate(t, s, others[i], i == 0)
	}
	if _, err := s.CreateInvitation(ctx, []byte("invitation"), now, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `VACUUM INTO ?`, backup); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteFile(ctx, f.ID); err != nil { // burned after the backup
		t.Fatal(err)
	}
	s.Close()
	for _, suffix := range []string{"", "-wal", "-shm"} {
		if err := os.Remove(path + suffix); err != nil && !errors.Is(err, fs.ErrNotExist) {
			t.Fatal(err)
		}
	}
	if err := os.Rename(backup, path); err != nil {
		t.Fatal(err)
	}
	s, err = Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if restored, err := s.GetFile(ctx, f.ID); err != nil || !restored.Live(now) {
		t.Fatalf("the restore did not bring the burned file back: %v", err)
	}

	if n, err := s.ExpireFiles(ctx); err != nil || n != 3 {
		t.Fatalf("expired %d files, want 3: %v", n, err)
	}
	for _, f := range others {
		if f, err := s.GetFile(ctx, f.ID); err != nil || f.ExpiresAt.After(now) {
			t.Errorf("%s has not expired: %v", f.ID, err)
		}
	}
	if open, err := s.OpenInvitations(ctx, now); err != nil || len(open) != 1 {
		t.Errorf("open invitations after it: %v %v, want the one", open, err)
	}
	if restored, err := s.GetFile(ctx, f.ID); err != nil || restored.Live(now) {
		t.Errorf("the burned file is live after it: %v", err)
	}
	if _, granted, err := s.GrantDownload(ctx, f.ID, []byte("token"), now, now.Add(time.Minute)); err != nil || granted {
		t.Errorf("the burned file grants a download after it: %v", err)
	}
	if _, err := s.DownloadTokenExpiry(ctx, f.ID, hash); !errors.Is(err, ErrNotFound) {
		t.Errorf("a download token from before the backup is valid after it: %v", err)
	}
	purges, err := s.Purgeable(ctx, now)
	if err != nil || !slices.Contains(purges, Purge{ID: f.ID}) {
		t.Errorf("Purgeable = %v, %v; want the burned file among them", purges, err)
	}
}

func TestPurgeable(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	mustCreate(t, s, sample("live"), true)
	mustCreate(t, s, sample("expired"), true)
	mustCreate(t, s, sample("expired-pending-token"), true)
	mustCreate(t, s, sample("burned"), true)
	mustCreate(t, s, sample("burned-pending-token"), true)
	stale := sample("stale-upload")
	stale.CreatedAt = t0.Add(-2 * time.Hour)
	mustCreate(t, s, stale, false)
	fresh := sample("fresh-upload")
	fresh.CreatedAt = t0.Add(-30 * time.Minute)
	mustCreate(t, s, fresh, false)

	// Three downloads use each burned file up; only a token that has not
	// expired is pending.
	for i := range 3 {
		grant(t, s, "burned", fmt.Sprint("burned-", i), t0.Add(-time.Minute))
	}
	for i := range 2 {
		grant(t, s, "burned-pending-token", fmt.Sprint("old-", i), t0.Add(-time.Minute))
	}
	for _, id := range []string{"expired-pending-token", "burned-pending-token"} {
		grant(t, s, id, id, t0.Add(5*time.Minute))
	}
	for _, id := range []string{"expired", "expired-pending-token"} {
		if _, err := s.db.Exec(`UPDATE files SET expires_at = ? WHERE id = ?`, t0.Add(-time.Second).Unix(), id); err != nil {
			t.Fatal(err)
		}
	}

	purgeable := func(now time.Time) map[string]bool {
		purges, err := s.Purgeable(ctx, now)
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]bool{}
		for _, p := range purges {
			got[p.ID] = p.Pending
		}
		return got
	}
	// At t0 the pending tokens keep their files alive and the fresh upload is
	// inside its grace period; six minutes later only the fresh upload is kept.
	cases := []struct {
		now  time.Time
		want map[string]bool
	}{
		{t0, map[string]bool{"expired": false, "burned": false, "stale-upload": true}},
		{t0.Add(6 * time.Minute), map[string]bool{"expired": false, "burned": false, "stale-upload": true,
			"expired-pending-token": false, "burned-pending-token": false}},
		{t0.Add(2 * time.Hour), map[string]bool{"expired": false, "burned": false, "stale-upload": true,
			"expired-pending-token": false, "burned-pending-token": false, "fresh-upload": true}},
	}
	for _, tc := range cases {
		got := purgeable(tc.now)
		if len(got) != len(tc.want) {
			t.Errorf("at %v purgeable = %v, want %v", tc.now, got, tc.want)
		}
		for id, pending := range tc.want {
			if p, ok := got[id]; !ok || p != pending {
				t.Errorf("at %v %s: got (%v,%v), want pending=%v", tc.now, id, ok, p, pending)
			}
		}
	}

	if err := s.ExpireTokens(ctx, t0); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM download_tokens`).Scan(&n); err != nil || n != 2 {
		t.Errorf("download tokens after ExpireTokens = %d, err %v", n, err)
	}
}

func TestAuditLog(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	entries := []AuditEntry{
		{Event: "file.created", FileID: "file-a", IPHash: []byte{1}, UAHash: []byte{2}, At: t0},
		{Event: "file.purged", At: t0.Add(time.Hour)},
		{Event: "login.succeeded", UserID: 7, At: t0.Add(2 * time.Hour)},
	}
	for _, e := range entries {
		if err := s.RecordAudit(ctx, e); err != nil {
			t.Fatal(err)
		}
	}
	got, err := s.RecentAudit(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[0].UserID != 7 || got[1].Event != "file.purged" || got[1].FileID != "" || got[1].UserID != 0 ||
		got[2].FileID != "file-a" || string(got[2].IPHash) != "\x01" || !got[2].At.Equal(t0) {
		t.Errorf("got %+v", got)
	}
	if err := s.PurgeAudit(ctx, t0.Add(30*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.RecentAudit(ctx, 10); len(got) != 2 || got[1].Event != "file.purged" {
		t.Errorf("after purge: %+v", got)
	}
}

func TestTrimAuditKeepsTheNewest(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	for i := 0; i < 10; i++ {
		if err := s.RecordAudit(ctx, AuditEntry{Event: "e", FileID: string(rune('a' + i)), At: t0}); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := s.TrimAudit(ctx, 20); err != nil || n != 0 {
		t.Errorf("under the cap: dropped %d, err %v", n, err)
	}
	if n, err := s.TrimAudit(ctx, 4); err != nil || n != 6 {
		t.Errorf("over the cap: dropped %d, err %v", n, err)
	}
	got, _ := s.RecentAudit(ctx, 100)
	if len(got) != 4 || got[0].FileID != "j" || got[3].FileID != "g" {
		t.Errorf("kept %+v", got)
	}
}

func TestQuotaIsAtomic(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	f := sample("x")
	charge := Charge(f.SizeBytes, len(f.MetaCiphertext))
	quota := 5 * charge

	var wg sync.WaitGroup
	var created atomic.Int64
	for i := range 32 {
		wg.Go(func() {
			g := sample(fmt.Sprintf("file-%d", i))
			a, err := s.CreateFile(ctx, g, quota, free(noLimit))
			if err != nil {
				t.Error(err)
				return
			}
			if a.Created {
				created.Add(1)
			}
		})
	}
	wg.Wait()
	if n := created.Load(); n != 5 {
		t.Errorf("%d created under a quota for 5", n)
	}
	if used, _ := s.Usage(ctx); used != quota {
		t.Errorf("usage %d, want %d", used, quota)
	}
}

// Content that has arrived is no longer in the free space; content still to
// come must find its place there.
func TestCreateFitsTheRoomBesidePendingRecords(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	f := sample("x")
	charge := Charge(f.SizeBytes, len(f.MetaCiphertext))
	mustCreate(t, s, sample("stored"), true)
	mustCreate(t, s, sample("pending"), false)
	for _, tc := range []struct {
		space int64
		want  Admission
	}{
		{2*charge - 1, Admission{false, 2 * charge, charge - 1}},
		{2 * charge, Admission{true, 2 * charge, charge}},
		{2 * charge, Admission{false, 3 * charge, 0}},
		{3 * charge, Admission{true, 3 * charge, charge}},
		{-1, Admission{false, 4 * charge, -1 - 3*charge}},
	} {
		got, err := s.CreateFile(ctx, sample(fmt.Sprint("file-", tc.space, tc.want.Created)), noLimit, free(tc.space))
		if err != nil || got != tc.want {
			t.Errorf("space for %d charges: %+v (%v), want %+v", tc.space/charge, got, err, tc.want)
		}
	}
}

func TestUsageFollowsEveryDeletePath(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	mustCreate(t, s, sample("deleted"), true)
	mustCreate(t, s, sample("pending"), false)
	burned := sample("burned")
	burned.DownloadsLeft = 1
	mustCreate(t, s, burned, true)
	mustCreate(t, s, sample("kept"), true)

	if err := s.DeleteFile(ctx, "deleted"); err != nil {
		t.Fatal(err)
	}
	if ok, _ := s.DeleteIfPending(ctx, "pending"); !ok {
		t.Fatal("pending not deleted")
	}
	grant(t, s, "burned", "used", t0.Add(-time.Minute))
	if ok, _ := s.DeleteIfBurned(ctx, "burned", t0); !ok {
		t.Fatal("burned not deleted")
	}
	var sum int64
	if err := s.db.QueryRow(`SELECT COALESCE(SUM(charge), 0) FROM files`).Scan(&sum); err != nil {
		t.Fatal(err)
	}
	f := sample("kept")
	if used, _ := s.Usage(ctx); used != sum || used != Charge(f.SizeBytes, len(f.MetaCiphertext)) {
		t.Errorf("usage %d, sum of charges %d", used, sum)
	}
}

func TestQuotaMigrationChargesExistingRecords(t *testing.T) {
	all, err := fs.Sub(migrations, "migrations")
	if err != nil {
		t.Fatal(err)
	}
	before := fstest.MapFS{}
	for _, name := range []string{"0001_files.sql", "0002_audit.sql"} {
		data, err := fs.ReadFile(all, name)
		if err != nil {
			t.Fatal(err)
		}
		before[name] = &fstest.MapFile{Data: data}
	}
	db, err := sql.Open("sqlite", "file:"+filepath.Join(t.TempDir(), "old.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	if err := migrate(ctx, db, before); err != nil {
		t.Fatal(err)
	}
	for i, size := range []int64{1000, 2000} {
		_, err := db.Exec(`INSERT INTO files (id, size_bytes, meta_ciphertext, auth_key, owner_token_hash,
			downloads_left, expires_at, created_at) VALUES (?, ?, ?, x'00', x'00', 1, 0, 0)`,
			fmt.Sprintf("old-%d", i), size, make([]byte, 100))
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := migrate(ctx, db, all); err != nil {
		t.Fatal(err)
	}
	var used int64
	if err := db.QueryRow(`SELECT charged FROM usage WHERE id = 1`).Scan(&used); err != nil {
		t.Fatal(err)
	}
	if want := Charge(1000, 100) + Charge(2000, 100); used != want {
		t.Errorf("usage after migration %d, want %d", used, want)
	}
}

// An existing database gives new accounts ids above every id its accounts
// and audit entries hold, including that of a deleted newest account (F60).
func TestAccountIDMigrationSkipsAuditedIDs(t *testing.T) {
	all, err := fs.Sub(migrations, "migrations")
	if err != nil {
		t.Fatal(err)
	}
	before := fstest.MapFS{}
	for _, name := range []string{"0001_files.sql", "0002_audit.sql", "0003_quota.sql",
		"0004_accounts.sql", "0005_totp.sql", "0006_account_files.sql"} {
		data, err := fs.ReadFile(all, name)
		if err != nil {
			t.Fatal(err)
		}
		before[name] = &fstest.MapFile{Data: data}
	}
	db, err := sql.Open("sqlite", "file:"+filepath.Join(t.TempDir(), "old.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	if err := migrate(ctx, db, before); err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{
		`INSERT INTO users (id, username, salt, auth_hash, sealed_key, created_at) VALUES
			(1, 'a', x'00', 'h', x'00', 0), (2, 'b', x'00', 'h', x'00', 0), (3, 'c', x'00', 'h', x'00', 0)`,
		`DELETE FROM users WHERE id = 3`,
		`INSERT INTO audit_log (event, user_id, created_at) VALUES ('account.deleted', 3, 0)`,
	} {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	if err := migrate(ctx, db, all); err != nil {
		t.Fatal(err)
	}
	s := &Store{db: db, claimed: map[string]bool{}}
	if id, err := s.CreateUser(ctx, user("d"), 10); err != nil || id != 4 {
		t.Errorf("first account after the migration got id %d (%v), want 4", id, err)
	}
}

// Transactions take the write lock when they begin, so one that reads and
// then writes never fails because another wrote in between (F39).
func TestTransactionsThatReadThenWriteSucceed(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	id, _ := s.CreateUser(ctx, user("alice"), 10)
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			tx, err := s.db.BeginTx(ctx, nil)
			if err != nil {
				t.Error(err)
				return
			}
			defer tx.Rollback() //nolint:errcheck // no-op after Commit
			var n int
			if err := tx.QueryRowContext(ctx, `SELECT totp_failures FROM users WHERE id = ?`, id).Scan(&n); err != nil {
				t.Error(err)
				return
			}
			time.Sleep(time.Millisecond) // room for another transaction to write
			if _, err := tx.ExecContext(ctx, `UPDATE users SET totp_failures = ? WHERE id = ?`, n+1, id); err != nil {
				t.Error(err)
				return
			}
			if err := tx.Commit(); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	var n int
	if err := s.db.QueryRow(`SELECT totp_failures FROM users WHERE id = ?`, id).Scan(&n); err != nil || n != 16 {
		t.Errorf("16 transactions counted %d (%v)", n, err)
	}
}

// A command may meet a wrong directory or the database of another version,
// whose server may be running on it. It changes neither (D049).
func TestOpenExistingCreatesAndMigratesNothing(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "vault.db")
	if _, err := OpenExisting(ctx, path); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing: %v", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a database was made: %v", err)
	}
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenExisting(ctx, path); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("empty: %v", err)
	}
	if info, err := os.Stat(path); err != nil || info.Size() != 0 {
		t.Errorf("the empty file was written to: %v %v", info, err)
	}

	s, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	beside, err := OpenExisting(ctx, path)
	if err != nil {
		t.Fatalf("beside an open store: %v", err)
	}
	beside.Close()
	for _, tc := range []struct{ change, want string }{
		{`DELETE FROM schema_migrations WHERE version = (SELECT MAX(version) FROM schema_migrations)`, "start this version's server once first"},
		{`INSERT INTO schema_migrations (version, applied_at) VALUES (9999, 0)`, "from a later version"},
	} {
		if _, err := s.db.Exec(tc.change); err != nil {
			t.Fatal(err)
		}
		var before, after int
		count := func(n *int) {
			if err := s.db.QueryRow(`SELECT COUNT(*) FROM schema_migrations`).Scan(n); err != nil {
				t.Fatal(err)
			}
		}
		count(&before)
		if _, err := OpenExisting(ctx, path); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%v, want %q", err, tc.want)
		}
		if count(&after); after != before {
			t.Errorf("%d migrations applied by a command", after-before)
		}
	}
}

// A backup taken before an upgrade is restored under the new version.
func TestOpenRestoredTakesAnEarlierVersionsDatabaseAndNoLaterOne(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "vault.db")
	for range 2 { // missing, then empty
		if _, err := OpenRestored(ctx, path); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("no database: %v", err)
		}
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	first, err := migrations.ReadFile("migrations/0001_files.sql")
	if err != nil {
		t.Fatal(err)
	}
	db, err := connect(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := migrate(ctx, db, fstest.MapFS{"0001_files.sql": {Data: first}}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`
		INSERT INTO files VALUES ('a', 1, x'00', x'00', x'00', 1, 9000000000, 1, 1)`); err != nil {
		t.Fatal(err)
	}
	db.Close()

	s, err := OpenRestored(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, want := range []int64{1, 0} { // a second run finds nothing left
		if n, err := s.ExpireFiles(ctx); err != nil || n != want {
			t.Errorf("expired %d files, want %d: %v", n, want, err)
		}
	}

	if _, err := s.db.Exec(`INSERT INTO schema_migrations (version, applied_at) VALUES (9999, 0)`); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenRestored(ctx, path); err == nil || !strings.Contains(err.Error(), "from a later version") {
		t.Errorf("a later version's database: %v", err)
	}
}

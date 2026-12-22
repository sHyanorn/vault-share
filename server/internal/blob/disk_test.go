package blob

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const id = "AAAAAAAAAAAAAAAAAAAAAA"

func newDisk(t *testing.T) (*Disk, string) {
	t.Helper()
	root := filepath.Join(t.TempDir(), "blobs")
	d, err := NewDisk(root)
	if err != nil {
		t.Fatal(err)
	}
	return d, root
}

func TestValidID(t *testing.T) {
	for _, ok := range []string{id, "abcdefghijklmnopqrstuv", "-_-_-_-_-_-_-_-_-_-_-_"} {
		if !ValidID(ok) {
			t.Errorf("%q rejected", ok)
		}
	}
	for _, bad := range []string{"", "../../../../etc/passwd", "AAAAAAAAAAAAAAAAAAAAA", "AAAAAAAAAAAAAAAAAAAAAAA",
		"AAAAAAAAAAAAAAAAAAAA+/", "AAAAAAAAAAAAAAAAAAAAA\n", "tmp/AAAAAAAAAAAAAAAAA"} {
		if ValidID(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestInvalidIDsNeverTouchTheFilesystem(t *testing.T) {
	d, root := newDisk(t)
	// The contract checks what every operation returns for an invalid id;
	// this checks that a refused write left nothing outside the root.
	if err := d.Put(context.Background(), "../escape", 1, strings.NewReader("x")); !errors.Is(err, ErrInvalidID) {
		t.Errorf("Put: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "..", "escape")); err == nil {
		t.Error("a file escaped the root")
	}
}

func TestIDsListOnlyBlobs(t *testing.T) {
	d, root := newDisk(t)
	if err := d.Put(context.Background(), id, 1, strings.NewReader("x")); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"notes.txt", "tmp/upload-partial"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var listed []string
	for got, err := range d.IDs(context.Background()) {
		if err != nil {
			t.Fatal(err)
		}
		listed = append(listed, got)
	}
	if len(listed) != 1 || listed[0] != id {
		t.Errorf("listed %q", listed)
	}
}

func TestSweepRemovesOnlyOldTempFiles(t *testing.T) {
	d, root := newDisk(t)
	old := filepath.Join(root, "tmp", "upload-old")
	fresh := filepath.Join(root, "tmp", "upload-fresh")
	for _, name := range []string{old, fresh} {
		if err := os.WriteFile(name, []byte("partial"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	stale := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(old, stale, stale); err != nil {
		t.Fatal(err)
	}
	if err := d.Sweep(context.Background(), time.Now().Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(old); err == nil {
		t.Error("old temp file survived")
	}
	if _, err := os.Stat(fresh); err != nil {
		t.Error("fresh temp file was removed")
	}
}

// A sparse file stands for the part of an upload that is on the disk: its
// size is far beyond what other programs change meanwhile.
func TestRoomCountsUploadsInProgressAsNotWritten(t *testing.T) {
	d, dir := newDisk(t)
	ctx := context.Background()
	before, err := d.Room(ctx)
	if err != nil || before <= 0 {
		t.Fatalf("room %d (%v)", before, err)
	}
	const part, uploads = 1 << 40, 3
	for i := range uploads {
		f, err := os.Create(filepath.Join(dir, "tmp", fmt.Sprintf("upload-%d", i)))
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if err := f.Truncate(part); err != nil {
			t.Skipf("no sparse file of 1 TiB here: %v", err)
		}
	}
	after, err := d.Room(ctx)
	if diff := after - before; err != nil || diff < uploads*part-part/2 || diff > uploads*part+part/2 {
		t.Errorf("room grew by %d (%v) with %d uploads of %d in progress", diff, err, uploads, int64(part))
	}
}

func TestCheckFailsOnceTheDirectoryIsGone(t *testing.T) {
	d, root := newDisk(t)
	ctx := context.Background()
	if err := d.Check(ctx); err != nil {
		t.Fatalf("Check on a working directory: %v", err)
	}
	if entries, err := os.ReadDir(filepath.Join(root, "tmp")); err != nil || len(entries) != 0 {
		t.Errorf("Check left %d files in tmp: %v", len(entries), err)
	}
	if err := os.RemoveAll(root); err != nil {
		t.Fatal(err)
	}
	if err := d.Check(ctx); err == nil {
		t.Error("Check passed on a deleted directory")
	}
}

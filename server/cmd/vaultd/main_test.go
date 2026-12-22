package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/sHyanorn/vault-share/server/internal/blob"
	"github.com/sHyanorn/vault-share/server/internal/store"
)

// TestMain runs vaultd itself in the processes that startVaultd starts from
// this test binary.
func TestMain(m *testing.M) {
	if os.Getenv("RUN_VAULTD") != "" {
		main()
		return
	}
	os.Exit(m.Run())
}

// vaultdCommand is vaultd over dir on addr in a process of its own, or one of
// its commands when args name it.
func vaultdCommand(ctx context.Context, dir, addr string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, os.Args[0], args...)
	cmd.Env = append(os.Environ(), "RUN_VAULTD=1", "VAULT_DATA_DIR="+dir, "VAULT_LISTEN_ADDR="+addr, "VAULT_BASE_URL=http://"+addr)
	return cmd
}

// startVaultd starts vaultd over dir on a free port and returns it with its
// address once it answers.
func startVaultd(t *testing.T, dir string) (*exec.Cmd, string) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	cmd := vaultdCommand(context.Background(), dir, addr)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	for range 200 {
		if resp, err := http.Get("http://" + addr + "/healthz"); err == nil {
			resp.Body.Close()
			return cmd, addr
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("vaultd does not answer")
	return nil, ""
}

// What an upload had written when vaultd stopped is written by nobody any
// more. Left there, it would count as room for new uploads for an hour, on a
// disk that it fills.
func TestAStartDropsTheUploadsTheLastOneLeft(t *testing.T) {
	const size, sent = 8 << 20, 4 << 20
	dir := t.TempDir()
	partial := func() (names []string, bytes int64) {
		entries, err := os.ReadDir(filepath.Join(dir, "blobs", "tmp"))
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			if info, err := entry.Info(); err == nil {
				names, bytes = append(names, entry.Name()), bytes+info.Size()
			}
		}
		return names, bytes
	}

	vaultd, addr := startVaultd(t, dir)
	b64 := base64.RawURLEncoding.EncodeToString
	body := fmt.Sprintf(`{"size":%d,"meta":%q,"auth_key":%q,"expires_in":3600,"max_downloads":1}`,
		size, b64(make([]byte, 64)), b64(make([]byte, 32)))
	resp, err := http.Post("http://"+addr+"/api/v1/files", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var created struct {
		Owner string `json:"owner_token"`
		URL   string `json:"upload_url"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&created); err != nil || resp.StatusCode != http.StatusCreated {
		t.Fatalf("create: %d %v", resp.StatusCode, err)
	}
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprintf(conn, "PUT %s HTTP/1.1\r\nHost: %s\r\nAuthorization: Bearer %s\r\nContent-Length: %d\r\n\r\n", created.URL, addr, created.Owner, size)
	if _, err := conn.Write(make([]byte, sent)); err != nil {
		t.Fatal(err)
	}
	for range 200 {
		if _, n := partial(); n == sent {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := vaultd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = vaultd.Wait()

	// Another command that opens the directory leaves it alone: vaultd may
	// be running.
	if _, err := blob.NewDisk(filepath.Join(dir, "blobs")); err != nil {
		t.Fatal(err)
	}
	if _, n := partial(); n != sent {
		t.Fatalf("%d bytes left by the stopped upload, want %d", n, sent)
	}
	startVaultd(t, dir)
	if names, n := partial(); n != 0 {
		t.Errorf("after the restart %v still hold %d bytes", names, n)
	}
}

// writePartial puts a partial upload into dir.
func writePartial(t *testing.T, dir string) string {
	t.Helper()
	tmp := filepath.Join(dir, "blobs", "tmp")
	if err := os.MkdirAll(tmp, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(tmp, "upload-x")
	if err := os.WriteFile(path, []byte("abc"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// refusedStart starts vaultd over dir, which must fail with want and leave
// the partial upload alone.
func refusedStart(t *testing.T, dir, partial, want string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := vaultdCommand(ctx, dir, "127.0.0.1:0").CombinedOutput()
	if err == nil || !strings.Contains(string(out), want) {
		t.Errorf("start: %v, want a refusal with %q: %s", err, want, out)
	}
	if _, err := os.Stat(partial); err != nil {
		t.Errorf("the refused start took the partial upload with it: %v", err)
	}
}

// Two servers over one directory delete each other's running uploads, and
// the clean-up of one takes records the other is writing to.
func TestOneVaultdPerDataDir(t *testing.T) {
	dir := t.TempDir()
	running, _ := startVaultd(t, dir)
	refusedStart(t, dir, writePartial(t, dir), "another vaultd runs over the data directory "+dir+"\n")

	// However one ends, the next starts at once.
	for _, sig := range []os.Signal{syscall.SIGTERM, syscall.SIGKILL} {
		if err := running.Process.Signal(sig); err != nil {
			t.Fatal(err)
		}
		_ = running.Wait()
		running, _ = startVaultd(t, dir)
	}
}

// Content without its database may be a restore half done.
func TestAStartWithoutItsDatabaseKeepsPartialUploads(t *testing.T) {
	dir := t.TempDir()
	partial := writePartial(t, dir)
	if err := os.WriteFile(filepath.Join(dir, "blobs", storedID), []byte("abc"), 0o600); err != nil {
		t.Fatal(err)
	}
	refusedStart(t, dir, partial, "Restore the database")
}

// An upgrade must not stop an instance whose filesystem has no locks.
func TestADataDirThatCannotBeLockedOnlyWarns(t *testing.T) {
	var log bytes.Buffer
	dir := filepath.Join(t.TempDir(), "missing")
	lock, err := lockDataDir(dir, slog.New(slog.NewTextHandler(&log, nil)))
	if err != nil {
		t.Fatalf("refused: %v", err)
	}
	lock.Close()
	if !strings.Contains(log.String(), "level=WARN") || !strings.Contains(log.String(), dir) {
		t.Errorf("want a warning that names the directory: %s", log.String())
	}
}

const storedID = "AAAAAAAAAAAAAAAAAAAAAA"

func TestNewDatabaseOverStoredContentIsRefused(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "vault.db")
	blobs, err := blob.NewDisk(filepath.Join(dir, "blobs"))
	if err != nil {
		t.Fatal(err)
	}
	if err := refuseNewDatabaseOverContent(ctx, dbPath, blobs); err != nil {
		t.Fatalf("a first start on empty storage was refused: %v", err)
	}
	if err := blobs.Put(ctx, storedID, 3, strings.NewReader("abc")); err != nil {
		t.Fatal(err)
	}

	_, err = openDatabase(ctx, dbPath, blobs)
	if err == nil || !strings.Contains(err.Error(), storedID) || !strings.Contains(err.Error(), "Restore the database") {
		t.Errorf("no database, stored content: %v, want a refusal that names the content and the remedy", err)
	}
	if _, statErr := os.Stat(dbPath); !errors.Is(statErr, fs.ErrNotExist) {
		t.Errorf("the refusal left a database behind, so a second start would pass: %v", statErr)
	}

	// An empty file is what an interrupted first start leaves.
	if err := os.WriteFile(dbPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := refuseNewDatabaseOverContent(ctx, dbPath, blobs); err == nil {
		t.Error("an empty database file over stored content was accepted")
	}

	st, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	st, err = openDatabase(ctx, dbPath, blobs)
	if err != nil {
		t.Fatalf("an existing database was refused: %v", err)
	}
	st.Close()
}

func TestMissingAccountKeyBesideAccountsIsRefused(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	keyPath := filepath.Join(dir, accountKeyFile)
	st, err := store.Open(ctx, filepath.Join(dir, "vault.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	first, err := loadAccountKey(ctx, dir, st)
	if err != nil {
		t.Fatalf("a first start without accounts was refused: %v", err)
	}
	// Lost before anyone signed up: nothing depends on it yet.
	if err := os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}
	if _, err := loadAccountKey(ctx, dir, st); err != nil {
		t.Fatalf("no key, no accounts: %v", err)
	}

	u := store.User{Username: "alice", Salt: []byte("salt"), AuthHash: "hash", SealedKey: []byte("sealed"), CreatedAt: time.Unix(1, 0)}
	if _, err := st.CreateUser(ctx, u, 1); err != nil {
		t.Fatal(err)
	}
	key, err := loadAccountKey(ctx, dir, st)
	if err != nil || bytes.Equal(key, first) {
		t.Fatalf("existing key beside accounts: %v, the removed key came back: %t", err, bytes.Equal(key, first))
	}

	if err := os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}
	_, err = loadAccountKey(ctx, dir, st)
	if err == nil || !strings.Contains(err.Error(), keyPath) || !strings.Contains(err.Error(), "docs/OPERATIONS.md") {
		t.Errorf("no key beside accounts: %v, want a refusal that names the file and the manual", err)
	}
	if _, statErr := os.Stat(keyPath); !errors.Is(statErr, fs.ErrNotExist) {
		t.Errorf("the refusal left a key behind, so a second start would pass: %v", statErr)
	}

	// The documented way out: a key the operator creates on purpose.
	if err := os.WriteFile(keyPath, bytes.Repeat([]byte{7}, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	if key, err := loadAccountKey(ctx, dir, st); err != nil || key[0] != 7 {
		t.Errorf("an operator-made key was not used: %v", err)
	}
}

func TestQuotaBeyondTheDiskIsLogged(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	blobs, err := blob.NewDisk(filepath.Join(dir, "blobs"))
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(ctx, filepath.Join(dir, "vault.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	room, err := blobs.Room(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		blobs blob.Store
		quota int64
		want  bool
	}{
		{"a small quota", blobs, 1 << 20, false},
		{"twice the free space", blobs, 2 * room, true},
		{"S3", &blob.S3{}, 1 << 50, false},
	} {
		var logs bytes.Buffer
		if err := warnQuotaBeyondDisk(ctx, slog.New(slog.NewJSONHandler(&logs, nil)), tc.blobs, st, tc.quota); err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(logs.String(), "VAULT_MAX_TOTAL_BYTES"); got != tc.want {
			t.Errorf("%s: warned %t, want %t: %s", tc.name, got, tc.want, logs.String())
		}
	}
}

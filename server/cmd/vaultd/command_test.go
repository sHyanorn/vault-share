package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/sHyanorn/vault-share/server/internal/audit"
	"github.com/sHyanorn/vault-share/server/internal/store"
)

// operate runs a command over dir and returns what it prints to each stream.
func operate(t *testing.T, dir string, args ...string) (out, notes string, err error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := vaultdCommand(ctx, dir, "share.example", args...)
	cmd.Env = append(cmd.Env, "VAULT_LISTEN_ADDR=")
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err = cmd.Run()
	return stdout.String(), stderr.String(), err
}

func TestUnknownCommandsListTheCommands(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	for _, args := range [][]string{
		{"serve"}, {"-version"}, {""}, {"invite", "-days", "3"}, {"invite", "alice"}, {"invite", "-expires", "3d"},
		{"accounts", "alice"}, {"remove"}, {"remove", "alice", "bob"}, {"remove", "-yes", "alice"}, {"expire-links", "now"},
	} {
		out, notes, err := operate(t, dir, args...)
		if err == nil || out != "" || !strings.Contains(notes, "vaultd invite [-expires 72h]") || !strings.Contains(notes, "vaultd remove NAME") {
			t.Errorf("%q: %v, printed %q and %q, want an error with the commands", args, err, out, notes)
		}
	}
	for _, expires := range []string{"0s", "-1h", "721h"} {
		if _, notes, err := operate(t, dir, "invite", "-expires", expires); err == nil || !strings.Contains(notes, "at most 720h") {
			t.Errorf("-expires %s: %v %q", expires, err, notes)
		}
	}
}

// The restore asks the image with -h whether it has the command, before it
// touches the data.
func TestHelpNeedsNoDatabase(t *testing.T) {
	out, notes, err := operate(t, filepath.Join(t.TempDir(), "none"), "expire-links", "-h")
	if err != nil || out != usage+"\n" || notes != "" {
		t.Errorf("%v, printed %q and %q, want the commands", err, out, notes)
	}
}

func TestCommandsMakeNoDatabase(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "wrong")
	for _, args := range [][]string{{"invite"}, {"accounts"}, {"remove", "alice"}, {"expire-links"}} {
		_, notes, err := operate(t, dir, args...)
		if err == nil || !strings.Contains(notes, "no database in "+dir) || !strings.Contains(notes, "VAULT_DATA_DIR") {
			t.Errorf("%q in a wrong directory: %v %q", args, err, notes)
		}
	}
	if _, err := os.Stat(dir); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a command made the directory: %v", err)
	}
}

// SQLite says "unable to open database file (14)" to another user than the
// server's, as in docker compose exec --user.
func TestCommandsNameTheFileTheyMayNotOpen(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root may open every file")
	}
	dir := t.TempDir()
	file := filepath.Join(dir, databaseFile)
	if err := os.WriteFile(file, []byte("x"), 0o000); err != nil {
		t.Fatal(err)
	}
	_, notes, err := operate(t, dir, "accounts")
	if err == nil || !strings.Contains(notes, "open "+file+": permission denied") || !strings.Contains(notes, "the user the server runs as") {
		t.Errorf("%v %q", err, notes)
	}
}

func TestInviteSaysWhenNobodyNeedsIt(t *testing.T) {
	dir := t.TempDir()
	startVaultd(t, dir)
	for _, tc := range []struct {
		signup, uploads string
		want            int
	}{{"closed", "accounts", 0}, {"open", "accounts", 1}, {"closed", "open", 1}, {"open", "open", 2}} {
		t.Setenv("VAULT_SIGNUP", tc.signup)
		t.Setenv("VAULT_UPLOADS", tc.uploads)
		out, notes, err := operate(t, dir, "invite")
		if err != nil || strings.Count(out, "\n") != 1 {
			t.Fatalf("invite: %v, printed %q", err, out)
		}
		if n := strings.Count(notes, " is open.\n"); n != tc.want ||
			strings.Contains(notes, "VAULT_SIGNUP") != (tc.signup == "open") || strings.Contains(notes, "VAULT_UPLOADS") != (tc.uploads == "open") {
			t.Errorf("sign-ups %s, uploads %s: %q", tc.signup, tc.uploads, notes)
		}
	}
}

// The operator's whole round beside a running server, and again with it
// stopped: a link, its account, the list, and the account's end.
func TestCommandsBesideARunningServer(t *testing.T) {
	t.Setenv("VAULT_SIGNUP", "closed")
	t.Setenv("VAULT_UPLOADS", "accounts")
	dir := t.TempDir()
	server, addr := startVaultd(t, dir)
	run := func(args ...string) string {
		t.Helper()
		out, notes, err := operate(t, dir, args...)
		if err != nil {
			t.Fatalf("%q: %v %s", args, err, notes)
		}
		return out
	}
	post := func(path, body string, cookies []*http.Cookie) *http.Response {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, "http://"+addr+"/api/v1"+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range cookies {
			req.AddCookie(c)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { resp.Body.Close() })
		return resp
	}

	link := regexp.MustCompile(`^http://share\.example/invite#([A-Za-z0-9_-]{22})\n$`).FindStringSubmatch(run("invite"))
	if link == nil {
		t.Fatal("invite prints no link")
	}
	// How long the listed invitation works, to the minute.
	valid := func(name string) time.Duration {
		t.Helper()
		row := regexp.MustCompile(`(?m)^` + name + ` +(\S+ \S+ UTC) +(\S+ \S+ UTC)$`).FindStringSubmatch(run("accounts"))
		if row == nil {
			t.Fatalf("%s is not listed", name)
		}
		made, _ := time.Parse(timeFormat, row[1])
		expires, _ := time.Parse(timeFormat, row[2])
		return expires.Sub(made)
	}
	if got := valid("invite:1"); got != 72*time.Hour {
		t.Errorf("an invitation works for %v, want 72h", got)
	}
	run("invite", "-expires", "90m")
	if got := valid("invite:2"); got != 90*time.Minute {
		t.Errorf("-expires 90m works for %v", got)
	}
	run("remove", "invite:2")
	auth := strings.Repeat("A", 43)
	signup := fmt.Sprintf(`{"username":"alice","salt":%q,"auth":%q,"sealed_key":%q,"invitation":%q}`,
		strings.Repeat("A", 22), auth, strings.Repeat("A", 80), link[1])
	first := post("/account", signup, nil)
	if first.StatusCode != http.StatusCreated {
		t.Fatalf("sign-up with the link: %d", first.StatusCode)
	}
	// Alice has not signed in since.
	if list := run("accounts"); !regexp.MustCompile(`(?m)^alice +\S+ \S+ UTC +\S+ \S+ UTC +0$`).MatchString(list) {
		t.Errorf("want alice with her sign-up as her last sign-in:\n%s", list)
	}
	if again := post("/account", signup, nil); again.StatusCode != http.StatusForbidden {
		t.Errorf("a second use: %d", again.StatusCode)
	}
	second := post("/session", fmt.Sprintf(`{"username":"alice","auth":%q}`, auth), nil)
	if second.StatusCode != http.StatusOK {
		t.Fatalf("sign-in: %d", second.StatusCode)
	}
	create := fmt.Sprintf(`{"size":1000,"meta":%q,"auth_key":%q,"expires_in":3600,"max_downloads":1}`, strings.Repeat("A", 80), auth)
	created := post("/files", create, second.Cookies())
	var file struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(created.Body).Decode(&file); err != nil || created.StatusCode != http.StatusCreated {
		t.Fatalf("create: %d %v", created.StatusCode, err)
	}
	if list := run("accounts"); !regexp.MustCompile(`(?m)^alice +\S+ \S+ UTC +\S+ \S+ UTC +1$`).MatchString(list) || strings.Contains(list, "invite:") {
		t.Errorf("want alice with a sign-in and one file, and no open invitation:\n%s", list)
	}

	if out := run("remove", "alice"); out != "alice is removed, and its files with it\n" {
		t.Errorf("remove printed %q", out)
	}
	for name, cookies := range map[string][]*http.Cookie{"first": first.Cookies(), "second": second.Cookies()} {
		if resp := post("/files", create, cookies); resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("the %s browser still uploads: %d", name, resp.StatusCode)
		}
	}
	if _, notes, err := operate(t, dir, "remove", "alice"); err == nil || !strings.Contains(notes, `no account "alice"`) {
		t.Errorf("removed twice: %v %q", err, notes)
	}

	if err := server.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = server.Wait()
	st, err := store.OpenExisting(context.Background(), filepath.Join(dir, databaseFile))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	// No client tells the operator's deletion from the owner's.
	if last, err := st.RecentAudit(context.Background(), 1); err != nil || last[0].Event != audit.AccountDeleted || last[0].UserID == 0 || last[0].IPHash != nil {
		t.Errorf("last audit entry: %+v %v", last, err)
	}
	run("invite")
	if out := run("remove", "invite:3"); out != "invite:3 is taken back\n" {
		t.Errorf("remove printed %q", out)
	}
	for _, name := range []string{"invite:3", "invite:1", "invite:", "invite:x"} {
		if _, notes, err := operate(t, dir, "remove", name); err == nil || !strings.Contains(notes, "no open invitation") {
			t.Errorf("remove %s: %v %q", name, err, notes)
		}
	}
	if list := run("accounts"); strings.Contains(list, "alice") || strings.Contains(list, "invite:") {
		t.Errorf("want an empty list:\n%s", list)
	}
}

// call sends one API request to the vaultd at addr and decodes its answer
// into out unless that is nil.
func call(t *testing.T, addr, method, path, bearer, body string, cookies []*http.Cookie, out any) *http.Response {
	t.Helper()
	req, err := http.NewRequest(method, "http://"+addr+"/api/v1"+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if out != nil {
		if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
			t.Fatalf("%s %s: %d %v", method, path, resp.StatusCode, err)
		}
	}
	return resp
}

// A backup knows nothing of the links burned after it. In the restored
// directory the command ends those, the live ones and the downloads granted,
// and leaves accounts and sessions alone (F76).
func TestExpireLinksInARestoredBackup(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	server, addr := startVaultd(t, dir)
	stop := func() {
		t.Helper()
		if err := server.Process.Signal(syscall.SIGTERM); err != nil {
			t.Fatal(err)
		}
		_ = server.Wait()
	}
	auth := strings.Repeat("A", 43)
	key := make([]byte, 32) // what auth decodes to
	signup := fmt.Sprintf(`{"username":"alice","salt":%q,"auth":%q,"sealed_key":%q}`, strings.Repeat("A", 22), auth, strings.Repeat("A", 80))
	alice := call(t, addr, http.MethodPost, "/account", "", signup, nil, nil)
	if alice.StatusCode != http.StatusCreated {
		t.Fatalf("sign-up: %d", alice.StatusCode)
	}

	share := func(downloads int) string {
		t.Helper()
		var file struct {
			ID    string `json:"id"`
			Owner string `json:"owner_token"`
		}
		create := fmt.Sprintf(`{"size":64,"meta":%q,"auth_key":%q,"expires_in":3600,"max_downloads":%d}`, strings.Repeat("A", 80), auth, downloads)
		call(t, addr, http.MethodPost, "/files", "", create, nil, &file)
		if r := call(t, addr, http.MethodPut, "/files/"+file.ID+"/content", file.Owner, strings.Repeat("x", 64), nil, nil); r.StatusCode != http.StatusNoContent {
			t.Fatalf("upload: %d", r.StatusCode)
		}
		return file.ID
	}
	// grant asks for a download as the page does, and returns its token or "".
	grant := func(id string) string {
		t.Helper()
		var meta struct {
			Challenge string `json:"challenge"`
		}
		if r := call(t, addr, http.MethodGet, "/files/"+id+"/meta", "", "", nil, &meta); r.StatusCode != http.StatusOK {
			return ""
		}
		challenge, err := base64.RawURLEncoding.DecodeString(meta.Challenge)
		if err != nil {
			t.Fatal(err)
		}
		mac := hmac.New(sha256.New, key)
		mac.Write(challenge)
		var granted struct {
			Token string `json:"token"`
		}
		call(t, addr, http.MethodPost, "/files/"+id+"/download", "", fmt.Sprintf(`{"challenge":%q,"signature":%q}`,
			meta.Challenge, base64.RawURLEncoding.EncodeToString(mac.Sum(nil))), nil, &granted)
		return granted.Token
	}
	content := func(method, id, token string) int {
		t.Helper()
		return call(t, addr, method, "/files/"+id+"/content?token="+token, "", "", nil, nil).StatusCode
	}

	burned, live, begun := share(1), share(5), share(1)
	open := map[string]string{live: grant(live), begun: grant(begun)}
	_, notes, err := operate(t, dir, "expire-links")
	if err == nil || !strings.Contains(notes, "another vaultd runs over the data directory "+dir+"; stop it first") {
		t.Errorf("beside a running server: %v %q", err, notes)
	}
	if status := content(http.MethodGet, live, open[live]); status != http.StatusOK {
		t.Errorf("the refused command ended a download: %d", status)
	}

	stop()
	backup := filepath.Join(t.TempDir(), "backup")
	if err := os.CopyFS(backup, os.DirFS(dir)); err != nil {
		t.Fatal(err)
	}
	server, addr = startVaultd(t, dir)
	if status := content(http.MethodDelete, burned, grant(burned)); status != http.StatusNoContent || grant(burned) != "" {
		t.Fatalf("the link is not burned: %d", status)
	}
	stop()

	// The backup may be of an earlier version, here one without invitations.
	db, err := sql.Open("sqlite", filepath.Join(backup, databaseFile))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`DROP TABLE invitations; DELETE FROM schema_migrations WHERE version = 10`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	out, notes, err := operate(t, backup, "expire-links")
	if err != nil || out != "Links expired: 3. No link shared before now opens any more.\n" {
		t.Errorf("expire-links: %v, printed %q and %q", err, out, notes)
	}
	server, addr = startVaultd(t, backup)
	for name, id := range map[string]string{"burned": burned, "live": live, "begun": begun} {
		if grant(id) != "" {
			t.Errorf("the %s link gives a download after the restore", name)
		}
	}
	for id, token := range open {
		if status := content(http.MethodGet, id, token); status != http.StatusNotFound {
			t.Errorf("a download granted before the restore goes on: %d", status)
		}
	}
	if r := call(t, addr, http.MethodGet, "/session", "", "", alice.Cookies(), nil); r.StatusCode != http.StatusOK {
		t.Errorf("alice's session: %d", r.StatusCode)
	}
	if r := call(t, addr, http.MethodPost, "/session", "", fmt.Sprintf(`{"username":"alice","auth":%q}`, auth), nil, nil); r.StatusCode != http.StatusOK {
		t.Errorf("alice's sign-in: %d", r.StatusCode)
	}
	stop()
}

// The image has no directory for temporary files, so SQLite must make none,
// neither for the journal of a statement that changes many rows nor for a
// long sort (F77). The directory it finds here is deleted already and takes
// no new file, at least on ext4 as in CI; tmpfs would still take one.
func TestCommandsNeedNoTemporaryFile(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(t.Context(), filepath.Join(dir, databaseFile))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateUser(t.Context(), store.User{Username: "alice", Salt: []byte{1}, SealedKey: []byte{1}}, 1); err != nil {
		t.Fatal(err)
	}
	st.Close()
	db, err := sql.Open("sqlite", filepath.Join(dir, databaseFile))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`
		WITH RECURSIVE n (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 500)
		INSERT INTO files (id, size_bytes, meta_ciphertext, auth_key, owner_token_hash, downloads_left, expires_at, created_at, uploaded_at, user_id)
		SELECT i, 1, zeroblob(1024), x'00', x'00', 1, 1 << 40, 1, 1, 1 FROM n;
		WITH RECURSIVE n (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 60000)
		INSERT INTO audit_log (event, user_id, created_at) SELECT ?, i << 40, 1 << 40 FROM n`, audit.LoginSucceeded); err != nil {
		t.Fatal(err)
	}
	db.Close()

	gone := filepath.Join(t.TempDir(), "gone")
	if err := os.Mkdir(gone, 0o700); err != nil {
		t.Fatal(err)
	}
	open, err := os.Open(gone)
	if err != nil {
		t.Fatal(err)
	}
	defer open.Close()
	if err := os.Remove(gone); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SQLITE_TMPDIR", fmt.Sprintf("/proc/%d/fd/%d", os.Getpid(), open.Fd()))
	for _, args := range [][]string{{"accounts"}, {"expire-links"}, {"remove", "alice"}} {
		if _, notes, err := operate(t, dir, args...); err != nil {
			t.Errorf("%q: %v %s", args, err, notes)
		}
	}
}

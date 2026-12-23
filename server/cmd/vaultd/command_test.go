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
	return operateWith(t, dir, "", args...)
}

// operateWith is operate with something typed when the command asks.
func operateWith(t *testing.T, dir, typed string, args ...string) (out, notes string, err error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := vaultdCommand(ctx, dir, "share.example", args...)
	cmd.Env = append(cmd.Env, "VAULT_LISTEN_ADDR=")
	var stdout, stderr bytes.Buffer
	cmd.Stdin, cmd.Stdout, cmd.Stderr = strings.NewReader(typed), &stdout, &stderr
	err = cmd.Run()
	return stdout.String(), stderr.String(), err
}

func TestUnknownCommandsListTheCommands(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	for _, args := range [][]string{
		{"serve"}, {"-version"}, {""}, {"invite", "-days", "3"}, {"invite", "alice"}, {"invite", "-expires", "3d"},
		{"accounts", "alice"}, {"remove"}, {"remove", "alice", "bob"}, {"remove", "-yes", "alice"}, {"expire-links", "now"},
		{"show", "a", "b"}, {"delete", "a", "b"},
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
	for _, args := range [][]string{{"invite"}, {"accounts"}, {"remove", "alice"}, {"expire-links"}, {"show", testID}, {"delete", testID}} {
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

// linkClient shares and downloads as the page does.
type linkClient struct {
	t    *testing.T
	addr string
}

// linkAuth is the auth key of its files, 32 zero bytes.
var linkAuth = strings.Repeat("A", 43)

func (c linkClient) create(downloads int, cookies []*http.Cookie) (id, owner string) {
	c.t.Helper()
	var file struct {
		ID    string `json:"id"`
		Owner string `json:"owner_token"`
	}
	body := fmt.Sprintf(`{"size":64,"meta":%q,"auth_key":%q,"expires_in":3600,"max_downloads":%d}`, strings.Repeat("A", 80), linkAuth, downloads)
	if r := call(c.t, c.addr, http.MethodPost, "/files", "", body, cookies, &file); r.StatusCode != http.StatusCreated {
		c.t.Fatalf("create: %d", r.StatusCode)
	}
	return file.ID, file.Owner
}

func (c linkClient) share(downloads int, cookies ...*http.Cookie) string {
	c.t.Helper()
	id, owner := c.create(downloads, cookies)
	if r := call(c.t, c.addr, http.MethodPut, "/files/"+id+"/content", owner, strings.Repeat("x", 64), nil, nil); r.StatusCode != http.StatusNoContent {
		c.t.Fatalf("upload: %d", r.StatusCode)
	}
	return id
}

// grant asks for a download and returns its token or "".
func (c linkClient) grant(id string) string {
	c.t.Helper()
	var meta struct {
		Challenge string `json:"challenge"`
	}
	if r := call(c.t, c.addr, http.MethodGet, "/files/"+id+"/meta", "", "", nil, &meta); r.StatusCode != http.StatusOK {
		return ""
	}
	challenge, err := base64.RawURLEncoding.DecodeString(meta.Challenge)
	if err != nil {
		c.t.Fatal(err)
	}
	mac := hmac.New(sha256.New, make([]byte, 32))
	mac.Write(challenge)
	var granted struct {
		Token string `json:"token"`
	}
	call(c.t, c.addr, http.MethodPost, "/files/"+id+"/download", "", fmt.Sprintf(`{"challenge":%q,"signature":%q}`,
		meta.Challenge, base64.RawURLEncoding.EncodeToString(mac.Sum(nil))), nil, &granted)
	return granted.Token
}

func (c linkClient) content(method, id, token string) int {
	c.t.Helper()
	return call(c.t, c.addr, method, "/files/"+id+"/content?token="+token, "", "", nil, nil).StatusCode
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
	signup := fmt.Sprintf(`{"username":"alice","salt":%q,"auth":%q,"sealed_key":%q}`, strings.Repeat("A", 22), auth, strings.Repeat("A", 80))
	alice := call(t, addr, http.MethodPost, "/account", "", signup, nil, nil)
	if alice.StatusCode != http.StatusCreated {
		t.Fatalf("sign-up: %d", alice.StatusCode)
	}

	links := linkClient{t, addr}
	burned, live, begun := links.share(1), links.share(5), links.share(1)
	open := map[string]string{live: links.grant(live), begun: links.grant(begun)}
	_, notes, err := operate(t, dir, "expire-links")
	if err == nil || !strings.Contains(notes, "another vaultd runs over the data directory "+dir+"; stop it first") {
		t.Errorf("beside a running server: %v %q", err, notes)
	}
	if status := links.content(http.MethodGet, live, open[live]); status != http.StatusOK {
		t.Errorf("the refused command ended a download: %d", status)
	}

	stop()
	backup := filepath.Join(t.TempDir(), "backup")
	if err := os.CopyFS(backup, os.DirFS(dir)); err != nil {
		t.Fatal(err)
	}
	server, links.addr = startVaultd(t, dir)
	if status := links.content(http.MethodDelete, burned, links.grant(burned)); status != http.StatusNoContent || links.grant(burned) != "" {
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
	server, links.addr = startVaultd(t, backup)
	for name, id := range map[string]string{"burned": burned, "live": live, "begun": begun} {
		if links.grant(id) != "" {
			t.Errorf("the %s link gives a download after the restore", name)
		}
	}
	for id, token := range open {
		if status := links.content(http.MethodGet, id, token); status != http.StatusNotFound {
			t.Errorf("a download granted before the restore goes on: %d", status)
		}
	}
	if r := call(t, links.addr, http.MethodGet, "/session", "", "", alice.Cookies(), nil); r.StatusCode != http.StatusOK {
		t.Errorf("alice's session: %d", r.StatusCode)
	}
	if r := call(t, links.addr, http.MethodPost, "/session", "", fmt.Sprintf(`{"username":"alice","auth":%q}`, auth), nil, nil); r.StatusCode != http.StatusOK {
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

const testID, testKey = "-AAAAAAAAAAAAAAAAAAAAA", "KKKKKKKKKKKKKKKKKKKKKK"

func TestFileIDInWhatAnOperatorPastes(t *testing.T) {
	const link = "https://share.example/f/" + testID
	for _, text := range []string{testID, "/f/" + testID, link, link + "/", link + "#", " " + link + ".\r\n", link + "#" + testKey,
		link + "%23" + testKey, "> <" + link + "#" + testKey + ">,", testID + "#" + testKey, testID + "?x=1#" + testKey} {
		if id := fileID(text); id != testID {
			t.Errorf("%q: %q", text, id)
		}
	}
	for _, text := range []string{"", "https://share.example/", link + "A#" + testKey, "https://share.example/d/" + testID + "#x", testID[1:], "#" + testKey} {
		if id := fileID(text); id != "" {
			t.Errorf("%q: %q, want none", text, id)
		}
	}
}

// An error repeats nothing it was given, which may be the key alone, and an
// argument with a key in it gets the note about the history (D052).
func TestErrorsRepeatNoLink(t *testing.T) {
	dir := t.TempDir()
	startVaultd(t, dir)
	for text, hasKey := range map[string]bool{
		testKey: false, testID: false, "https://share.example/f/" + testID + "#" + testKey: true, "https://share.example/f/" + testID + "%23" + testKey: true,
		testID + "?x=1#" + testKey: true, "https://share.example/#" + testKey: true, "https://share.example/" + testKey: false,
	} {
		for _, name := range []string{"show", "delete"} {
			_, asked, askedErr := operateWith(t, dir, text+"\n", name)
			out, notes, err := operate(t, dir, name, text)
			if askedErr == nil || err == nil || out != "" {
				t.Errorf("%s of %q: %v and %v, printed %q; want errors", name, text, askedErr, err, out)
			}
			if said := asked + notes; strings.Contains(said, testKey) || strings.Contains(said, testID) {
				t.Errorf("%s of %q repeats it: %q", name, text, said)
			}
			if strings.Contains(notes, "history now holds the key") != hasKey || strings.Contains(asked, "history") {
				t.Errorf("%s of %q: %q as an argument and %q when asked, want the note about the history: %v", name, text, notes, asked, hasKey)
			}
		}
	}
}

// An operator acts on reports: about a link in use, a used one, and one
// nobody knows, beside a running server and with it stopped (D052).
func TestShowAndDeleteALink(t *testing.T) {
	t.Setenv("VAULT_SIGNUP", "closed")
	t.Setenv("VAULT_UPLOADS", "accounts")
	dir := t.TempDir()
	server, addr := startVaultd(t, dir)
	// run pastes the whole link, whose key no command may print.
	run := func(name, id string) string {
		t.Helper()
		out, notes, err := operateWith(t, dir, "https://share.example/f/"+id+"#"+testKey+"\n", name)
		if err != nil || notes != "Paste the link: " {
			t.Fatalf("%s: %v, noted %q", name, err, notes)
		}
		return out
	}
	// The times differ from run to run, and columns with the longest cell.
	shows := func(what, id string, want ...string) {
		t.Helper()
		got := regexp.MustCompile(`\d{4}-\d\d-\d\d \d\d:\d\d UTC`).ReplaceAllString(run("show", id), "TIME")
		got = regexp.MustCompile(`  +`).ReplaceAllString(got, "  ")
		if want := strings.Join(append([]string{"LINK  /f/" + id}, want...), "\n") + "\n"; got != want {
			t.Errorf("%s:\n%s\nwant:\n%s", what, got, want)
		}
	}

	link, _, err := operate(t, dir, "invite")
	if err != nil {
		t.Fatal(err)
	}
	_, token, _ := strings.Cut(strings.TrimSpace(link), "#")
	alice := call(t, addr, http.MethodPost, "/account", "", fmt.Sprintf(`{"username":"alice","salt":%q,"auth":%q,"sealed_key":%q,"invitation":%q}`,
		strings.Repeat("A", 22), linkAuth, strings.Repeat("A", 80), token), nil, nil)
	if alice.StatusCode != http.StatusCreated {
		t.Fatalf("sign-up: %d", alice.StatusCode)
	}
	links := linkClient{t, addr}

	live := links.share(3, alice.Cookies()...)
	first, second := links.grant(live), links.grant(live)
	if status := links.content(http.MethodDelete, live, first); status != http.StatusNoContent {
		t.Fatalf("confirmation: %d", status)
	}
	record := func(opens, downloads string) []string {
		return []string{"OPENS  " + opens, "MADE  TIME", "EXPIRES  TIME", "SIZE  64 bytes", "DOWNLOADS  " + downloads, "ACCOUNT  alice", "",
			"TIME  made"}
	}
	history := []string{"TIME  uploaded", "TIME  download granted", "TIME  download granted", "TIME  download confirmed"}
	shows("a live link", live, append(record("yes", "1 left, 1 granted and not confirmed"), history...)...)

	used := links.share(1, alice.Cookies()...)
	last := links.grant(used)
	shows("a used link whose download is not confirmed", used,
		append(record("no, its downloads are used up", "0 left, 1 granted and not confirmed"), history[:2]...)...)
	links.content(http.MethodDelete, used, last)
	shows("a used link", used, "OPENS  no, its downloads are used up", "ACCOUNT  alice", "",
		"TIME  made", "TIME  uploaded", "TIME  download granted", "TIME  download confirmed", "TIME  encrypted file deleted")

	withdrawn, owner := links.create(1, alice.Cookies())
	shows("a link without its file", withdrawn, record("no, its file has not arrived", "1 left, 0 granted and not confirmed")...)
	if r := call(t, addr, http.MethodDelete, "/files/"+withdrawn, owner, "", nil, nil); r.StatusCode != http.StatusNoContent {
		t.Fatalf("the sender's delete: %d", r.StatusCode)
	}
	shows("a link its sender deleted", withdrawn, "OPENS  no, it was deleted by its sender", "ACCOUNT  alice", "", "TIME  made", "TIME  deleted by its sender")

	const cleanup = "The server deletes the encrypted file within a minute, or within a minute of its next start.\n"
	if out, want := run("delete", live), "/f/"+live+" is deleted. Its link no longer opens. Granted downloads ended with it: 1.\n"+cleanup; out != want {
		t.Errorf("delete printed %q, want %q", out, want)
	}
	if links.grant(live) != "" {
		t.Error("the deleted link gives a download")
	}
	if status := links.content(http.MethodGet, live, second); status != http.StatusNotFound {
		t.Errorf("a download granted before goes on: %d", status)
	}

	// With the server stopped, by the id and by the link as an argument.
	stopped := links.share(1, alice.Cookies()...)
	waiting, _ := links.create(1, alice.Cookies())
	if err := server.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = server.Wait()
	if out, notes, err := operate(t, dir, "delete", waiting); err != nil || notes != "" || !strings.Contains(out, "had not arrived") {
		t.Errorf("delete by its id: %v, printed %q and %q", err, out, notes)
	}
	out, notes, err := operate(t, dir, "delete", "https://share.example/f/"+stopped+"#"+testKey)
	if err != nil || !strings.HasSuffix(out, cleanup) || !strings.Contains(notes, "history now holds the key") || strings.Contains(out+notes, testKey) {
		t.Errorf("delete by the whole link: %v, printed %q and %q", err, out, notes)
	}
	if _, err := os.Stat(filepath.Join(dir, "blobs", stopped)); err != nil {
		t.Errorf("the command touched the storage: %v", err)
	}
	_, links.addr = startVaultd(t, dir)
	for range 100 {
		if _, err = os.Stat(filepath.Join(dir, "blobs", stopped)); err != nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the encrypted file is still there after the start: %v", err)
	}
	shows("a link the operator deleted", stopped, "OPENS  no, it was deleted by the operator", "ACCOUNT  alice", "",
		"TIME  made", "TIME  uploaded", "TIME  deleted by the operator", "TIME  encrypted file deleted")

	if _, _, err := operate(t, dir, "remove", "alice"); err != nil {
		t.Fatal(err)
	}
	shows("a link of a removed account", used, "OPENS  no, its downloads are used up", "ACCOUNT  removed since", "",
		"TIME  made", "TIME  uploaded", "TIME  download granted", "TIME  download confirmed", "TIME  encrypted file deleted")
}

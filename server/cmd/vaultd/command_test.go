package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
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
		{"accounts", "alice"}, {"remove"}, {"remove", "alice", "bob"}, {"remove", "-yes", "alice"},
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

func TestCommandsMakeNoDatabase(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "wrong")
	for _, args := range [][]string{{"invite"}, {"accounts"}, {"remove", "alice"}} {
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

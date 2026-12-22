package api

import (
	"context"
	"net/http"
	"testing"
	"time"
)

func (b *browser) keep(sh share, owner string, entry []byte) (int, []byte) {
	b.e.t.Helper()
	if b.headers == nil {
		b.headers = map[string]string{}
	}
	b.headers["Authorization"] = "Bearer " + owner
	defer delete(b.headers, "Authorization")
	return b.send(http.MethodPut, "/api/v1/account/files/"+sh.id, keepRequest{Entry: encoding.EncodeToString(entry)}, nil)
}

func (b *browser) kept() (int, keptFilesResponse) {
	var resp keptFilesResponse
	status, _ := b.send(http.MethodGet, "/api/v1/account/files", nil, &resp)
	return status, resp
}

func TestKeepFilesInAnAccount(t *testing.T) {
	e := newAccountEnv(t)
	alice := newCreds("alice")
	b := e.browser()
	b.signup(alice)
	sh := e.shared(100, 3, 3600)
	pending := e.create(100, 1, 3600)
	entry := randomBytes(200)

	if status, _ := e.browser().keep(sh, sh.owner, entry); status != http.StatusUnauthorized {
		t.Errorf("without a session: %d", status)
	}
	if status, _ := b.keep(sh, encoding.EncodeToString(randomBytes(32)), entry); status != http.StatusNotFound {
		t.Errorf("without the owner token: %d", status)
	}
	if status, _ := b.keep(sh, sh.owner, randomBytes(20)); status != http.StatusBadRequest {
		t.Errorf("short entry: %d", status)
	}
	if status, _ := b.keep(sh, sh.owner, randomBytes(maxEntryBytes+1)); status != http.StatusBadRequest {
		t.Errorf("long entry: %d", status)
	}
	if status, body := b.keep(sh, sh.owner, entry); status != http.StatusNoContent {
		t.Fatalf("keep: %d %s", status, body)
	}
	if status, _ := b.keep(pending, pending.owner, entry); status != http.StatusNoContent {
		t.Fatalf("keep a pending file: %d", status)
	}

	status, list := b.kept()
	if status != http.StatusOK || len(list.Files) != 2 || list.More || b.last.Get("Cache-Control") != "no-store" {
		t.Fatalf("list: %d %+v", status, list)
	}
	byID := map[string]keptFile{}
	for _, f := range list.Files {
		byID[f.ID] = f
	}
	got := byID[sh.id]
	if got.Entry != encoding.EncodeToString(entry) || got.Meta != encoding.EncodeToString(sh.meta) || !got.Uploaded ||
		got.DownloadsLeft != 3 || got.ExpiresAt != e.clock().Add(time.Hour).Unix() || byID[pending.id].Uploaded {
		t.Errorf("listed %+v", list.Files)
	}

	// Another account sees none of it and cannot take the file over.
	bob := newCreds("bob")
	other := e.browser()
	other.signup(bob)
	if _, list := other.kept(); len(list.Files) != 0 {
		t.Errorf("bob sees %+v", list.Files)
	}
	if status, _ := other.keep(sh, sh.owner, entry); status != http.StatusNotFound {
		t.Errorf("bob kept alice's file: %d", status)
	}

	// A file that is used up or deleted leaves the list.
	e.token(sh)
	e.remove(pending.id, pending.owner)
	if _, list := b.kept(); len(list.Files) != 1 || list.Files[0].DownloadsLeft != 2 {
		t.Errorf("after a download and a deletion: %+v", list.Files)
	}
	if status, _ := e.browser().send(http.MethodGet, "/api/v1/account/files", nil, nil); status != http.StatusUnauthorized {
		t.Errorf("list without a session: %d", status)
	}
}

func TestDeletingAnAccountDeletesItsFiles(t *testing.T) {
	e := newAccountEnv(t)
	alice := newCreds("alice")
	b := e.browser()
	b.signup(alice)
	hers := e.shared(100, 3, 3600)
	b.keep(hers, hers.owner, randomBytes(100))
	anonymous := e.shared(100, 3, 3600)
	if status, _ := b.send(http.MethodDelete, "/api/v1/account", confirmRequest{Auth: encoding.EncodeToString(alice.auth)}, nil); status != http.StatusNoContent {
		t.Fatalf("delete: %d", status)
	}
	if _, status := e.meta(hers.id); status != http.StatusNotFound {
		t.Errorf("the account's file still opens: %d", status)
	}
	if _, status := e.meta(anonymous.id); status != http.StatusOK {
		t.Errorf("another file was affected: %d", status)
	}
	if err := e.job.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if ok, _ := e.store.FileExists(context.Background(), hers.id); ok {
		t.Error("cleanup kept the record")
	}
	if _, err := e.blobs.Open(context.Background(), hers.id, 0); err == nil {
		t.Error("cleanup kept the content")
	}
}

// Where uploads need an account, a file goes with the account that made it,
// also when the page could not add it to My files, and an upload that is
// running ends without a file (D049).
func TestRemovingAnAccountTakesFilesItNeverKept(t *testing.T) {
	held := &heldBlobs{held: make(chan struct{}), release: make(chan struct{})}
	e := newEnvWith(t, func(o *Options) {
		o.AccountUploads = true
		held.Store = o.Blobs
		o.Blobs = held
	})
	b := e.browser()
	b.signup(newCreds("alice"))
	create := func() share {
		t.Helper()
		sh := share{authKey: randomBytes(32), content: randomBytes(1000)}
		req := validCreate(1000)
		req.AuthKey = encoding.EncodeToString(sh.authKey)
		var created createResponse
		if status, body := b.send(http.MethodPost, "/api/v1/files", req, &created); status != http.StatusCreated {
			t.Fatalf("create: %d %s", status, body)
		}
		sh.id, sh.owner = created.ID, created.OwnerToken
		return sh
	}
	running, unsent, stored := create(), create(), create()
	done := held.uploadHeld(t, e, running)
	if status := e.upload(stored, stored.owner, stored.content); status != http.StatusNoContent {
		t.Fatalf("upload: %d", status)
	}
	if _, status := e.meta(stored.id); status != http.StatusOK {
		t.Fatalf("before the removal: %d", status)
	}
	if _, files := b.kept(); len(files.Files) != 0 {
		t.Errorf("My files lists what the page did not add: %+v", files)
	}

	ctx := context.Background()
	u, err := e.store.UserByName(ctx, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.store.DeleteUser(ctx, u.ID, e.clock(), nil); err != nil {
		t.Fatal(err)
	}
	unknown := func(when string) {
		t.Helper()
		for name, sh := range map[string]share{"stored": stored, "running": running, "unsent": unsent} {
			if _, status := e.meta(sh.id); status != http.StatusNotFound {
				t.Errorf("%s, the %s file's link: %d", when, name, status)
			}
		}
	}
	unknown("at once")
	if status, _ := b.send(http.MethodPost, "/api/v1/files", validCreate(1000), nil); status != http.StatusUnauthorized {
		t.Errorf("a create after the removal: %d", status)
	}
	if status := e.upload(unsent, unsent.owner, unsent.content); status != http.StatusNotFound {
		t.Errorf("an upload that starts after the removal: %d", status)
	}
	close(held.release)
	if status := <-done; status != http.StatusNotFound {
		t.Errorf("the upload that was running: %d, want 404", status)
	}
	unknown("once the upload has ended")
	if e.blobExists(running.id) {
		t.Error("the content of the running upload stays")
	}
}

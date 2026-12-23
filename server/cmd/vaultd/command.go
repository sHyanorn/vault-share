package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/sHyanorn/vault-share/server/internal/api"
	"github.com/sHyanorn/vault-share/server/internal/audit"
	"github.com/sHyanorn/vault-share/server/internal/config"
	"github.com/sHyanorn/vault-share/server/internal/store"
)

// The operator's commands. Those for accounts (D049) and for one link (D052)
// open the database beside a running server or without one, so they take no
// lock and leave the schema alone. expire-links is for a restored database,
// before a server runs on it (D050).

const usage = `usage:
  vaultd                         run the server
  vaultd invite [-expires 72h]   print a link that makes one account, once
  vaultd accounts                list the accounts and the open invitations
  vaultd remove NAME             end an account and its files, or take back an open invitation (invite:N)
  vaultd show                    ask for a share link and say what is known of it
  vaultd delete                  ask for a share link and end it, with the downloads already granted
  vaultd expire-links            end every link in a restored database, before the server starts on it`

const (
	inviteExpiry    = 72 * time.Hour
	maxInviteExpiry = 30 * 24 * time.Hour
	// invitePrefix names an invitation where an account could stand; no
	// username holds a colon.
	invitePrefix = "invite:"
	timeFormat   = "2006-01-02 15:04 UTC"
)

func command(ctx context.Context, args []string, in io.Reader, out, notes io.Writer) error {
	name, operands := args[0], 0
	if name == "show" || name == "delete" {
		return linkCommand(ctx, name, args[1:], in, out, notes)
	}
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	expires := inviteExpiry
	switch name {
	case "invite":
		flags.DurationVar(&expires, "expires", inviteExpiry, "")
	case "accounts", "expire-links":
	case "remove":
		operands = 1
	default:
		return fmt.Errorf("unknown command %q\n%s", name, usage)
	}
	err := flags.Parse(args[1:])
	if errors.Is(err, flag.ErrHelp) {
		_, err = fmt.Fprintln(out, usage)
		return err
	}
	if err != nil {
		return fmt.Errorf("%s: %w\n%s", name, err, usage)
	}
	if flags.NArg() != operands {
		return fmt.Errorf("%s: %d arguments, want %d\n%s", name, flags.NArg(), operands, usage)
	}
	if expires <= 0 || expires > maxInviteExpiry {
		return fmt.Errorf("invite: -expires must be more than 0 and at most %.0fh", maxInviteExpiry.Hours())
	}

	cfg, err := config.Load(os.LookupEnv)
	if err != nil {
		return err
	}
	if name == "expire-links" {
		return expireLinks(ctx, cfg.DataDir, out, notes)
	}
	st, err := openExisting(ctx, cfg.DataDir, store.OpenExisting)
	if err != nil {
		return err
	}
	defer st.Close()
	switch name {
	case "invite":
		return invite(ctx, st, cfg, expires, out, notes)
	case "accounts":
		return listAccounts(ctx, st, out)
	}
	return remove(ctx, st, flags.Arg(0), out)
}

// openExisting opens the database a server has made in dir.
func openExisting(ctx context.Context, dir string, open func(context.Context, string) (*store.Store, error)) (*store.Store, error) {
	dir, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	st, err := open(ctx, filepath.Join(dir, databaseFile))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("there is no database in %s. The server creates it at its first start; "+
			"if it has run before, VAULT_DATA_DIR names the wrong directory", dir)
	}
	if errors.Is(err, fs.ErrPermission) {
		return nil, fmt.Errorf("%w. Run the command as the user the server runs as", err)
	}
	if err != nil {
		return nil, fmt.Errorf("database in %s: %w", dir, err)
	}
	return st, nil
}

// invite prints the link alone to out, so that a script can take it, and
// what the operator should know to notes.
func invite(ctx context.Context, st *store.Store, cfg config.Config, expires time.Duration, out, notes io.Writer) error {
	token, hash := api.NewInvitation()
	now := time.Now()
	until := now.Add(expires)
	id, err := st.CreateInvitation(ctx, hash, now, until)
	if err != nil {
		return err
	}
	fmt.Fprintf(notes, "%s%d makes one account until %s. Its link is shown only this once.\n", invitePrefix, id, until.UTC().Format(timeFormat))
	if !cfg.SignupClosed {
		fmt.Fprintln(notes, "Anyone can sign up without it: VAULT_SIGNUP is open.")
	}
	if !cfg.AccountUploads {
		fmt.Fprintln(notes, "Uploads need no account: VAULT_UPLOADS is open.")
	}
	_, err = fmt.Fprintf(out, "%s/invite#%s\n", cfg.BaseURL, token)
	return err
}

func listAccounts(ctx context.Context, st *store.Store, out io.Writer) error {
	now := time.Now()
	accounts, err := st.Accounts(ctx, audit.AccountCreated, audit.LoginSucceeded, now)
	if err != nil {
		return err
	}
	invitations, err := st.OpenInvitations(ctx, now)
	if err != nil {
		return err
	}
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "ACCOUNT\tMADE\tLAST SIGN-IN\tFILES")
	for _, a := range accounts {
		signedIn := "before the audit log"
		if !a.SignedIn.IsZero() {
			signedIn = a.SignedIn.Format(timeFormat)
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%d\n", a.Username, a.CreatedAt.Format(timeFormat), signedIn, a.Files)
	}
	if err := w.Flush(); err != nil {
		return err
	}
	fmt.Fprintln(w, "\nINVITATION\tMADE\tEXPIRES")
	for _, i := range invitations {
		fmt.Fprintf(w, "%s%d\t%s\t%s\n", invitePrefix, i.ID, i.CreatedAt.Format(timeFormat), i.ExpiresAt.Format(timeFormat))
	}
	return w.Flush()
}

// remove ends the account called name as its own deletion does, or takes back
// the open invitation invite:N. It asks nothing, since scripts call it too and
// a name that is not there is an error.
func remove(ctx context.Context, st *store.Store, name string, out io.Writer) error {
	now := time.Now()
	if number, ok := strings.CutPrefix(name, invitePrefix); ok {
		id, _ := strconv.ParseInt(number, 10, 64) // 0 names none
		found, err := st.DeleteInvitation(ctx, id, now)
		if err != nil {
			return err
		}
		if !found {
			return fmt.Errorf("there is no open invitation %q", name)
		}
		_, err = fmt.Fprintf(out, "%s is taken back\n", name)
		return err
	}
	u, err := st.UserByName(ctx, name)
	if errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("there is no account %q", name)
	}
	if err != nil {
		return err
	}
	if err := st.DeleteUser(ctx, u.ID, now, nil); err != nil {
		return err
	}
	// No client: that tells the operator's deletion from the owner's.
	if err := st.RecordAudit(ctx, store.AuditEntry{Event: audit.AccountDeleted, UserID: u.ID, At: now}); err != nil {
		return fmt.Errorf("%s is removed, but not recorded in the audit log: %w", name, err)
	}
	_, err = fmt.Fprintf(out, "%s is removed, and its files with it\n", name)
	return err
}

// expireLinks ends every link and every download granted in the database in
// dir, which cannot tell what was burned or deleted since the backup it comes
// from. No server may run on it: that one would go on with what it has begun.
func expireLinks(ctx context.Context, dir string, out, notes io.Writer) error {
	lock, err := lockDataDir(dir, slog.New(slog.NewTextHandler(notes, nil)))
	if err != nil {
		return fmt.Errorf("%w; stop it first", err)
	}
	defer lock.Close()
	st, err := openExisting(ctx, dir, store.OpenRestored)
	if err != nil {
		return err
	}
	defer st.Close()
	n, err := st.ExpireFiles(ctx)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "Links expired: %d. No link shared before now opens any more.\n", n)
	return err
}

// linkCommand runs show or delete. An argument stays in the shell's history
// and shows in the list of processes, and a link holds its key, so without
// one the command asks. No message repeats what it was given.
func linkCommand(ctx context.Context, name string, args []string, in io.Reader, out, notes io.Writer) error {
	if len(args) > 1 {
		return fmt.Errorf("%s: %d arguments, want none or one\n%s", name, len(args), usage)
	}
	var link string
	if len(args) == 1 {
		link = args[0]
	} else {
		fmt.Fprint(notes, "Paste the link: ")
		link, _ = bufio.NewReader(in).ReadString('\n') // the end of the input ends the link too
	}
	if link == "-h" || link == "-help" || link == "--help" {
		_, err := fmt.Fprintln(out, usage)
		return err
	}
	id, key := fileID(link)
	if id == "" {
		return fmt.Errorf("%s: that is no share link. One has /f/ and 22 characters, which also do alone", name)
	}
	if key && len(args) == 1 {
		fmt.Fprintf(notes, "The shell's history now holds the key of this link. Next time run %s alone and paste the link when it asks.\n", name)
	}
	cfg, err := config.Load(os.LookupEnv)
	if err != nil {
		return err
	}
	st, err := openExisting(ctx, cfg.DataDir, store.OpenExisting)
	if err != nil {
		return err
	}
	defer st.Close()
	if name == "delete" {
		return deleteLink(ctx, st, id, out)
	}
	return showLink(ctx, st, id, out)
}

// Some mail programs send the # of a link on as %23 (F65).
var linkPattern = regexp.MustCompile(`^(?:.*/f/)?([A-Za-z0-9_-]{22})(?:((?:#|%23).+)|[^A-Za-z0-9_-].*)?$`)

// fileID returns the id in a share link, or alone, and whether a key follows
// it. The id is "" when there is none.
func fileID(link string) (id string, key bool) {
	m := linkPattern.FindStringSubmatch(strings.TrimSpace(link))
	if m == nil {
		return "", false
	}
	return m[1], m[2] != ""
}

// linkEvents are the entries of the audit log that show prints. Refused
// downloads are left out: anyone can cause many.
var linkEvents = map[string]string{
	audit.FileCreated:       "made",
	audit.FileUploaded:      "uploaded",
	audit.DownloadGranted:   "download granted",
	audit.DownloadConfirmed: "download confirmed",
	audit.FileDeleted:       "deleted by its sender",
	audit.FileUsedUp:        "encrypted file deleted",
	audit.FilePurged:        "encrypted file deleted",
}

// showLink prints what the database and the audit log know of the file: its
// record while there is one, and its entries.
func showLink(ctx context.Context, st *store.Store, id string, out io.Writer) error {
	now := time.Now()
	entries, err := st.FileAudit(ctx, id)
	if err != nil {
		return err
	}
	f, err := st.GetFile(ctx, id)
	here := err == nil
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	if !here && len(entries) == 0 {
		return unknownLink(id)
	}

	// How the link ended, if the log says so. A record outlives the
	// operator's deletion until cleanup, and the end the cleanup then records
	// is not the reason.
	user, ended, uploaded := f.UserID, "", f.Uploaded
	for _, e := range entries {
		switch e.Event {
		case audit.FileCreated:
			if user == 0 {
				user = e.UserID
			}
		case audit.FileUploaded:
			uploaded = true
		case audit.FileDeleted:
			ended = "it was deleted by its sender"
			if e.IPHash == nil {
				ended = "it was deleted by the operator"
			}
		case audit.FilePurged:
			if ended == "" {
				ended = "it expired, or its account was removed"
			}
		}
	}
	opens := "yes"
	switch {
	case ended != "":
		opens = "no, " + ended
	case !uploaded:
		opens = "no, its file has not arrived"
	case !here || f.DownloadsLeft == 0:
		// Versions before 1.3.0 recorded every other end, but not this one.
		opens = "no, its downloads are used up"
	case !f.Live(now):
		opens = "no, it expired, or its account was removed"
	}
	account := "none known"
	if user != 0 {
		u, err := st.UserByID(ctx, user)
		switch {
		case err == nil:
			account = u.Username
		case errors.Is(err, store.ErrNotFound):
			account = "removed since"
		default:
			return err
		}
	}

	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintf(w, "LINK\t/f/%s\nOPENS\t%s\n", id, opens)
	if here {
		pending, err := st.PendingDownloads(ctx, id, now)
		if err != nil {
			return err
		}
		fmt.Fprintf(w, "MADE\t%s\nEXPIRES\t%s\nSIZE\t%d bytes\n", f.CreatedAt.Format(timeFormat), f.ExpiresAt.Format(timeFormat), f.SizeBytes)
		fmt.Fprintf(w, "DOWNLOADS\t%d left, %d granted and not confirmed\n", f.DownloadsLeft, pending)
	}
	fmt.Fprintf(w, "ACCOUNT\t%s\n\n", account)
	for _, e := range entries {
		what := linkEvents[e.Event]
		if e.Event == audit.FileDeleted && e.IPHash == nil {
			what = "deleted by the operator"
		}
		if what != "" {
			fmt.Fprintf(w, "%s\t%s\n", e.At.Format(timeFormat), what)
		}
	}
	return w.Flush()
}

func unknownLink(id string) error {
	return fmt.Errorf("nothing is known of /f/%s: this server never made it, or it ended more than %.0f days ago", id, audit.Retention.Hours()/24)
}

// deleteLink ends the file as expiry does, and the downloads granted with it.
// The ciphertext is left to the server's cleanup, which alone knows of an
// upload in progress and tries again while the storage does not answer.
func deleteLink(ctx context.Context, st *store.Store, id string, out io.Writer) error {
	now := time.Now()
	f, err := st.GetFile(ctx, id)
	var ended int64
	if err == nil {
		ended, err = st.EndFile(ctx, id, now)
	}
	if errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("/f/%s has ended already, or was never made here; show tells which", id)
	}
	if err != nil {
		return err
	}
	// No client: that tells the operator's deletion from the sender's.
	if err := st.RecordAudit(ctx, store.AuditEntry{Event: audit.FileDeleted, FileID: id, At: now}); err != nil {
		return fmt.Errorf("/f/%s is deleted, but not recorded in the audit log: %w", id, err)
	}
	content := "The server deletes the encrypted file within a minute, or within a minute of its next start."
	if !f.Uploaded {
		content = "Its encrypted file had not arrived. An upload still running is refused at its end."
	}
	_, err = fmt.Fprintf(out, "/f/%s is deleted. Its link no longer opens. Granted downloads ended with it: %d.\n%s\n", id, ended, content)
	return err
}

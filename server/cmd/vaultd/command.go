package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/sHyanorn/vault-share/server/internal/api"
	"github.com/sHyanorn/vault-share/server/internal/audit"
	"github.com/sHyanorn/vault-share/server/internal/config"
	"github.com/sHyanorn/vault-share/server/internal/store"
)

// The operator's commands. Those for accounts (D049) open the database beside
// a running server or without one, so they take no lock and leave the schema
// alone. expire-links is for a restored database, before a server runs on it
// (D050).

const usage = `usage:
  vaultd                         run the server
  vaultd invite [-expires 72h]   print a link that makes one account, once
  vaultd accounts                list the accounts and the open invitations
  vaultd remove NAME             end an account and its files, or take back an open invitation (invite:N)
  vaultd expire-links            end every link in a restored database, before the server starts on it`

const (
	inviteExpiry    = 72 * time.Hour
	maxInviteExpiry = 30 * 24 * time.Hour
	// invitePrefix names an invitation where an account could stand; no
	// username holds a colon.
	invitePrefix = "invite:"
	timeFormat   = "2006-01-02 15:04 UTC"
)

func command(ctx context.Context, args []string, out, notes io.Writer) error {
	name, operands := args[0], 0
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

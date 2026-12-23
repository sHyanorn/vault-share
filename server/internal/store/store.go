// Package store persists files, accounts, sessions, second-factor state and
// the audit log in SQLite, and tracks in memory which files have an upload or
// a deletion in flight (Claim, Release). The server never holds a decryption
// key: a file record carries encrypted metadata, the HMAC key that verifies
// download challenges, and hashes of the tokens it issues.
package store

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite" // database/sql driver
)

//go:embed migrations/*.sql
var migrations embed.FS

// ErrNotFound is returned for an id that has no record.
var ErrNotFound = errors.New("not found")

// UploadGrace is how long a record may wait for its content before it is
// purged. An upload must start within it, and the purge keeps a record past
// it only while its upload runs.
const UploadGrace = time.Hour

// Store is a SQLite-backed file record store.
type Store struct {
	db *sql.DB

	mu sync.Mutex
	// claimed holds the files being uploaded or deleted; see Claim.
	claimed map[string]bool
}

// Claim reserves a file for an upload or a deletion and reports false while
// another holds it. An upload keeps its claim until its body has ended, so no
// request and no cleanup run deletes a record whose bytes are still arriving
// and would no longer count against the quota. vaultd runs as one process,
// so the claims live in memory.
func (s *Store) Claim(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.claimed[id] {
		return false
	}
	s.claimed[id] = true
	return true
}

// Release gives up a claim taken with Claim.
func (s *Store) Release(id string) {
	s.mu.Lock()
	delete(s.claimed, id)
	s.mu.Unlock()
}

// Open opens or creates the database at path and applies pending migrations.
func Open(ctx context.Context, path string) (*Store, error) {
	// Create the file owner-only; SQLite gives the WAL and shared-memory
	// files the same mode.
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600) // #nosec G304 -- path comes from configuration
	if err != nil {
		return nil, err
	}
	_ = f.Close()
	db, err := connect(path)
	if err != nil {
		return nil, err
	}
	dir, err := fs.Sub(migrations, "migrations")
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := migrate(ctx, db, dir); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrate: %w", err)
	}
	return &Store{db: db, claimed: map[string]bool{}}, nil
}

// OpenExisting opens the database at path for a command, which may run beside
// a server. It neither creates a database nor migrates one, since an older
// server may be using it (D049).
func OpenExisting(ctx context.Context, path string) (*Store, error) {
	if err := existing(path); err != nil {
		return nil, err
	}
	db, err := connect(path)
	if err != nil {
		return nil, err
	}
	pending, err := pendingMigrations(ctx, db)
	if err == nil && pending {
		err = errors.New("the schema is from an earlier version; start this version's server once first")
	}
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	return &Store{db: db, claimed: map[string]bool{}}, nil
}

// OpenRestored opens the database at path for a command that keeps every
// server out meanwhile (D050). It creates none, but migrates like Open: a
// backup may be of an earlier version.
func OpenRestored(ctx context.Context, path string) (*Store, error) {
	if err := existing(path); err != nil {
		return nil, err
	}
	db, err := connect(path)
	if err != nil {
		return nil, err
	}
	_, err = pendingMigrations(ctx, db)
	_ = db.Close()
	if err != nil {
		return nil, err
	}
	return Open(ctx, path)
}

// pendingMigrations reports whether the database is of an earlier version,
// and fails when it is of a later one.
func pendingMigrations(ctx context.Context, db *sql.DB) (bool, error) {
	entries, err := migrations.ReadDir("migrations")
	if err != nil {
		return false, err
	}
	want, err := version(entries[len(entries)-1])
	if err != nil {
		return false, err
	}
	var have int
	if err := db.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&have); err != nil {
		return false, fmt.Errorf("schema version: %w", err)
	}
	if have > want {
		return false, errors.New("the schema is from a later version; use the vaultd of that version")
	}
	return have < want, nil
}

// existing fails when path is no file with content that this process may
// write. SQLite's own error would name neither the file nor the reason.
func existing(path string) error {
	f, err := os.OpenFile(path, os.O_RDWR, 0) // #nosec G304 -- path comes from configuration
	if err != nil {
		return err
	}
	info, err := f.Stat()
	_ = f.Close()
	if err != nil {
		return err
	}
	if info.Size() == 0 {
		return fmt.Errorf("%s is empty: %w", path, fs.ErrNotExist)
	}
	return nil
}

// connect opens the database file at path, which must exist.
func connect(path string) (*sql.DB, error) {
	// Transactions take the write lock when they begin. A deferred one that
	// reads before it writes fails at once, past busy_timeout, when another
	// connection wrote in between.
	// Temporary files stay in memory: the image has no directory for them, and
	// SQLite wants one once a statement in a transaction changes some 40 files
	// (D051).
	dsn := "file:" + path +
		"?mode=rw" +
		"&_pragma=busy_timeout(5000)" +
		"&_pragma=journal_mode(WAL)" +
		"&_pragma=synchronous(NORMAL)" +
		"&_pragma=foreign_keys(ON)" +
		"&_pragma=temp_store(MEMORY)" +
		"&_txlock=immediate"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	// SQLite has one writer at a time; a small pool keeps readers concurrent
	// without piling up connections that would only wait on busy_timeout.
	db.SetMaxOpenConns(4)
	db.SetMaxIdleConns(4)
	return db, nil
}

func (s *Store) Close() error {
	return s.db.Close()
}

// migrate applies the scripts in dir that have not run yet, in name order.
func migrate(ctx context.Context, db *sql.DB, dir fs.FS) error {
	_, err := db.ExecContext(ctx,
		`CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL)`)
	if err != nil {
		return err
	}
	entries, err := fs.ReadDir(dir, ".")
	if err != nil {
		return err
	}
	for _, entry := range entries { // fs.ReadDir sorts by name, so 0001 runs before 0002
		name := entry.Name()
		version, err := version(entry)
		if err != nil {
			return err
		}
		var applied int
		err = db.QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_migrations WHERE version = ?`, version).Scan(&applied)
		if err != nil {
			return err
		}
		if applied > 0 {
			continue
		}
		script, err := fs.ReadFile(dir, name)
		if err != nil {
			return err
		}
		if err := apply(ctx, db, version, string(script)); err != nil {
			return fmt.Errorf("migration %q: %w", name, err)
		}
	}
	return nil
}

// version is the number a migration's file name starts with.
func version(entry fs.DirEntry) (int, error) {
	n, err := strconv.Atoi(strings.SplitN(entry.Name(), "_", 2)[0])
	if err != nil {
		return 0, fmt.Errorf("migration %q: bad version prefix", entry.Name())
	}
	return n, nil
}

func apply(ctx context.Context, db *sql.DB, version int, script string) error {
	return inTx(ctx, db, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, script); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)`,
			version, time.Now().Unix())
		return err
	})
}

// inTx runs fn in one transaction, committed when fn returns nil and rolled
// back otherwise.
func inTx(ctx context.Context, db *sql.DB, fn func(tx *sql.Tx) error) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// File is one shared file. Times are stored as Unix seconds.
type File struct {
	ID             string
	SizeBytes      int64
	MetaCiphertext []byte
	AuthKey        []byte
	OwnerTokenHash []byte
	DownloadsLeft  int64
	ExpiresAt      time.Time
	CreatedAt      time.Time
	Uploaded       bool
	// Received is how much content the last upload brought when it broke off.
	Received int64
	// UserID is the account that made or keeps the file, or 0.
	UserID int64
}

// Live reports whether the file can be downloaded at now.
func (f File) Live(now time.Time) bool {
	return f.Uploaded && f.DownloadsLeft > 0 && now.Before(f.ExpiresAt)
}

// RecordOverhead is charged to the quota for every record on top of its
// size and metadata. It covers the database row, the filesystem's block for
// the blob and the record's audit entries, and it caps the number of
// records at quota / RecordOverhead. Migration 0003 uses the same figure.
const RecordOverhead = 64 << 10

// Charge is what a record costs against the storage quota.
func Charge(sizeBytes int64, metaLen int) int64 {
	return sizeBytes + int64(metaLen) + RecordOverhead
}

// Admission is what a create found and whether it went through.
type Admission struct {
	Created bool
	// Used is what all records are charged against the quota.
	Used int64
	// Room is what the storage has left for new records: its free space less
	// the charges of the records that wait for their content.
	Room int64
}

// CreateFile inserts the record if its charge fits the quota and the room the
// storage has left. free tells the storage's free space, counting uploads in
// progress as not yet written. It is asked inside the transaction that adds
// up the waiting records and inserts, which holds SQLite's write lock: no
// upload can be marked as arrived in between, and concurrent creates cannot
// overshoot.
func (s *Store) CreateFile(ctx context.Context, f File, quota int64, free func() (int64, error)) (Admission, error) {
	var a Admission
	charge := Charge(f.SizeBytes, len(f.MetaCiphertext))
	err := inTx(ctx, s.db, func(tx *sql.Tx) error {
		var reserved int64
		if err := tx.QueryRowContext(ctx, `
			SELECT charged, (SELECT COALESCE(SUM(charge), 0) FROM files WHERE uploaded_at IS NULL)
			FROM usage WHERE id = 1`).Scan(&a.Used, &reserved); err != nil {
			return err
		}
		space, err := free()
		if err != nil {
			return fmt.Errorf("free space: %w", err)
		}
		a.Room = space - reserved
		if a.Used+charge > quota || charge > a.Room {
			return nil
		}
		_, err = tx.ExecContext(ctx, `
			INSERT INTO files (id, size_bytes, meta_ciphertext, auth_key, owner_token_hash,
				downloads_left, expires_at, created_at, charge, user_id)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULLIF(?, 0))`,
			f.ID, f.SizeBytes, f.MetaCiphertext, f.AuthKey, f.OwnerTokenHash,
			f.DownloadsLeft, f.ExpiresAt.Unix(), f.CreatedAt.Unix(), charge, f.UserID)
		a.Created = err == nil
		return err
	})
	if err != nil {
		return Admission{}, err
	}
	return a, nil
}

// Usage is the storage currently charged against the quota.
func (s *Store) Usage(ctx context.Context) (int64, error) {
	var n int64
	err := s.db.QueryRowContext(ctx, `SELECT charged FROM usage WHERE id = 1`).Scan(&n)
	return n, err
}

func (s *Store) GetFile(ctx context.Context, id string) (File, error) {
	var f File
	var expires, created int64
	var uploaded sql.NullInt64
	err := s.db.QueryRowContext(ctx, `
		SELECT id, size_bytes, meta_ciphertext, auth_key, owner_token_hash,
			downloads_left, expires_at, created_at, uploaded_at, received, COALESCE(user_id, 0)
		FROM files WHERE id = ?`, id).Scan(
		&f.ID, &f.SizeBytes, &f.MetaCiphertext, &f.AuthKey, &f.OwnerTokenHash,
		&f.DownloadsLeft, &expires, &created, &uploaded, &f.Received, &f.UserID)
	if errors.Is(err, sql.ErrNoRows) {
		return File{}, ErrNotFound
	}
	if err != nil {
		return File{}, err
	}
	f.ExpiresAt = time.Unix(expires, 0).UTC()
	f.CreatedAt = time.Unix(created, 0).UTC()
	f.Uploaded = uploaded.Valid
	return f, nil
}

// FileExists reports whether id has a record, live or not.
func (s *Store) FileExists(ctx context.Context, id string) (bool, error) {
	return s.exists(ctx, `SELECT 1 FROM files WHERE id = ?`, id)
}

// MarkUploaded records that the content is stored. It reports false when the
// record is gone, already marked or expired, as one is whose account ended
// during the upload.
func (s *Store) MarkUploaded(ctx context.Context, id string, at time.Time) (bool, error) {
	return s.changed(s.db.ExecContext(ctx,
		`UPDATE files SET uploaded_at = ?1 WHERE id = ?2 AND uploaded_at IS NULL AND expires_at > ?1`, at.Unix(), id))
}

// SetReceived records how many bytes an upload brought before it broke off.
func (s *Store) SetReceived(ctx context.Context, id string, n int64) error {
	_, err := s.db.ExecContext(ctx, `UPDATE files SET received = ? WHERE id = ?`, n, id)
	return err
}

// DeleteFile removes the record and, through the cascade, its download tokens.
func (s *Store) DeleteFile(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM files WHERE id = ?`, id)
	return err
}

// DeleteIfPending removes the record only while its content has not arrived,
// so a purge can never race an upload that just completed.
func (s *Store) DeleteIfPending(ctx context.Context, id string) (bool, error) {
	return s.changed(s.db.ExecContext(ctx,
		`DELETE FROM files WHERE id = ? AND uploaded_at IS NULL`, id))
}

// DeleteIfBurned removes the record once every permitted download has been
// taken and no download token is still pending.
func (s *Store) DeleteIfBurned(ctx context.Context, id string, now time.Time) (bool, error) {
	return s.changed(s.db.ExecContext(ctx, `
		DELETE FROM files WHERE id = ?1 AND downloads_left = 0 AND NOT EXISTS (
			SELECT 1 FROM download_tokens t WHERE t.file_id = ?1 AND t.expires_at > ?2)`,
		id, now.Unix()))
}

// GrantDownload takes one download from a live file and stores the token
// that fetches it, in one transaction. A file whose count reaches zero
// therefore always has its token pending, so DeleteIfBurned and Purgeable
// leave it until that download is confirmed or its token expires; and
// concurrent callers can never take more downloads than allowed. It returns the remaining count and
// whether a download was granted.
func (s *Store) GrantDownload(ctx context.Context, fileID string, tokenHash []byte, now, tokenExpires time.Time) (int64, bool, error) {
	var left int64
	err := inTx(ctx, s.db, func(tx *sql.Tx) error {
		if err := tx.QueryRowContext(ctx, `
			UPDATE files SET downloads_left = downloads_left - 1
			WHERE id = ? AND downloads_left > 0 AND uploaded_at IS NOT NULL AND expires_at > ?
			RETURNING downloads_left`, fileID, now.Unix()).Scan(&left); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx,
			`INSERT INTO download_tokens (token_hash, file_id, expires_at) VALUES (?, ?, ?)`,
			tokenHash, fileID, tokenExpires.Unix())
		return err
	})
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	return left, true, nil
}

// DownloadTokenExpiry returns when the file's token expires, without using it
// up, or ErrNotFound.
func (s *Store) DownloadTokenExpiry(ctx context.Context, fileID string, tokenHash []byte) (time.Time, error) {
	var expires int64
	err := s.db.QueryRowContext(ctx,
		`SELECT expires_at FROM download_tokens WHERE token_hash = ? AND file_id = ?`, tokenHash, fileID).Scan(&expires)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, ErrNotFound
	}
	return time.Unix(expires, 0), err
}

// PendingDownloads counts the file's downloads that are granted, not
// confirmed and not expired at now.
func (s *Store) PendingDownloads(ctx context.Context, fileID string, now time.Time) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM download_tokens WHERE file_id = ? AND expires_at > ?`, fileID, now.Unix()).Scan(&n)
	return n, err
}

// ConsumeDownloadToken deletes the token and reports whether it was valid for the file at now.
func (s *Store) ConsumeDownloadToken(ctx context.Context, fileID string, tokenHash []byte, now time.Time) (bool, error) {
	return s.changed(s.db.ExecContext(ctx,
		`DELETE FROM download_tokens WHERE token_hash = ? AND file_id = ? AND expires_at > ?`,
		tokenHash, fileID, now.Unix()))
}

// Purge names a file the cleanup job may remove. Pending means its content
// never arrived, which changes how it is removed.
type Purge struct {
	ID      string
	Pending bool
	// UsedUp means no download is left, whether or not the file expired too.
	UsedUp bool
}

// Purgeable lists expired and used-up files that have no download token still
// pending, and files whose content never arrived within the upload grace period.
func (s *Store) Purgeable(ctx context.Context, now time.Time) ([]Purge, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, uploaded_at IS NULL, downloads_left = 0 FROM files f
		WHERE (uploaded_at IS NOT NULL
		       AND (expires_at <= ?1 OR downloads_left = 0)
		       AND NOT EXISTS (SELECT 1 FROM download_tokens t WHERE t.file_id = f.id AND t.expires_at > ?1))
		   OR (uploaded_at IS NULL AND created_at <= ?2)`,
		now.Unix(), now.Add(-UploadGrace).Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var purges []Purge
	for rows.Next() {
		var p Purge
		if err := rows.Scan(&p.ID, &p.Pending, &p.UsedUp); err != nil {
			return nil, err
		}
		purges = append(purges, p)
	}
	return purges, rows.Err()
}

// ExpireTokens drops download tokens that are past their expiry.
func (s *Store) ExpireTokens(ctx context.Context, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM download_tokens WHERE expires_at <= ?`, now.Unix())
	return err
}

// ExpireFiles expires every file and deletes the download tokens, and reports
// how many files it expired. Nothing can be downloaded any more, and cleanup
// removes the files.
func (s *Store) ExpireFiles(ctx context.Context) (int64, error) {
	var n int64
	err := inTx(ctx, s.db, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE files SET expires_at = 0 WHERE expires_at > 0`)
		if err != nil {
			return err
		}
		if n, err = res.RowsAffected(); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM download_tokens`)
		return err
	})
	return n, err
}

// EndFile expires the file at now and deletes its download tokens, so that
// nothing of it can be fetched any more and cleanup removes it. It reports
// how many granted downloads that ended, or ErrNotFound.
func (s *Store) EndFile(ctx context.Context, id string, now time.Time) (int64, error) {
	var ended int64
	err := inTx(ctx, s.db, func(tx *sql.Tx) error {
		found, err := s.changed(tx.ExecContext(ctx,
			`UPDATE files SET expires_at = MIN(expires_at, ?) WHERE id = ?`, now.Unix(), id))
		if err != nil {
			return err
		}
		if !found {
			return ErrNotFound
		}
		res, err := tx.ExecContext(ctx, `DELETE FROM download_tokens WHERE file_id = ?`, id)
		if err != nil {
			return err
		}
		ended, err = res.RowsAffected()
		return err
	})
	return ended, err
}

func (s *Store) changed(res sql.Result, err error) (bool, error) {
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// exists reports whether query, a SELECT 1, returns a row.
func (s *Store) exists(ctx context.Context, query string, args ...any) (bool, error) {
	var one int
	err := s.db.QueryRowContext(ctx, query, args...).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// AuditEntry is one security-relevant event. Client identifiers arrive
// already hashed; the store never sees an address.
type AuditEntry struct {
	Event  string
	FileID string
	// UserID names the account; 0 means none.
	UserID int64
	IPHash []byte
	UAHash []byte
	At     time.Time
}

func (s *Store) RecordAudit(ctx context.Context, e AuditEntry) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO audit_log (event, file_id, user_id, ip_hash, ua_hash, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
		e.Event, sql.NullString{String: e.FileID, Valid: e.FileID != ""}, sql.NullInt64{Int64: e.UserID, Valid: e.UserID != 0},
		e.IPHash, e.UAHash, e.At.Unix())
	return err
}

// RecentAudit returns the newest entries, newest first.
func (s *Store) RecentAudit(ctx context.Context, limit int) ([]AuditEntry, error) {
	return s.audit(ctx, `ORDER BY id DESC LIMIT ?`, limit)
}

// FileAudit returns the entries that name the file, oldest first. It reads the
// whole log, which has no index for this: only the operator asks.
func (s *Store) FileAudit(ctx context.Context, fileID string) ([]AuditEntry, error) {
	return s.audit(ctx, `WHERE file_id = ? ORDER BY id`, fileID)
}

func (s *Store) audit(ctx context.Context, which string, arg any) ([]AuditEntry, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT event, COALESCE(file_id, ''), COALESCE(user_id, 0), ip_hash, ua_hash, created_at
		FROM audit_log `+which, arg) // #nosec G202 -- which is one of the two constants above
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var entries []AuditEntry
	for rows.Next() {
		var e AuditEntry
		var at int64
		if err := rows.Scan(&e.Event, &e.FileID, &e.UserID, &e.IPHash, &e.UAHash, &at); err != nil {
			return nil, err
		}
		e.At = time.Unix(at, 0).UTC()
		entries = append(entries, e)
	}
	return entries, rows.Err()
}

// PurgeAudit drops entries recorded before the given time.
func (s *Store) PurgeAudit(ctx context.Context, before time.Time) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM audit_log WHERE created_at < ?`, before.Unix())
	return err
}

// TrimAudit keeps at most the newest max entries and reports how many it
// dropped. Ids only grow and only the oldest rows are ever deleted, so the
// newest max entries are the ids above MAX(id) - max.
func (s *Store) TrimAudit(ctx context.Context, max int) (int64, error) {
	res, err := s.db.ExecContext(ctx,
		`DELETE FROM audit_log WHERE id <= (SELECT MAX(id) FROM audit_log) - ?`, max)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

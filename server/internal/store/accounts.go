package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

var (
	// ErrUsernameTaken is returned for a sign-up under a name in use.
	ErrUsernameTaken = errors.New("username taken")
	// ErrCapacity is returned for a sign-up past the account cap.
	ErrCapacity = errors.New("account limit reached")
)

// Session lifetimes, NIST SP 800-63B-4 at AAL2: a session ends after an hour
// without a request, and a day after sign-in whatever its use.
const (
	SessionIdle     = time.Hour
	SessionLifetime = 24 * time.Hour
	// touchEvery spaces the writes that record a session's use.
	touchEvery = time.Minute
)

// User is an account. AuthHash is the Argon2id hash of the auth secret in
// the PHC string format; Salt and SealedKey are the browser's (D026).
// TOTPSecret is sealed under a server key and nil while two-factor sign-in
// is off.
type User struct {
	ID         int64
	Username   string
	Salt       []byte
	AuthHash   string
	SealedKey  []byte
	CreatedAt  time.Time
	TOTPSecret []byte
}

const userColumns = `u.id, u.username, u.salt, u.auth_hash, u.sealed_key, u.created_at, u.totp_secret`

func scanUser(scan func(...any) error, extra ...any) (User, error) {
	var u User
	var created int64
	err := scan(append([]any{&u.ID, &u.Username, &u.Salt, &u.AuthHash, &u.SealedKey, &created, &u.TOTPSecret}, extra...)...)
	u.CreatedAt = time.Unix(created, 0).UTC()
	return u, err
}

// HasUsers reports whether any account exists.
func (s *Store) HasUsers(ctx context.Context) (bool, error) {
	return s.exists(ctx, `SELECT 1 FROM users LIMIT 1`)
}

// CreateUser inserts the account while fewer than max exist and returns its
// id, ErrUsernameTaken or ErrCapacity. The id comes from account_ids, so it
// was never held by an account before (D037).
func (s *Store) CreateUser(ctx context.Context, u User, max int) (int64, error) {
	var id int64
	err := inTx(ctx, s.db, func(tx *sql.Tx) error {
		var err error
		id, err = insertUser(ctx, tx, u, max)
		return err
	})
	return id, err
}

func insertUser(ctx context.Context, tx *sql.Tx, u User, max int) (int64, error) {
	res, err := tx.ExecContext(ctx, `
		INSERT INTO users (id, username, salt, auth_hash, sealed_key, created_at)
		SELECT (SELECT next FROM account_ids WHERE id = 1), ?, ?, ?, ?, ?
		WHERE (SELECT COUNT(*) FROM users) < ?
		ON CONFLICT (username) DO NOTHING`,
		u.Username, u.Salt, u.AuthHash, u.SealedKey, u.CreatedAt.Unix(), max)
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	if n == 0 {
		var taken bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE username = ?)`, u.Username).Scan(&taken); err != nil {
			return 0, err
		}
		if taken {
			return 0, ErrUsernameTaken
		}
		return 0, ErrCapacity
	}
	return res.LastInsertId()
}

// AccountSummary is an account as the operator sees it.
type AccountSummary struct {
	Username  string
	CreatedAt time.Time
	// SignedIn is the last sign-in the audit log holds, a sign-up included, or
	// zero.
	SignedIn time.Time
	// Files counts those that can still be downloaded or are on their way.
	Files int
}

// Accounts lists the accounts, oldest first. signUp and signIn are the audit
// events that start a session.
func (s *Store) Accounts(ctx context.Context, signUp, signIn string, now time.Time) ([]AccountSummary, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT u.username, u.created_at, l.at,
			(SELECT COUNT(*) FROM files f WHERE f.user_id = u.id AND f.expires_at > ? AND f.downloads_left > 0)
		FROM users u LEFT JOIN (
			SELECT user_id, MAX(created_at) AS at FROM audit_log WHERE event IN (?, ?) GROUP BY user_id) l ON l.user_id = u.id
		ORDER BY u.id`, now.Unix(), signUp, signIn)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var accounts []AccountSummary
	for rows.Next() {
		var a AccountSummary
		var created int64
		var signedIn sql.NullInt64
		if err := rows.Scan(&a.Username, &created, &signedIn, &a.Files); err != nil {
			return nil, err
		}
		a.CreatedAt = time.Unix(created, 0).UTC()
		if signedIn.Valid {
			a.SignedIn = time.Unix(signedIn.Int64, 0).UTC()
		}
		accounts = append(accounts, a)
	}
	return accounts, rows.Err()
}

// UserByName returns the account or ErrNotFound.
func (s *Store) UserByName(ctx context.Context, username string) (User, error) {
	u, err := scanUser(s.db.QueryRowContext(ctx,
		`SELECT `+userColumns+` FROM users u WHERE u.username = ?`, username).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrNotFound
	}
	return u, err
}

// UserByID returns the account or ErrNotFound.
func (s *Store) UserByID(ctx context.Context, id int64) (User, error) {
	u, err := scanUser(s.db.QueryRowContext(ctx,
		`SELECT `+userColumns+` FROM users u WHERE u.id = ?`, id).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrNotFound
	}
	return u, err
}

// SetPassword spends f and replaces what the account's password protects:
// the browser's salt, the hash of the auth secret and the sealed account key.
// The account's sign-ins restart with r.
func (s *Store) SetPassword(ctx context.Context, userID int64, salt []byte, authHash string, sealedKey []byte, r Renewal, f *Factor) error {
	return inTx(ctx, s.db, func(tx *sql.Tx) error {
		if err := s.spend(ctx, tx, userID, f); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE users SET salt = ?, auth_hash = ?, sealed_key = ? WHERE id = ?`, salt, authHash, sealedKey, userID); err != nil {
			return err
		}
		return restartSignIns(ctx, tx, userID, r)
	})
}

// Renewal is the session that replaces every session of an account when
// the way it signs in changes (OWASP: renew the session ID after any
// privilege level change).
type Renewal struct {
	SessionHash []byte
	Now         time.Time
}

// restartSignIns ends the account's sessions and its sign-ins waiting for a
// second step, which all proved the old way to sign in, and opens the
// renewal session. It runs in the transaction of the change, so the change
// never takes effect without them (F43, F46).
func restartSignIns(ctx context.Context, tx *sql.Tx, userID int64, r Renewal) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ?`, userID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM login_tickets WHERE user_id = ?`, userID); err != nil {
		return err
	}
	return insertSession(ctx, tx, r.SessionHash, userID, r.Now, 1)
}

// DeleteUser spends f and removes the account and, through the cascade, its
// sessions and second-step state. Its files expire at now and lose their
// download tokens, as in EndFile, so nothing of them can be fetched any more
// and cleanup removes them.
func (s *Store) DeleteUser(ctx context.Context, userID int64, now time.Time, f *Factor) error {
	return inTx(ctx, s.db, func(tx *sql.Tx) error {
		if err := s.spend(ctx, tx, userID, f); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `
			DELETE FROM download_tokens WHERE file_id IN (SELECT id FROM files WHERE user_id = ?)`, userID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `
			UPDATE files SET expires_at = MIN(expires_at, ?), user_id = NULL, entry = NULL WHERE user_id = ?`,
			now.Unix(), userID); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM users WHERE id = ?`, userID)
		return err
	})
}

// CreateSession stores a session and ends all but the newest keep sessions
// of the account, so repeated sign-ins cannot pile them up.
func (s *Store) CreateSession(ctx context.Context, tokenHash []byte, userID int64, now time.Time, keep int) error {
	return inTx(ctx, s.db, func(tx *sql.Tx) error {
		return insertSession(ctx, tx, tokenHash, userID, now, keep)
	})
}

func insertSession(ctx context.Context, tx *sql.Tx, tokenHash []byte, userID int64, now time.Time, keep int) error {
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO sessions (token_hash, user_id, created_at, seen_at) VALUES (?, ?, ?, ?)`,
		tokenHash, userID, now.Unix(), now.Unix()); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `
		DELETE FROM sessions WHERE user_id = ?1 AND rowid NOT IN (
			SELECT rowid FROM sessions WHERE user_id = ?1 ORDER BY created_at DESC, rowid DESC LIMIT ?2)`,
		userID, keep)
	return err
}

// SessionUser returns the account of a session that is still valid at now
// and records the session's use. It reports false for an unknown, idle or
// expired session.
func (s *Store) SessionUser(ctx context.Context, tokenHash []byte, now time.Time) (User, bool, error) {
	var seen int64
	u, err := scanUser(s.db.QueryRowContext(ctx, `
		SELECT `+userColumns+`, s.seen_at
		FROM sessions s JOIN users u ON u.id = s.user_id
		WHERE s.token_hash = ? AND s.seen_at > ? AND s.created_at > ?`,
		tokenHash, now.Add(-SessionIdle).Unix(), now.Add(-SessionLifetime).Unix()).Scan, &seen)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, false, nil
	}
	if err != nil {
		return User{}, false, err
	}
	if now.Unix()-seen >= int64(touchEvery/time.Second) {
		if _, err := s.db.ExecContext(ctx,
			`UPDATE sessions SET seen_at = ? WHERE token_hash = ?`, now.Unix(), tokenHash); err != nil {
			return User{}, false, err
		}
	}
	return u, true, nil
}

// DeleteSession ends one session.
func (s *Store) DeleteSession(ctx context.Context, tokenHash []byte) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE token_hash = ?`, tokenHash)
	return err
}

// ExpireSessions drops the sessions that can no longer be used at now.
func (s *Store) ExpireSessions(ctx context.Context, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE seen_at <= ? OR created_at <= ?`,
		now.Add(-SessionIdle).Unix(), now.Add(-SessionLifetime).Unix())
	return err
}

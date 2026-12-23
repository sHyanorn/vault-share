package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// Why an invitation makes no account. One the database does not hold is
// ErrNotFound.
var (
	ErrInvitationUsed    = errors.New("invitation used")
	ErrInvitationExpired = errors.New("invitation expired")
)

// Invitation is an open invitation as the operator sees it.
type Invitation struct {
	ID                   int64
	CreatedAt, ExpiresAt time.Time
}

// CreateInvitation stores an invitation and returns its id.
func (s *Store) CreateInvitation(ctx context.Context, tokenHash []byte, now, expires time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, `INSERT INTO invitations (token_hash, created_at, expires_at) VALUES (?, ?, ?)`,
		tokenHash, now.Unix(), expires.Unix())
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// CheckInvitation returns nil while the invitation can make an account.
func (s *Store) CheckInvitation(ctx context.Context, tokenHash []byte, now time.Time) error {
	return checkInvitation(s.db.QueryRowContext(ctx, selectInvitation, tokenHash), now)
}

const selectInvitation = `SELECT used_at IS NOT NULL, expires_at FROM invitations WHERE token_hash = ?`

func checkInvitation(row *sql.Row, now time.Time) error {
	var used bool
	var expires int64
	err := row.Scan(&used, &expires)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return ErrNotFound
	case err != nil:
		return err
	case used:
		return ErrInvitationUsed
	case expires <= now.Unix():
		return ErrInvitationExpired
	}
	return nil
}

// CreateInvitedUser is CreateUser with an invitation, which is used up in the
// transaction that makes the account: of two uses at once one finds it used,
// and a name that is taken leaves it open.
func (s *Store) CreateInvitedUser(ctx context.Context, u User, max int, tokenHash []byte) (int64, error) {
	var id int64
	err := inTx(ctx, s.db, func(tx *sql.Tx) error {
		if err := checkInvitation(tx.QueryRowContext(ctx, selectInvitation, tokenHash), u.CreatedAt); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE invitations SET used_at = ? WHERE token_hash = ?`,
			u.CreatedAt.Unix(), tokenHash); err != nil {
			return err
		}
		var err error
		id, err = insertUser(ctx, tx, u, max)
		return err
	})
	return id, err
}

// Invited reports whether the account was made with an invitation. Its row
// names no account, but CreateInvitedUser writes one time to both, and an
// uninvited account made in the same second gains nothing worth the race
// (D053).
func (s *Store) Invited(ctx context.Context, userID int64) (bool, error) {
	return s.exists(ctx, `SELECT 1 FROM users u JOIN invitations i ON i.used_at = u.created_at WHERE u.id = ?`, userID)
}

// OpenInvitations lists the invitations that can still make an account,
// oldest first.
func (s *Store) OpenInvitations(ctx context.Context, now time.Time) ([]Invitation, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, created_at, expires_at FROM invitations WHERE used_at IS NULL AND expires_at > ? ORDER BY id`, now.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var open []Invitation
	for rows.Next() {
		var i Invitation
		var created, expires int64
		if err := rows.Scan(&i.ID, &created, &expires); err != nil {
			return nil, err
		}
		i.CreatedAt, i.ExpiresAt = time.Unix(created, 0).UTC(), time.Unix(expires, 0).UTC()
		open = append(open, i)
	}
	return open, rows.Err()
}

// DeleteInvitation takes back an open invitation and reports false when id
// names none.
func (s *Store) DeleteInvitation(ctx context.Context, id int64, now time.Time) (bool, error) {
	return s.changed(s.db.ExecContext(ctx,
		`DELETE FROM invitations WHERE id = ? AND used_at IS NULL AND expires_at > ?`, id, now.Unix()))
}

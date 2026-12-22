-- Invitations (D049): each makes one account, also while sign-ups are
-- closed. The token is in the link alone; only its SHA-256 is kept. A row
-- stays after its use, so that the page can say why the link is dead, and
-- AUTOINCREMENT keeps the operator's name for it, invite:ID, from meaning
-- another one later.
CREATE TABLE invitations (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    token_hash BLOB NOT NULL UNIQUE,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    used_at    INTEGER
) STRICT;

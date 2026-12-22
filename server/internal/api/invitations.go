package api

import (
	"errors"
	"net/http"

	"github.com/sHyanorn/vault-share/server/internal/store"
)

// Invitations (D049). The operator's command draws one, and its token makes
// one account, whether sign-ups are open or closed.

const invitationBytes = 16

// NewInvitation draws the token of an invitation and returns it with its
// hash, which is all the store keeps.
func NewInvitation() (token string, hash []byte) {
	raw := randomBytes(invitationBytes)
	return encoding.EncodeToString(raw), hashToken(raw)
}

type invitationRequest struct {
	Invitation string `json:"invitation"`
}

// invitationHandler answers 204 while the invitation can make an account, so
// that the page can say that it cannot before the form is filled in.
func (a *accounts) invitationHandler(w http.ResponseWriter, r *http.Request) {
	var req invitationRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if _, ok := a.openInvitation(w, r, req.Invitation); ok {
		w.WriteHeader(http.StatusNoContent)
	}
}

// openInvitation returns the hash of the invitation with token while it can
// make an account, and otherwise answers the request.
func (a *accounts) openInvitation(w http.ResponseWriter, r *http.Request, token string) ([]byte, bool) {
	raw, ok := decodeFixed(token, invitationBytes)
	if !ok {
		a.refuseInvitation(w, store.ErrNotFound)
		return nil, false
	}
	hash := hashToken(raw)
	if err := a.store.CheckInvitation(r.Context(), hash, a.now()); err != nil {
		a.refuseInvitation(w, err)
		return nil, false
	}
	return hash, true
}

func (a *accounts) refuseInvitation(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrInvitationUsed):
		writeError(w, http.StatusForbidden, "invitation_used", "this invitation is used up")
	case errors.Is(err, store.ErrInvitationExpired):
		writeError(w, http.StatusForbidden, "invitation_expired", "this invitation has expired")
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusForbidden, "invitation_unknown", "this server has no such invitation")
	default:
		internalError(w, a.log, "create account", err)
	}
}

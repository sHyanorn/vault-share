// An invitation is /invite#{token}, and its token makes one account (D049).
// The token leaves the address before the page is drawn and is kept in memory
// only, so a page loaded again needs the link again.

let token = ''

export function takeInvitation(): void {
  if (window.location.pathname !== '/invite') return
  token = window.location.hash.slice(1)
  window.history.replaceState(null, '', '/invite')
}

/** The token this page load was opened with, or ''. */
export function invitation(): string {
  return token
}

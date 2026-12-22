import { useEffect, useState } from 'react'
import { checkInvitation } from '../account/api.ts'
import { invitation } from '../account/invitation.ts'
import { ApiError } from '../http.ts'
import { describeError } from '../ui/errors.ts'
import { NoSignUp, SignUpForm } from './SignUpPage.tsx'

/** Makes the account of an invitation, or says why it makes none. */
export default function InvitePage() {
  const token = invitation()
  const [refusal, setRefusal] = useState(
    token ? '' : 'Open the link of your invitation again.',
  )
  const [asked, setAsked] = useState(!token)

  // Another invitation pasted into the same tab changes only the fragment.
  useEffect(() => {
    const reload = () => window.location.reload()
    window.addEventListener('hashchange', reload)
    return () => window.removeEventListener('hashchange', reload)
  }, [])

  useEffect(() => {
    if (!token) return
    let cancelled = false
    checkInvitation(token)
      .catch((error: unknown) => {
        // Any other failure shows the form; the server still refuses what an
        // invitation does not cover.
        if (
          !cancelled &&
          error instanceof ApiError &&
          error.code.startsWith('invitation_')
        )
          setRefusal(describeError(error, 'account'))
      })
      .finally(() => {
        if (!cancelled) setAsked(true)
      })
    return () => {
      cancelled = true
    }
  }, [token])

  if (!asked) return <div className="card placeholder-card" aria-busy="true" />
  if (refusal) return <NoSignUp reason={refusal} />
  return <SignUpForm invitation={token} />
}

import { ApiError } from '../http.ts'
import { formatWait } from '../share/format.ts'
import { UnreadableFileError, isDamage } from '../share/share.ts'

/**
 * What the user was doing when a request failed. A stream is a download the
 * browser takes as it is decrypted, which may keep part of the file when it
 * fails (D015).
 */
export type Task = 'account' | 'upload' | 'download' | 'stream' | 'delete'

const unreachable = 'The server could not be reached.'
const storageDown = 'The server cannot reach its storage right now.'
const noSpace = 'There is not enough space on this device to save the file.'

const byCode: Record<Task, Record<string, string>> = {
  account: {
    login_failed: 'Wrong username or password.',
    wrong_password: 'Wrong password.',
    wrong_code: 'Wrong code. Try again.',
    locked: 'Too many attempts. Try again in 15 minutes.',
    busy: 'The server is busy. Try again in a moment.',
    username_taken: 'That username is taken.',
    invalid_username:
      'Use 3 to 32 letters, digits, dots, dashes or underscores.',
    signup_closed: 'This server is not taking new accounts.',
    capacity: 'This server is not taking new accounts.',
    invitation_used:
      'This invitation is used up. If it was not you who used it, tell whoever sent it.',
    invitation_expired: 'This invitation has expired. Ask for a new one.',
    invitation_unknown:
      'This server does not know this invitation. It was taken back, or the link is incomplete.',
    ticket_expired: 'That took too long. Sign in again.',
    unauthenticated: 'Your session ended. Sign in again.',
    network: unreachable,
  },
  upload: {
    too_large: 'This file is larger than the limit.',
    capacity:
      'The service is full right now. Try a smaller file, or try again later.',
    stalled:
      'Less than 64 KiB reached the server in a minute, so the upload stopped. Nothing was shared.',
    time_limit:
      'The upload took longer than 3 hours, the most the server allows. Nothing was shared.',
    expired:
      'The share expired before the upload finished. Choose a longer expiry.',
    network: unreachable,
    storage_unavailable: `${storageDown} Nothing was shared. Try again later.`,
  },
  download: {
    storage_unavailable: `${storageDown} This try did not count as a download. Try again later.`,
  },
  stream: {
    storage_unavailable: `${storageDown} This try did not count as a download. Try again later.`,
  },
  delete: {
    storage_unavailable: `${storageDown} Try again later.`,
  },
}

/** What to tell the user when task fails with error. */
export function describeError(error: unknown, task: Task): string {
  if (error instanceof ApiError && Object.hasOwn(byCode[task], error.code))
    return byCode[task][error.code]!
  if (
    error instanceof ApiError &&
    (task === 'download' || task === 'stream' || task === 'delete')
  ) {
    const { cause, remedy } = serverFailure(error)
    return remedy ? `${cause}. ${remedy}` : `${cause}.`
  }
  switch (task) {
    case 'account':
      if (error instanceof ApiError && error.code === 'rate_limited')
        return `Too many attempts from your network. ${tryAgain(error)}`
      // Argon2id needs 64 MiB, which a low-memory device may not grant.
      if (
        error instanceof RangeError ||
        error instanceof WebAssembly.RuntimeError
      )
        return 'Could not check the password on this device.'
      return 'Something went wrong. Try again.'
    case 'upload':
      if (error instanceof ApiError && error.code === 'rate_limited')
        return `Too many uploads from your network. ${tryAgain(error)}`
      if (error instanceof ApiError && error.code === 'account_budget')
        return `Your account has used up its uploads for now. ${tryAgain(error)}`
      if (error instanceof UnreadableFileError)
        return 'The file could not be read. It may have been moved, changed or deleted. Nothing was shared.'
      return 'Something went wrong. Nothing was shared.'
    case 'download':
      return `${downloadFailure(error)} The download was discarded.`
    case 'stream':
      return `${downloadFailure(error)} The browser may have kept an incomplete part of the file in your downloads folder. Delete it.`
    case 'delete':
      return unreachable
  }
}

/** Why the server did not do what was asked, and what helps. */
export function serverFailure(error: ApiError): {
  cause: string
  remedy?: string
} {
  if (error.status === 0) return { cause: 'The server could not be reached' }
  if (error.status === 429)
    return {
      cause: 'Too many requests from your network',
      remedy: tryAgain(error),
    }
  return {
    cause: 'The server answered with an error',
    remedy: 'Try again later.',
  }
}

function tryAgain(error: ApiError): string {
  return error.retryAfter
    ? `Try again in ${formatWait(error.retryAfter)}.`
    : 'Try again later.'
}

/** Why a download that had begun came to nothing. */
function downloadFailure(error: unknown): string {
  if (error instanceof TypeError) return 'The connection was interrupted.'
  if (error instanceof DOMException) {
    if (error.name === 'QuotaExceededError') return noSpace
    // The browser's own download ended. It gives no reason, and a full disk
    // looks the same as a cancel in its list of downloads.
    if (error.name === 'AbortError')
      return 'The download was cancelled, or there is not enough space on this device to save the file.'
  }
  if (isDamage(error)) return 'The file could not be decrypted.'
  return 'The file could not be saved.'
}

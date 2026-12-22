// What a download needs to start over in this browser: its token, which the
// server takes until the download is confirmed or the token expires (D014),
// and the encrypted metadata, which it no longer hands out once the link is
// used up. A tab closed halfway then costs no download (D045). The key is
// never among it: it stays in the link.

const prefix = 'vault-share/download/'

/** How long the server takes a token: 5 minutes and the longest transfer. */
const tokenLifetime = (5 * 60 + 3 * 3600) * 1000

export interface KeptDownload {
  token: string
  /** The metadata as the server sent it, encrypted. */
  meta: string
  /** The size of the ciphertext. */
  size: number
  /** When the token expires, in milliseconds since 1970. */
  expires: number
}

/** Keeps a download whose token was asked for at asked. */
export function keepDownload(
  id: string,
  download: Omit<KeptDownload, 'expires'>,
  asked: number,
) {
  const kept: KeptDownload = { ...download, expires: asked + tokenLifetime }
  try {
    localStorage.setItem(prefix + id, JSON.stringify(kept))
  } catch {
    // Storage may be off or full; a closed tab then costs the download.
  }
}

export function keptDownload(id: string): KeptDownload | null {
  try {
    return parse(localStorage.getItem(prefix + id))
  } catch {
    return null
  }
}

export function forgetDownload(id: string) {
  try {
    localStorage.removeItem(prefix + id)
  } catch {
    // Storage is off, so nothing was kept.
  }
}

/** Removes the downloads whose token has expired; every page load asks. */
export function sweepDownloads() {
  try {
    for (const key of Object.keys(localStorage))
      if (key.startsWith(prefix) && !parse(localStorage.getItem(key)))
        localStorage.removeItem(key)
  } catch {
    // Storage is off, so nothing was kept.
  }
}

function parse(value: string | null): KeptDownload | null {
  if (value === null) return null
  let kept: Partial<KeptDownload>
  try {
    kept = JSON.parse(value) as Partial<KeptDownload>
  } catch {
    return null
  }
  const { token, meta, size, expires } = kept
  if (
    typeof token !== 'string' ||
    typeof meta !== 'string' ||
    typeof size !== 'number' ||
    typeof expires !== 'number' ||
    expires <= Date.now()
  )
    return null
  return { token, meta, size, expires }
}

/**
 * Marks the download of a file as running in this tab, and returns the
 * function that ends the mark. Null means that another tab has it, whose
 * transfer a second request with the token would end (D014), or that the
 * browser has no Web Locks; nothing is then kept or taken up. The browser
 * ends the mark of a tab that goes away.
 */
export async function claimDownload(id: string): Promise<(() => void) | null> {
  if (!('locks' in navigator)) return null
  return new Promise((resolve) => {
    navigator.locks
      .request(lockName(id), { ifAvailable: true }, (lock) => {
        if (lock) return new Promise<void>((release) => resolve(release))
        resolve(null)
        return undefined
      })
      .catch(() => resolve(null))
  })
}

/**
 * The kept download, unless another tab is running it. A reload can ask
 * before the browser has ended the mark of the page it replaces, so this
 * waits up to a second for it.
 */
export async function unfinishedDownload(
  id: string,
): Promise<KeptDownload | null> {
  const kept = keptDownload(id)
  if (!kept || !('locks' in navigator)) return null
  try {
    const options = { signal: AbortSignal.timeout(1000) }
    return await navigator.locks.request(lockName(id), options, () => kept)
  } catch {
    return null
  }
}

function lockName(id: string) {
  return `vault-share/token/${id}`
}

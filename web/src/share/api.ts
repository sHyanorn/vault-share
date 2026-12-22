// Typed client for the file endpoints of the vaultd API (docs/SPEC.md section 7).

import {
  ApiError,
  base,
  errorCode,
  refusal,
  request,
  waitSeconds,
} from '../http.ts'

export interface CreateRequest {
  size: number
  meta: string
  auth_key: string
  expires_in: number
  max_downloads: number
}

export interface CreateResponse {
  id: string
  owner_token: string
  upload_url: string
  expires_at: number
}

export interface MetaResponse {
  meta: string
  size: number
  downloads_left: number
  expires_at: number
  challenge: string
}

export interface DownloadResponse {
  token: string
  downloads_left: number
}

/** What the server takes. */
export interface ServerInfo {
  /** The largest ciphertext a create accepts. */
  maxFileBytes: number
  /** Whether an upload needs an account. */
  accountUploads: boolean
  /** Whether it takes no new accounts. */
  signupClosed: boolean
}

/** Read from the answer about the session, which has it with and without one. */
export async function serverInfo(): Promise<ServerInfo> {
  const res = await fetch(`${base}/session`)
  const body = (await res.json()) as {
    max_file_bytes?: unknown
    uploads?: unknown
    signup?: unknown
  }
  if (typeof body.max_file_bytes !== 'number')
    throw new ApiError(res.status, 'unknown')
  return {
    maxFileBytes: body.max_file_bytes,
    accountUploads: body.uploads === 'accounts',
    signupClosed: body.signup === 'closed',
  }
}

export function createFile(req: CreateRequest): Promise<CreateResponse> {
  return request('POST', '/files', { body: req })
}

// The Fetch standard's duplex, which TypeScript's DOM types lack.
type StreamInit = RequestInit & { duplex: 'half' }

/**
 * Whether fetch can send a stream as a request body, as Chromium can over
 * HTTP/2. Firefox never reads duplex and sends the stream's text, typed
 * text/plain. WebKit reads duplex and keeps the stream, then fails to send
 * it, so the browser must also have navigator.userAgentData, which only
 * Chromium has.
 */
export function canStreamUploads(): boolean {
  if (!('userAgentData' in navigator)) return false
  let duplexRead = false
  const init: StreamInit = {
    method: 'PUT',
    body: new ReadableStream(),
    get duplex() {
      duplexRead = true
      return 'half' as const
    },
  }
  const typed = new Request(location.href, init).headers.has('Content-Type')
  return duplexRead && !typed
}

/**
 * Streams the ciphertext with fetch, so no copy of it is held whole. Progress
 * counts the bytes the request has taken from body. Resolves to false when
 * the request failed before it took a byte, as on an HTTP/1.1 connection,
 * which refuses a streamed body; the content can then go up with
 * uploadContent.
 */
export async function streamContent(
  id: string,
  body: ReadableStream<Uint8Array>,
  size: number,
  ownerToken: string,
  onProgress: (fraction: number) => void,
): Promise<boolean> {
  let taken = 0
  const counted = body.pipeThrough(
    new TransformStream<Uint8Array, Uint8Array>({
      transform(chunk, controller) {
        taken += chunk.length
        onProgress(taken / size)
        controller.enqueue(chunk)
      },
    }),
  )
  const init: StreamInit = {
    method: 'PUT',
    headers: { Authorization: `Bearer ${ownerToken}` },
    body: counted,
    duplex: 'half',
  }
  let res: Response
  try {
    res = await fetch(`${base}/files/${id}/content`, init)
  } catch {
    if (taken === 0) return false
    throw new ApiError(0, 'network')
  }
  if (res.status !== 204) throw await refusal(res)
  return true
}

/** Sends the ciphertext with XMLHttpRequest, the one transport with upload progress everywhere. */
export function uploadContent(
  id: string,
  body: Blob,
  ownerToken: string,
  onProgress: (fraction: number) => void,
): Promise<void> {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest()
    xhr.open('PUT', `${base}/files/${id}/content`)
    xhr.setRequestHeader('Authorization', `Bearer ${ownerToken}`)
    xhr.upload.onprogress = (event) => {
      if (event.lengthComputable) onProgress(event.loaded / event.total)
    }
    xhr.onload = () => {
      if (xhr.status === 204) resolve()
      else
        reject(
          new ApiError(
            xhr.status,
            errorCode(xhr.responseText),
            waitSeconds(xhr.getResponseHeader('Retry-After')),
          ),
        )
    }
    xhr.onerror = () => reject(new ApiError(0, 'network'))
    xhr.send(body)
  })
}

export function getMeta(id: string): Promise<MetaResponse> {
  return request('GET', `/files/${id}/meta`)
}

export function requestDownload(
  id: string,
  challenge: string,
  signature: string,
): Promise<DownloadResponse> {
  return request('POST', `/files/${id}/download`, {
    body: { challenge, signature },
  })
}

/** What a download that gets no bytes is waiting for. */
export type WaitsFor = 'connection' | 'server'

/** How long no byte may arrive before the download counts as waiting. */
const silentAfter = 5_000
/** How long until a silent connection is given up, as the server does (D014). */
const droppedAfter = 60_000

/**
 * Streams the ciphertext. The token stays valid until confirmDownload (D014),
 * so after a network error, of the request or of the body, a minute without
 * a byte, or a 429 or 5xx answer, the stream asks again for the bytes it has
 * not delivered. It waits a second, then twice as long after each failure
 * that brought no byte, up to 30 seconds, and stops at any other answer,
 * such as the 404 of a token that has expired. onWaiting hears what
 * the download waits for once that shows, and null when a byte arrives.
 */
export async function downloadContent(
  id: string,
  token: string,
  onWaiting: (waitsFor: WaitsFor | null) => void = () => {},
): Promise<ReadableStream<Uint8Array>> {
  let received = 0
  let failures = 0
  let connection = new AbortController()
  /** Settles as work does, unless the connection stays silent too long. */
  const heard = async <T>(work: Promise<T>): Promise<T> => {
    const silent = setTimeout(() => onWaiting('connection'), silentAfter)
    let drop: ReturnType<typeof setTimeout>
    const dropped = new Promise<never>((_, reject) => {
      drop = setTimeout(() => {
        reject(new TypeError('the connection went silent'))
        connection.abort()
      }, droppedAfter)
    })
    try {
      return await Promise.race([work, dropped])
    } finally {
      clearTimeout(silent)
      clearTimeout(drop!)
    }
  }
  const open = async () => {
    connection = new AbortController()
    const body = await heard(
      fetchContent(id, token, received, connection.signal),
    )
    return body.getReader()
  }
  const reopen = async (error: unknown) => {
    for (;;) {
      if (!mayPass(error)) throw error
      onWaiting(error instanceof ApiError ? 'server' : 'connection')
      const wait = Math.min(1000 * 2 ** failures++, 30_000)
      await new Promise((resolve) => setTimeout(resolve, wait))
      try {
        return await open()
      } catch (next) {
        error = next
      }
    }
  }
  let reader = await open().catch(reopen)
  return new ReadableStream<Uint8Array>({
    async pull(controller) {
      let next: ReadableStreamReadResult<Uint8Array>
      for (;;) {
        try {
          next = await heard(reader.read())
          break
        } catch (error) {
          reader = await reopen(error)
        }
      }
      if (next.done) {
        controller.close()
        return
      }
      onWaiting(null)
      received += next.value.length
      failures = 0
      controller.enqueue(next.value)
    },
    cancel: (reason) => reader.cancel(reason),
  })
}

/**
 * Tells the server that the content arrived whole, so it spends the token
 * and, after the last permitted download, removes the file (D014). It is
 * delivered even if the page closes right after the download.
 */
export function confirmDownload(id: string, token: string): Promise<void> {
  return request('DELETE', `/files/${id}/content?token=${token}`, {
    keepalive: true,
  })
}

/** Whether a request for the content that failed with error may pass later. */
function mayPass(error: unknown): boolean {
  if (error instanceof TypeError) return true
  return (
    error instanceof ApiError && (error.status === 429 || error.status >= 500)
  )
}

/** Fetches the ciphertext from byte from on. */
async function fetchContent(
  id: string,
  token: string,
  from: number,
  signal: AbortSignal,
): Promise<ReadableStream<Uint8Array>> {
  const res = await fetch(`${base}/files/${id}/content?token=${token}`, {
    headers: from > 0 ? { Range: `bytes=${from}-` } : {},
    signal,
  })
  if (res.status !== (from > 0 ? 206 : 200)) throw await refusal(res)
  if (!res.body) throw new ApiError(0, 'no_body')
  return res.body
}

export function deleteFile(id: string, ownerToken: string): Promise<void> {
  return request('DELETE', `/files/${id}`, { ownerToken })
}

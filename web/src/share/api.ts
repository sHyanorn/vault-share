// Typed client for the file endpoints of the vaultd API (docs/SPEC.md section 7).

import { ApiError, base, errorCode, request } from '../http.ts'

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
  if (res.status !== 204)
    throw new ApiError(res.status, errorCode(await res.text()))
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
      else reject(new ApiError(xhr.status, errorCode(xhr.responseText)))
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

/**
 * Streams the ciphertext. The token stays valid until a transfer has sent the
 * whole content (D014), so after a network error, of the request or of the
 * body, the stream asks once more for the bytes it has not delivered.
 */
export async function downloadContent(
  id: string,
  token: string,
): Promise<ReadableStream<Uint8Array>> {
  let received = 0
  let retried = false
  const retry = async (error: unknown) => {
    if (retried || !(error instanceof TypeError)) throw error
    retried = true
    return (await fetchContent(id, token, received)).getReader()
  }
  let reader = await fetchContent(id, token, 0).then(
    (body) => body.getReader(),
    retry,
  )
  return new ReadableStream<Uint8Array>({
    async pull(controller) {
      const next = await reader.read().catch(async (error: unknown) => {
        reader = await retry(error)
        return reader.read()
      })
      if (next.done) {
        controller.close()
        return
      }
      received += next.value.length
      controller.enqueue(next.value)
    },
    cancel: (reason) => reader.cancel(reason),
  })
}

/** Fetches the ciphertext from byte from on. */
async function fetchContent(
  id: string,
  token: string,
  from: number,
): Promise<ReadableStream<Uint8Array>> {
  const res = await fetch(
    `${base}/files/${id}/content?token=${token}`,
    from > 0 ? { headers: { Range: `bytes=${from}-` } } : undefined,
  )
  if (res.status !== (from > 0 ? 206 : 200))
    throw new ApiError(res.status, errorCode(await res.text()))
  if (!res.body) throw new ApiError(0, 'no_body')
  return res.body
}

export function deleteFile(id: string, ownerToken: string): Promise<void> {
  return request('DELETE', `/files/${id}`, { ownerToken })
}

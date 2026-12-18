// Hands the browser, as a download at /dl/<id>, the file the page decrypts
// (D015). The page sends the file's name and then its plaintext one record
// at a time through a MessagePort, each only when the browser asks for more;
// no key, password or token reaches this worker. Built as /sw.js on its own,
// so it imports nothing, and registered for /dl/ alone, so it controls no
// page.

declare const self: ServiceWorkerGlobalScope

const downloads = new Map<string, Response>()

self.addEventListener('message', (event) => {
  // The page also sends pings, which only keep this worker running.
  const { id, name } = (event.data ?? {}) as { id?: unknown; name?: unknown }
  const [port] = event.ports
  if (typeof id !== 'string' || typeof name !== 'string' || !port) return
  let controller!: ReadableStreamDefaultController<Uint8Array>
  let answer: ((data: unknown) => void) | undefined
  let settled = false
  let end!: () => void
  const ended = new Promise<void>((resolve) => (end = resolve))
  const settle = () => {
    settled = true
    answer = undefined
    downloads.delete(id)
    end()
  }
  const body = new ReadableStream<Uint8Array>(
    {
      start: (c) => {
        controller = c
      },
      // Asks the page for the next record only when the browser has taken
      // the last one, so the download's pace reaches the network read.
      pull: () =>
        new Promise<void>((resolve) => {
          answer = (data) => {
            answer = undefined
            if (data instanceof Uint8Array) {
              controller.enqueue(data)
            } else if (data === 'done') {
              controller.close()
              settle()
              port.postMessage('closed')
            } else {
              controller.error(new Error('the file could not be decrypted'))
              settle()
            }
            resolve()
          }
          port.postMessage('pull')
        }),
      cancel: () => {
        settle()
        port.postMessage('cancelled')
      },
    },
    { highWaterMark: 0 },
  )
  port.onmessage = ({ data }) => answer?.(data)
  // The page holds this lock until the stream has ended and the browser
  // frees it when the page goes away, so a download whose page is gone
  // fails instead of ending as if it were whole.
  void navigator.locks.request(`vault-share/download/${id}`, () => {
    if (settled) return
    controller.error(new Error('the page went away'))
    settle()
  })
  downloads.set(
    id,
    new Response(body, {
      headers: {
        'Content-Type': 'application/octet-stream',
        'Content-Disposition': `attachment; filename*=UTF-8''${encodeName(name)}`,
        // The page is cross-origin isolated (D016), which asks these of a
        // frame loaded into it.
        'Cross-Origin-Embedder-Policy': 'require-corp',
        'Cross-Origin-Resource-Policy': 'same-origin',
        'X-Content-Type-Options': 'nosniff',
      },
    }),
  )
  // Keeps this worker running until the stream has ended: a browser may
  // otherwise stop it before the request for /dl/<id> arrives, and with it
  // the stream, and the download would never end.
  event.waitUntil(ended)
  port.postMessage('ready')
})

self.addEventListener('fetch', (event) => {
  const id = new URL(event.request.url).pathname.slice('/dl/'.length)
  const response = downloads.get(id)
  // Each download is answered once; any other request fails, so a retry
  // from the browser's download list saves nothing.
  downloads.delete(id)
  event.respondWith(response ?? Response.error())
})

/** The name as RFC 8187 encodes it, a lone surrogate replaced. */
function encodeName(name: string): string {
  return encodeURIComponent(name.replace(/\p{Cs}/gu, '\ufffd')).replace(
    /['()]/g,
    (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`,
  )
}

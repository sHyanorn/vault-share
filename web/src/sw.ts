// Hands the browser, as a download at /dl/<id>, the file the page decrypts
// (D015). The page sends the file's name and then its plaintext one record
// at a time through a MessagePort, each only when the browser asks for more;
// no key, password or token reaches this worker. Built as /sw.js on its own,
// so it imports nothing, and registered for /dl/ alone, so it controls no
// page.

declare const self: ServiceWorkerGlobalScope

const downloads = new Map<string, Response>()
/** One promise for each download in progress, settled once its stream has ended. */
const running = new Set<Promise<void>>()
let pinged!: () => void
let nextPing = new Promise<void>((resolve) => (pinged = resolve))

/**
 * Keeps this worker running, and a newer one waiting, until `done` settles.
 * Chromium stops a worker once one of its events has lasted 5 minutes, so
 * each event lasts only until the page's next ping, whose event takes over.
 */
function hold(event: ExtendableEvent, done: Promise<unknown>) {
  event.waitUntil(Promise.race([done, nextPing]))
}

self.addEventListener('message', (event) => {
  if (event.data === 'ping') {
    const previous = pinged
    nextPing = new Promise((resolve) => (pinged = resolve))
    previous()
    hold(event, Promise.all(running))
    return
  }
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
    running.delete(ended)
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
  let pageReleased!: () => void
  const released = new Promise<void>((resolve) => (pageReleased = resolve))
  // The page holds this lock until the stream has ended and the browser
  // frees it when the page goes away, so a download whose page is gone
  // fails instead of ending as if it were whole.
  void navigator.locks.request(`vault-share/download/${id}`, () => {
    pageReleased()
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
  // A browser may otherwise stop this worker before the request for
  // /dl/<id> arrives, and with it the stream, and the download would never
  // end.
  running.add(ended)
  hold(event, ended)
  // Held until the page lets go of its own lock; the browser frees it if
  // this worker stops first, which tells the page (save.ts). The page learns
  // that it is held before it hears ready; a page from before this lock
  // waits only for ready.
  void navigator.locks.request(`vault-share/worker/${id}`, () => {
    port.postMessage('locked')
    port.postMessage('ready')
    return released
  })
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

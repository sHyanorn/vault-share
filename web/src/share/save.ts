// Where decrypted bytes go: straight to disk where the browser allows it,
// otherwise into a download that a service worker streams to disk, or into
// a Blob that is offered as a download at the end.

export interface Sink {
  /** Where the bytes end up, for the final message. */
  kind: 'file' | 'download'
  /** Consumes the stream; on error no file is saved as complete. */
  consume(stream: ReadableStream<Uint8Array<ArrayBuffer>>): Promise<void>
  /** Gives up before anything was written. */
  discard(): Promise<void>
}

interface SaveFilePickerWindow {
  showSaveFilePicker?: (options: { suggestedName: string }) => Promise<{
    createWritable(): Promise<WritableStream<Uint8Array>>
  }>
}

/**
 * Returns null when the person dismissed the save dialog. The file is opened
 * for writing here, before any download is spent, so a target that cannot
 * be written falls back to a download instead of failing later.
 */
export async function chooseSink(name: string): Promise<Sink | null> {
  const picker = (window as SaveFilePickerWindow).showSaveFilePicker
  if (!picker) return downloadSink(name)
  let writable: WritableStream<Uint8Array>
  try {
    const handle = await picker({ suggestedName: name })
    writable = await handle.createWritable()
  } catch (error) {
    if (error instanceof DOMException && error.name === 'AbortError')
      return null
    return downloadSink(name)
  }
  return {
    kind: 'file',
    // pipeTo closes the writable on success, which commits the file, and
    // aborts it on failure, which discards the partial write.
    consume: (stream) => stream.pipeTo(writable),
    discard: () => writable.abort(),
  }
}

/**
 * Firefox, which alone has navigator.buildID, takes the Blob: it keeps a
 * large Blob in a temporary file, and can save a streamed download cut short
 * as if whole once it stops an idle worker (D015). So do browsers where the
 * worker cannot start.
 */
async function downloadSink(name: string): Promise<Sink> {
  if ('buildID' in navigator) return blobSink(name)
  const worker = await downloadWorker().catch(() => null)
  return worker ? workerSink(worker, name) : blobSink(name)
}

let registered: Promise<ServiceWorker> | undefined

/**
 * Registers /sw.js for /dl/ at the first download of a page load, and asks
 * the server for a newer one, so a worker the browser kept is never used
 * unchecked.
 */
function downloadWorker(): Promise<ServiceWorker> {
  registered ??= (async () => {
    const registration = await navigator.serviceWorker.register('/sw.js', {
      scope: '/dl/',
      updateViaCache: 'none',
    })
    await registration.update()
    // A newer worker takes over once no download in this browser is going
    // through the one before it.
    return activated(
      registration.installing ?? registration.waiting ?? registration.active,
    )
  })()
  return registered
}

function activated(worker: ServiceWorker | null): Promise<ServiceWorker> {
  return new Promise((resolve, reject) => {
    const check = () => {
      if (worker?.state === 'activated') resolve(worker)
      if (!worker || worker.state === 'redundant')
        reject(new Error('the download worker did not start'))
    }
    worker?.addEventListener('statechange', check)
    check()
  })
}

/**
 * Hands the stream to the worker, which offers it to the browser as a
 * download at /dl/<id> (sw.ts). A record goes only when the worker asks for
 * one. The download fails when the stream does, and when the page goes away
 * first: the worker then gets the lock the page held.
 */
function workerSink(worker: ServiceWorker, name: string): Sink {
  return {
    kind: 'download',
    async consume(stream) {
      const id = crypto.randomUUID()
      const reader = stream.getReader()
      const { port1, port2 } = new MessageChannel()
      let release!: () => void
      await new Promise<void>((held) => {
        void navigator.locks.request(`vault-share/download/${id}`, () => {
          held()
          return new Promise<void>((resolve) => (release = resolve))
        })
      })
      // Browsers stop a worker that has had no event for about 30 seconds.
      const ping = setInterval(() => worker.postMessage('ping'), 10_000)
      const frame = document.createElement('iframe')
      frame.hidden = true
      try {
        await new Promise<void>((resolve, reject) => {
          port1.onmessage = async ({ data }) => {
            if (data === 'ready') {
              frame.src = `/dl/${id}`
              document.body.append(frame)
            } else if (data === 'pull') {
              try {
                const { done, value } = await reader.read()
                if (done) port1.postMessage('done')
                else port1.postMessage(value, [value.buffer])
              } catch (error) {
                port1.postMessage('failed')
                reject(error)
              }
            } else if (data === 'closed') {
              resolve()
            } else if (data === 'cancelled') {
              void reader.cancel()
              reject(new DOMException('cancelled', 'AbortError'))
            }
          }
          worker.postMessage({ id, name }, [port2])
        })
      } finally {
        clearInterval(ping)
        release()
        port1.close()
        frame.remove()
      }
    },
    discard: () => Promise.resolve(),
  }
}

function blobSink(name: string): Sink {
  return {
    kind: 'download',
    async consume(stream) {
      // The browser streams the Blob into its own storage as chunks arrive.
      // Chromium rejects a body that fails to read with a bare TypeError,
      // where the Fetch standard passes on the stream's own error; that error
      // is kept, so a damaged record does not read as a dropped connection.
      const reader = stream.getReader()
      let failure: unknown
      const relay = new ReadableStream<Uint8Array<ArrayBuffer>>({
        async pull(controller) {
          try {
            const { done, value } = await reader.read()
            if (done) controller.close()
            else controller.enqueue(value)
          } catch (error) {
            failure = error
            controller.error(error)
          }
        },
        cancel: (reason) => reader.cancel(reason),
      })
      const blob = await new Response(relay, {
        headers: { 'Content-Type': 'application/octet-stream' },
      })
        .blob()
        .catch((error: unknown) => {
          throw failure ?? error
        })
      const url = URL.createObjectURL(blob)
      const anchor = document.createElement('a')
      anchor.href = url
      anchor.download = name
      anchor.click()
      setTimeout(() => URL.revokeObjectURL(url), 60_000)
    },
    discard: () => Promise.resolve(),
  }
}

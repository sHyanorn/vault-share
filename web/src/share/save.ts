// Where decrypted bytes go: straight to disk where the browser allows it,
// otherwise into a download that a service worker streams to disk, or into
// a Blob that is offered as a download at the end.

export interface Sink {
  /**
   * Where the bytes end up, for the final message: a file, a Blob offered as
   * a download, or the browser's own download, fed as the file is decrypted,
   * which may keep part of the file when it fails.
   */
  kind: 'file' | 'download' | 'stream'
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
 * be written falls back to a download instead of failing later. onWait is
 * called while the download waits for another in this browser to finish.
 */
export async function chooseSink(
  name: string,
  onWait: () => void = () => {},
): Promise<Sink | null> {
  const picker = (window as SaveFilePickerWindow).showSaveFilePicker
  if (!picker) return downloadSink(name, onWait)
  let writable: WritableStream<Uint8Array>
  try {
    const handle = await picker({ suggestedName: name })
    writable = await handle.createWritable()
  } catch (error) {
    if (error instanceof DOMException && error.name === 'AbortError')
      return null
    return downloadSink(name, onWait)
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
 * Firefox, which alone has navigator.buildID, takes the Blob: it holds a
 * download streamed through the worker in memory too, and more of it, and
 * can save one cut short as if whole once it stops an idle worker (D015).
 * So do browsers without Web Locks or crypto.randomUUID, which the worker
 * path needs, and browsers where the worker cannot start. All of it is
 * settled here, before the download is spent.
 */
async function downloadSink(name: string, onWait: () => void): Promise<Sink> {
  if (
    'buildID' in navigator ||
    !('locks' in navigator) ||
    !('randomUUID' in crypto)
  )
    return blobSink(name)
  try {
    return await workerSink(await downloadWorker(onWait), name)
  } catch {
    return blobSink(name)
  }
}

/**
 * Registers /sw.js for /dl/ and asks the server for a newer one at each
 * download that starts while no other runs in this browser, so a worker the
 * browser kept, or one replaced since, is not used. A newer worker takes
 * over once no download is going through the one before it, or sooner in
 * Chromium, which fails such a download (D015); onWait says so meanwhile.
 */
async function downloadWorker(onWait: () => void): Promise<ServiceWorker> {
  const registration = await navigator.serviceWorker.register('/sw.js', {
    scope: '/dl/',
    updateViaCache: 'none',
  })
  const { held = [] } = await navigator.locks.query()
  if (!held.some(({ name }) => name?.startsWith('vault-share/download/')))
    await registration.update()
  const worker =
    registration.installing ?? registration.waiting ?? registration.active
  return new Promise((resolve, reject) => {
    const check = () => {
      if (worker?.state === 'installed' && registration.active) onWait()
      if (worker?.state === 'activated') resolve(worker)
      if (!worker || worker.state === 'redundant')
        reject(new Error('the download worker did not start'))
    }
    worker?.addEventListener('statechange', check)
    check()
  })
}

/**
 * Opens a download at /dl/<id> in the worker (sw.ts), before the download is
 * spent; the browser takes it once consume opens that address in a hidden
 * frame. A record goes only when the worker asks for one. The download fails
 * when the stream does, when the page goes away first, as the worker then
 * gets the lock the page held, and when the worker is replaced or stopped
 * for good, which a browser can do while a download runs.
 */
async function workerSink(worker: ServiceWorker, name: string): Promise<Sink> {
  const id = crypto.randomUUID()
  const { port1, port2 } = new MessageChannel()
  let release!: () => void
  await new Promise<void>((held) => {
    void navigator.locks.request(`vault-share/download/${id}`, () => {
      held()
      return new Promise<void>((resolve) => (release = resolve))
    })
  })
  let fail: (error: Error) => void = () => {}
  let stopped = false
  const watch = () => {
    if (stopped || worker.state === 'redundant')
      fail(new TypeError('the download worker stopped'))
  }
  worker.addEventListener('statechange', watch)
  const end = () => {
    worker.removeEventListener('statechange', watch)
    release()
    port1.close()
  }
  try {
    await new Promise<void>((resolve, reject) => {
      fail = reject
      port1.onmessage = ({ data }) => {
        if (data === 'ready') resolve()
      }
      worker.postMessage({ id, name }, [port2])
      watch()
    })
  } catch (error) {
    end()
    throw error
  }
  // The worker holds this lock until the page lets go of its own, so the
  // browser grants it here only if the worker stopped first (sw.ts), as
  // WebKit stops one whose record reaches a download already cancelled
  // (D015). A worker from before this lock holds none and is not watched.
  const workerLock = `vault-share/worker/${id}`
  const { held = [] } = await navigator.locks.query()
  if (held.some(({ name }) => name === workerLock))
    void navigator.locks.request(workerLock, () => {
      stopped = true
      watch()
    })
  return {
    kind: 'stream',
    async consume(stream) {
      const reader = stream.getReader()
      // Each ping keeps the worker running, and a newer one waiting, until
      // the next (sw.ts).
      const ping = setInterval(() => worker.postMessage('ping'), 10_000)
      // The frame stays in the page: WebKit can lose a download whose frame
      // goes away before it has asked where to save it, even once the worker
      // has handed over every byte.
      const frame = document.createElement('iframe')
      frame.hidden = true
      try {
        await new Promise<void>((resolve, reject) => {
          fail = reject
          port1.onmessage = async ({ data }) => {
            if (data === 'pull') {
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
              reject(new DOMException('cancelled', 'AbortError'))
            }
          }
          watch()
          frame.src = `/dl/${id}`
          document.body.append(frame)
        })
      } catch (error) {
        reader.cancel().catch(() => {})
        throw error
      } finally {
        clearInterval(ping)
        end()
      }
    },
    discard: async () => end(),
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

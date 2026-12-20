import { afterEach, describe, expect, it, vi } from 'vitest'
import { chooseSink } from './save.ts'

afterEach(() => {
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
})

/** The bytes in one chunk, then the end. */
function streamOf(bytes: number[]) {
  return new ReadableStream<Uint8Array<ArrayBuffer>>({
    start(controller) {
      controller.enqueue(new Uint8Array(bytes))
      controller.close()
    },
  })
}

/** One chunk, then the error decryption raises on a damaged record. */
function failingAfterOneChunk() {
  return new ReadableStream<Uint8Array<ArrayBuffer>>({
    start(controller) {
      controller.enqueue(new Uint8Array([1, 2, 3]))
    },
    pull(controller) {
      controller.error(new Error('authentication failed'))
    },
  })
}

describe('file sink', () => {
  /** A save dialog whose file records what reaches it. */
  function stubPicker() {
    const written: Uint8Array[] = []
    const calls = { close: 0, abort: 0 }
    const writable = new WritableStream<Uint8Array>({
      write(chunk) {
        written.push(chunk)
      },
      close() {
        calls.close++
      },
      abort() {
        calls.abort++
      },
    })
    vi.stubGlobal('window', {
      showSaveFilePicker: async () => ({
        createWritable: async () => writable,
      }),
    })
    return { written, calls }
  }

  it('commits the file once the stream ends', async () => {
    const { written, calls } = stubPicker()
    const sink = await chooseSink('a.bin')
    expect(sink?.kind).toBe('file')
    await sink!.consume(streamOf([1, 2, 3]))
    expect(written).toHaveLength(1)
    expect(calls).toEqual({ close: 1, abort: 0 })
  })

  it('aborts the partial file when the stream fails', async () => {
    const { written, calls } = stubPicker()
    const sink = await chooseSink('a.bin')
    await expect(sink!.consume(failingAfterOneChunk())).rejects.toThrow(
      'authentication failed',
    )
    expect(written).toHaveLength(1) // the first record arrived, then was dropped
    expect(calls).toEqual({ close: 0, abort: 1 })
  })
})

describe('download sink', () => {
  /** A browser without a save dialog, recording the Blobs it is offered. */
  function stubDownloads() {
    const offered: Blob[] = []
    const anchor = { href: '', download: '', click: vi.fn() }
    vi.stubGlobal('window', {})
    vi.stubGlobal('document', { createElement: () => anchor })
    vi.spyOn(URL, 'createObjectURL').mockImplementation((blob) => {
      offered.push(blob as Blob)
      return 'blob:download'
    })
    vi.spyOn(URL, 'revokeObjectURL').mockImplementation(() => {})
    return { offered, anchor }
  }

  it('offers the whole file once the stream ends', async () => {
    const { offered, anchor } = stubDownloads()
    const sink = await chooseSink('a.bin')
    expect(sink?.kind).toBe('download')
    await sink!.consume(streamOf([1, 2, 3]))
    expect(offered).toHaveLength(1)
    expect(new Uint8Array(await offered[0]!.arrayBuffer())).toEqual(
      new Uint8Array([1, 2, 3]),
    )
    expect(anchor.download).toBe('a.bin')
    expect(anchor.click).toHaveBeenCalledOnce()
  })

  it('offers nothing when the stream fails', async () => {
    const { offered, anchor } = stubDownloads()
    const sink = await chooseSink('a.bin')
    await expect(sink!.consume(failingAfterOneChunk())).rejects.toThrow(
      'authentication failed',
    )
    expect(offered).toHaveLength(0)
    expect(anchor.click).not.toHaveBeenCalled()
  })
})

describe('stream sink', () => {
  /**
   * A service worker that opens each download it is sent at once, holding
   * the download's worker lock when it is told to, as sw.ts does.
   */
  class FakeWorker extends EventTarget {
    opened: string[] = []
    port?: MessagePort
    state: ServiceWorkerState
    locking: boolean
    lock?: string
    /** Stops at once after it says it is ready. */
    stopsWhenReady = false
    constructor(state: ServiceWorkerState, locking = false) {
      super()
      this.state = state
      this.locking = locking
    }
    postMessage(data: unknown, transfer: MessagePort[] = []) {
      const { id, name } = (data ?? {}) as { id?: string; name?: string }
      if (!name) return
      this.opened.push(name)
      this.port = transfer[0]
      if (this.locking) {
        this.lock = `vault-share/worker/${id}`
        held.push(this.lock)
        this.port!.postMessage('locked')
      }
      this.port!.postMessage('ready')
      if (this.stopsWhenReady) this.stop()
    }
    become(state: ServiceWorkerState) {
      this.state = state
      this.dispatchEvent(new Event('statechange'))
    }
    /** Stops, which frees the lock it held. */
    stop() {
      held = held.filter((name) => name !== this.lock)
      waiting.get(this.lock!)?.()
    }
  }

  /** Names of the locks held in this browser. */
  let held: string[] = []
  /** Requests for held locks, by name. */
  const waiting = new Map<string, () => unknown>()

  /** A browser without a save dialog whose /dl/ registrations come in turn. */
  function stubBrowser(...registrations: object[]) {
    held = []
    const register = vi.fn(async () => registrations.shift()!)
    vi.stubGlobal('window', {})
    vi.stubGlobal('document', {
      createElement: () => ({ remove() {} }),
      body: { append() {} },
    })
    vi.stubGlobal('navigator', {
      serviceWorker: { register },
      locks: {
        request: (name: string, granted: () => unknown) =>
          held.includes(name) ? waiting.set(name, granted) : granted(),
        query: async () => ({ held: held.map((name) => ({ name })) }),
      },
    })
    return register
  }

  function registration(worker: FakeWorker, older?: FakeWorker) {
    return {
      update: async () => {},
      active: older ?? worker,
      waiting: older ? worker : null,
      installing: null,
    }
  }

  it('takes the Blob in a browser without Web Locks', async () => {
    const register = stubBrowser(registration(new FakeWorker('activated')))
    vi.stubGlobal('navigator', { serviceWorker: { register } })
    vi.stubGlobal('document', { createElement: () => ({}) })
    const sink = await chooseSink('a.bin')
    expect(sink?.kind).toBe('download')
    expect(register).not.toHaveBeenCalled()
  })

  it('says when the download waits for one in progress to finish', async () => {
    const newer = new FakeWorker('installed')
    stubBrowser(registration(newer, new FakeWorker('activated')))
    const onWait = vi.fn()
    const chosen = chooseSink('a.bin', onWait)
    await vi.waitFor(() => expect(onWait).toHaveBeenCalled())
    newer.become('activated')
    expect((await chosen)?.kind).toBe('stream')
    expect(newer.opened).toEqual(['a.bin'])
  })

  it('fails the download when its worker is replaced', async () => {
    const worker = new FakeWorker('activated')
    stubBrowser(registration(worker))
    const sink = await chooseSink('a.bin')
    const consumed = sink!.consume(streamOf([1, 2, 3]))
    worker.become('redundant')
    await expect(consumed).rejects.toThrow(TypeError)
  })

  it('fails the download when its worker stops', async () => {
    const worker = new FakeWorker('activated', true)
    stubBrowser(registration(worker))
    const sink = await chooseSink('a.bin')
    const consumed = sink!.consume(streamOf([1, 2, 3]))
    worker.stop()
    await expect(consumed).rejects.toThrow(TypeError)
  })

  it('fails the download when its worker stops as soon as it is ready', async () => {
    const worker = new FakeWorker('activated', true)
    worker.stopsWhenReady = true
    stubBrowser(registration(worker))
    const sink = await chooseSink('a.bin')
    await expect(sink!.consume(streamOf([1, 2, 3]))).rejects.toThrow(TypeError)
  })

  it('looks up the worker afresh for each download', async () => {
    const first = new FakeWorker('activated')
    const second = new FakeWorker('activated')
    stubBrowser(registration(first), registration(second))
    await chooseSink('a.bin')
    first.become('redundant')
    await chooseSink('b.bin')
    expect(first.opened).toEqual(['a.bin'])
    expect(second.opened).toEqual(['b.bin'])
  })

  it('leaves the frame of a finished download in the page', async () => {
    const worker = new FakeWorker('activated')
    stubBrowser(registration(worker))
    const frame = { remove: vi.fn() }
    vi.stubGlobal('document', {
      createElement: () => frame,
      body: { append() {} },
    })
    const sink = await chooseSink('a.bin')
    const consumed = sink!.consume(streamOf([1, 2, 3]))
    worker.port!.postMessage('closed')
    await consumed
    expect(frame.remove).not.toHaveBeenCalled()
  })

  it('asks for a newer worker only while no other download runs', async () => {
    const worker = new FakeWorker('activated')
    const update = vi.fn(async () => {})
    stubBrowser(
      { ...registration(worker), update },
      { ...registration(worker), update },
    )
    held = ['vault-share/download/other']
    await chooseSink('a.bin')
    expect(update).not.toHaveBeenCalled()
    held = []
    await chooseSink('b.bin')
    expect(update).toHaveBeenCalledOnce()
  })
})

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { decryptStream, deriveKeys, encryptStream } from '../crypto/index.ts'
import { collect, randomBytes, streamOf } from '../crypto/testutil.ts'
import { ApiError } from '../http.ts'
import {
  canStreamUploads,
  confirmDownload,
  createFile,
  deleteFile,
  downloadContent,
  serverInfo,
  getMeta,
  streamContent,
} from './api.ts'

function respond(status: number, body: unknown) {
  return new Response(body === undefined ? null : JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  })
}

afterEach(() => vi.unstubAllGlobals())

describe('api client', () => {
  it('posts JSON and returns the parsed body', async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      respond(201, {
        id: 'x',
        owner_token: 't',
        upload_url: '/u',
        expires_at: 1,
      }),
    )
    vi.stubGlobal('fetch', fetchMock)
    const created = await createFile({
      size: 38,
      meta: 'm',
      auth_key: 'a',
      expires_in: 3600,
      max_downloads: 1,
    })
    expect(created.id).toBe('x')
    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit]
    expect(url).toBe('/api/v1/files')
    expect(init.method).toBe('POST')
    expect(JSON.parse(init.body as string)).toMatchObject({
      size: 38,
      max_downloads: 1,
    })
  })

  it('turns the error envelope into an ApiError', async () => {
    vi.stubGlobal(
      'fetch',
      vi
        .fn()
        .mockResolvedValue(
          respond(404, { error: { code: 'not_found', message: 'not found' } }),
        ),
    )
    await expect(getMeta('x')).rejects.toMatchObject({
      status: 404,
      code: 'not_found',
    })
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(new Response('<html>', { status: 502 })),
    )
    await expect(getMeta('x')).rejects.toMatchObject({
      status: 502,
      code: 'unknown',
    })
    vi.stubGlobal('fetch', vi.fn().mockRejectedValue(new TypeError('offline')))
    await expect(getMeta('x')).rejects.toBeInstanceOf(ApiError)
  })

  it('sends the owner token only as a bearer header', async () => {
    const fetchMock = vi.fn().mockResolvedValue(respond(204, undefined))
    vi.stubGlobal('fetch', fetchMock)
    await deleteFile('x', 'owner')
    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit]
    expect(url).toBe('/api/v1/files/x')
    expect((init.headers as Record<string, string>)['Authorization']).toBe(
      'Bearer owner',
    )
    expect(init.body).toBeUndefined()
  })

  it('confirms a download with its token on the content', async () => {
    const fetchMock = vi.fn().mockResolvedValue(respond(204, undefined))
    vi.stubGlobal('fetch', fetchMock)
    await confirmDownload('x', 'tok')
    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit]
    expect(url).toBe('/api/v1/files/x/content?token=tok')
    expect(init.method).toBe('DELETE')
    // Delivered even when the page closes right after the download.
    expect(init.keepalive).toBe(true)
  })

  it('returns the content body as a stream', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(new Response(new Uint8Array([1, 2, 3]))),
    )
    const body = await downloadContent('x', 'tok')
    expect(await collect(body)).toEqual(new Uint8Array([1, 2, 3]))
  })
})

/** A body that delivers bytes up to at and then fails as a dropped connection does. */
function cutBody(bytes: Uint8Array, at: number) {
  let sent = false
  return new ReadableStream<Uint8Array>({
    pull(controller) {
      if (sent) controller.error(new TypeError('network error'))
      else controller.enqueue(bytes.slice(0, at))
      sent = true
    },
  })
}

async function encrypted(size: number) {
  const keys = await deriveKeys(randomBytes(16))
  const plaintext = randomBytes(size)
  const ciphertext = await collect(
    encryptStream(streamOf(plaintext), keys.fileKey),
  )
  return { keys, plaintext, ciphertext }
}

/** Settles promise, firing each timer it waits on at once. */
async function withoutWaiting<T>(promise: Promise<T>): Promise<T> {
  let settled = false
  const settle = () => {
    settled = true
  }
  promise.then(settle, settle)
  while (!settled) await vi.advanceTimersByTimeAsync(1000)
  return promise
}

describe('serverInfo', () => {
  it('reads what the server takes with a session and without one', async () => {
    const info = {
      max_file_bytes: 5_000,
      uploads: 'accounts',
      signup: 'closed',
    }
    for (const answer of [
      respond(200, {
        username: 'alice',
        device_key: 'k',
        totp: false,
        ...info,
      }),
      respond(401, {
        error: { code: 'unauthenticated', message: '' },
        ...info,
      }),
    ]) {
      vi.stubGlobal('fetch', vi.fn().mockResolvedValue(answer))
      expect(await serverInfo()).toEqual({
        maxFileBytes: 5_000,
        accountUploads: true,
        signupClosed: true,
      })
    }
  })

  it('fails on an answer without it', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(respond(429, {})))
    await expect(serverInfo()).rejects.toThrow()
  })
})

describe('downloadContent after a network error', () => {
  beforeEach(() => void vi.useFakeTimers({ toFake: ['setTimeout'] }))
  afterEach(() => void vi.useRealTimers())

  it('asks for the rest, and the joined stream decrypts', async () => {
    const { keys, plaintext, ciphertext } = await encrypted(200_000)
    const half = Math.floor(ciphertext.length / 2)
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(new Response(cutBody(ciphertext, half)))
      .mockResolvedValueOnce(
        new Response(ciphertext.slice(half), { status: 206 }),
      )
    vi.stubGlobal('fetch', fetchMock)
    const body = await downloadContent('x', 'tok')
    expect(
      await withoutWaiting(collect(decryptStream(body, keys.fileKey))),
    ).toEqual(plaintext)
    expect(fetchMock).toHaveBeenCalledTimes(2)
    const [url, init] = fetchMock.mock.calls[1] as [string, RequestInit]
    expect(url).toBe('/api/v1/files/x/content?token=tok')
    expect(init.headers).toEqual({ Range: `bytes=${half}-` })
  })

  it('resumes after every drop until every byte has arrived', async () => {
    const bytes = randomBytes(1000)
    const cuts = [0, 300, 500, 900]
    const fetchMock = vi.fn()
    for (const [i, from] of cuts.entries()) {
      const rest = bytes.slice(from)
      const to = cuts[i + 1]
      fetchMock.mockResolvedValueOnce(
        new Response(to === undefined ? rest : cutBody(rest, to - from), {
          status: from === 0 ? 200 : 206,
        }),
      )
    }
    vi.stubGlobal('fetch', fetchMock)
    const body = await downloadContent('x', 'tok')
    expect(await withoutWaiting(collect(body))).toEqual(bytes)
    expect(fetchMock).toHaveBeenCalledTimes(4)
    expect(
      fetchMock.mock.calls
        .slice(1)
        .map(([, init]) => (init as RequestInit).headers),
    ).toEqual(cuts.slice(1).map((from) => ({ Range: `bytes=${from}-` })))
  })

  it('waits longer after each failure that brought no byte', async () => {
    const fetchMock = vi
      .fn()
      .mockRejectedValueOnce(new TypeError('network error'))
      .mockRejectedValueOnce(new TypeError('network error'))
      .mockResolvedValueOnce(
        respond(503, { error: { code: 'unavailable', message: '' } }),
      )
      .mockResolvedValueOnce(new Response(new Uint8Array([1, 2, 3])))
    vi.stubGlobal('fetch', fetchMock)
    const onWaiting = vi.fn()
    const body = downloadContent('x', 'tok', onWaiting)
    for (const wait of [1000, 2000, 4000]) {
      const calls = fetchMock.mock.calls.length
      await vi.advanceTimersByTimeAsync(wait - 1)
      expect(fetchMock).toHaveBeenCalledTimes(calls)
      await vi.advanceTimersByTimeAsync(1)
      expect(fetchMock).toHaveBeenCalledTimes(calls + 1)
    }
    // The last refusal was the server's own.
    expect(onWaiting.mock.calls.slice(0, 3)).toEqual([
      ['connection'],
      ['connection'],
      ['server'],
    ])
    expect(await collect(await body)).toEqual(new Uint8Array([1, 2, 3]))
  })

  // A 200 holds the file from its start. Joined to the part that arrived, it
  // would fail the check and be called damaged.
  it('takes no answer from the start for the rest', async () => {
    const bytes = randomBytes(1000)
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(new Response(cutBody(bytes, 400)))
      .mockResolvedValueOnce(new Response(bytes))
    vi.stubGlobal('fetch', fetchMock)
    const reader = (await downloadContent('x', 'tok')).getReader()
    expect((await reader.read()).value).toEqual(bytes.slice(0, 400))
    await expect(withoutWaiting(reader.read())).rejects.toMatchObject({
      status: 200,
    })
    expect(fetchMock).toHaveBeenCalledTimes(2)
  })

  it('stops at once on an answer that cannot change', async () => {
    const bytes = randomBytes(1000)
    for (const status of [404, 416]) {
      const fetchMock = vi
        .fn()
        .mockResolvedValueOnce(new Response(cutBody(bytes, 400)))
        .mockResolvedValueOnce(
          new Response(cutBody(bytes.slice(400), 300), { status: 206 }),
        )
        .mockResolvedValueOnce(
          respond(status, { error: { code: 'refused', message: '' } }),
        )
      vi.stubGlobal('fetch', fetchMock)
      const body = await downloadContent('x', 'tok')
      await expect(withoutWaiting(collect(body))).rejects.toMatchObject({
        status,
      })
      expect(fetchMock).toHaveBeenCalledTimes(3)
    }
  })
})

describe('a download whose connection drops', () => {
  beforeEach(
    () => void vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] }),
  )
  afterEach(() => void vi.useRealTimers())

  it('waits from the failure on', async () => {
    const bytes = randomBytes(1000)
    vi.stubGlobal(
      'fetch',
      vi
        .fn()
        .mockResolvedValueOnce(new Response(cutBody(bytes, 400)))
        .mockResolvedValueOnce(new Response(bytes.slice(400), { status: 206 })),
    )
    const onWaiting = vi.fn()
    const body = await downloadContent('x', 'tok', onWaiting)
    const reader = body.getReader()
    await reader.read()
    const rest = reader.read()
    await vi.advanceTimersByTimeAsync(0)
    expect(onWaiting.mock.calls).toEqual([[null], ['connection']])
    await vi.advanceTimersByTimeAsync(1000)
    expect((await rest).value).toEqual(bytes.slice(400))
    expect(onWaiting).toHaveBeenLastCalledWith(null)
  })

  // No error reaches the page when a phone leaves its network: the bytes
  // only stop. The server ends such a transfer after a minute (D014).
  it('waits after 5 silent seconds and asks again after a minute', async () => {
    const bytes = randomBytes(1000)
    const signals: (AbortSignal | null | undefined)[] = []
    let sent = false
    const silent = new ReadableStream<Uint8Array>({
      pull(controller) {
        if (sent) return new Promise(() => {})
        sent = true
        controller.enqueue(bytes.slice(0, 400))
      },
    })
    const answers = [
      new Response(silent),
      new Response(bytes.slice(400), { status: 206 }),
    ]
    vi.stubGlobal(
      'fetch',
      vi.fn(async (_url: string, init: RequestInit) => {
        signals.push(init.signal)
        return answers.shift()
      }),
    )
    const onWaiting = vi.fn()
    const body = await downloadContent('x', 'tok', onWaiting)
    const reader = body.getReader()
    await reader.read()
    const rest = reader.read()
    await vi.advanceTimersByTimeAsync(4999)
    expect(onWaiting).not.toHaveBeenCalledWith('connection')
    await vi.advanceTimersByTimeAsync(1)
    expect(onWaiting).toHaveBeenLastCalledWith('connection')
    await vi.advanceTimersByTimeAsync(54_999)
    expect(fetch).toHaveBeenCalledTimes(1)
    await vi.advanceTimersByTimeAsync(1001)
    expect(signals[0]?.aborted).toBe(true)
    expect((await rest).value).toEqual(bytes.slice(400))
    expect(vi.mocked(fetch).mock.calls[1]![1]!.headers).toEqual({
      Range: 'bytes=400-',
    })
  })
})

describe('canStreamUploads', () => {
  // Node's fetch, like WebKit's, reads duplex and keeps the stream.
  it('needs navigator.userAgentData, which only Chromium has', () => {
    vi.stubGlobal('location', { href: 'https://share.example/' })
    vi.stubGlobal('navigator', {})
    expect(canStreamUploads()).toBe(false)
    vi.stubGlobal('navigator', { userAgentData: {} })
    expect(canStreamUploads()).toBe(true)
  })
})

describe('streamContent', () => {
  it('sends the stream with the owner token and counts what the request takes', async () => {
    const bytes = randomBytes(200_000)
    let sent = new Uint8Array()
    const fetchMock = vi.fn(async (_url: string, init: RequestInit) => {
      sent = await collect(init.body as ReadableStream<Uint8Array>)
      return new Response(null, { status: 204 })
    })
    vi.stubGlobal('fetch', fetchMock)
    const fractions: number[] = []
    const streamed = await streamContent(
      'x',
      streamOf(bytes, 65_536),
      bytes.length,
      'owner',
      (fraction) => fractions.push(fraction),
    )
    expect(streamed).toBe(true)
    expect(sent).toEqual(bytes)
    expect(fractions).toHaveLength(4)
    expect(fractions.at(-1)).toBe(1)
    const [url, init] = fetchMock.mock.calls[0]!
    expect(url).toBe('/api/v1/files/x/content')
    expect(init).toMatchObject({
      method: 'PUT',
      headers: { Authorization: 'Bearer owner' },
      duplex: 'half',
    })
  })

  it('resolves to false when refused before taking a byte', async () => {
    // The refusal comes a task later, time for a stream that reads ahead.
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => {
        await new Promise((resolve) => setTimeout(resolve, 0))
        throw new TypeError('h2')
      }),
    )
    const fractions: number[] = []
    const streamed = await streamContent(
      'x',
      streamOf(randomBytes(1000)),
      1000,
      'owner',
      (fraction) => fractions.push(fraction),
    )
    expect(streamed).toBe(false)
    expect(fractions).toEqual([])
  })

  // The server may hold part of the content by then: no silent second try.
  it('fails as a network error once the request has taken bytes', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (_url: string, init: RequestInit) => {
        await (init.body as ReadableStream<Uint8Array>).getReader().read()
        throw new TypeError('network error')
      }),
    )
    await expect(
      streamContent('x', streamOf(randomBytes(1000)), 1000, 'owner', () => {}),
    ).rejects.toMatchObject({ status: 0, code: 'network' })
  })

  it('turns a refusal into an ApiError', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (_url: string, init: RequestInit) => {
        await collect(init.body as ReadableStream<Uint8Array>)
        return respond(400, {
          error: { code: 'invalid_request', message: 'size' },
        })
      }),
    )
    await expect(
      streamContent('x', streamOf(randomBytes(1000)), 1000, 'owner', () => {}),
    ).rejects.toMatchObject({ status: 400, code: 'invalid_request' })
  })
})

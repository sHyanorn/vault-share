import { afterEach, describe, expect, it, vi } from 'vitest'
import { decryptStream, deriveKeys, encryptStream } from '../crypto/index.ts'
import { collect, randomBytes, streamOf } from '../crypto/testutil.ts'
import { ApiError } from '../http.ts'
import {
  canStreamUploads,
  createFile,
  deleteFile,
  downloadContent,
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

describe('downloadContent after a network error', () => {
  it('asks once for the rest, and the joined stream decrypts', async () => {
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
    expect(await collect(decryptStream(body, keys.fileKey))).toEqual(plaintext)
    expect(fetchMock).toHaveBeenCalledTimes(2)
    const [url, init] = fetchMock.mock.calls[1] as [string, RequestInit]
    expect(url).toBe('/api/v1/files/x/content?token=tok')
    expect(init.headers).toEqual({ Range: `bytes=${half}-` })
  })

  it('sends the request once more when it fails before an answer', async () => {
    const fetchMock = vi
      .fn()
      .mockRejectedValueOnce(new TypeError('network error'))
      .mockResolvedValueOnce(new Response(new Uint8Array([1, 2, 3])))
    vi.stubGlobal('fetch', fetchMock)
    const body = await downloadContent('x', 'tok')
    expect(await collect(body)).toEqual(new Uint8Array([1, 2, 3]))
    expect(fetchMock).toHaveBeenCalledTimes(2)
  })

  it('gives up after a second network error or a refusal', async () => {
    const bytes = randomBytes(1000)
    vi.stubGlobal(
      'fetch',
      vi
        .fn()
        .mockResolvedValueOnce(new Response(cutBody(bytes, 400)))
        .mockResolvedValueOnce(
          new Response(cutBody(bytes.slice(400), 300), { status: 206 }),
        ),
    )
    await expect(
      collect(await downloadContent('x', 'tok')),
    ).rejects.toBeInstanceOf(TypeError)
    expect(fetch).toHaveBeenCalledTimes(2)
    vi.stubGlobal(
      'fetch',
      vi
        .fn()
        .mockResolvedValueOnce(new Response(cutBody(bytes, 400)))
        .mockResolvedValueOnce(
          respond(404, { error: { code: 'not_found', message: 'not found' } }),
        ),
    )
    await expect(
      collect(await downloadContent('x', 'tok')),
    ).rejects.toMatchObject({ status: 404 })
    expect(fetch).toHaveBeenCalledTimes(2)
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

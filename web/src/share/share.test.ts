import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import {
  decryptMetadata,
  decryptStream,
  deriveKeys,
  encryptMetadata,
  encryptStream,
  encryptedSize,
  exportAuthKey,
  fromBase64Url,
  signChallenge,
  toBase64Url,
  unwrapSecret,
} from '../crypto/index.ts'
import { collect, randomBytes, streamOf } from '../crypto/testutil.ts'
import { ApiError } from '../http.ts'
import * as api from './api.ts'
import { fakeLocks, fakeStorage } from './kept.testutil.ts'
import { parseLocation } from './link.ts'
import type { Sink } from './save.ts'
import {
  UnreadableFileError,
  canStartOver,
  downloadShare,
  openShare,
  uploadFile,
  type Progress,
} from './share.ts'

vi.mock('./api.ts', async (importOriginal) => ({
  ...(await importOriginal<typeof import('./api.ts')>()),
  createFile: vi.fn(),
  canStreamUploads: vi.fn(),
  streamContent: vi.fn(),
  uploadContent: vi.fn(),
  getMeta: vi.fn(),
  requestDownload: vi.fn(),
  downloadContent: vi.fn(),
  confirmDownload: vi.fn(),
  deleteFile: vi.fn(),
}))

afterEach(() => {
  vi.clearAllMocks()
  vi.unstubAllGlobals()
})

const encoder = new TextEncoder()

describe('uploadFile', () => {
  it('sends only ciphertext and verifiers, and builds the link from the fragment', async () => {
    const plaintext = randomBytes(70_000)
    const file = new File([plaintext], 'notes.txt', { type: 'text/plain' })
    vi.mocked(api.createFile).mockResolvedValue({
      id: 'AAAAAAAAAAAAAAAAAAAAAA',
      owner_token: 'owner',
      upload_url: '/x',
      expires_at: 1_800_000_000,
    })
    vi.mocked(api.uploadContent).mockResolvedValue()
    vi.stubGlobal('window', { location: { origin: 'https://share.example' } })

    const phases: string[] = []
    const share = await uploadFile(
      file,
      { expiresIn: 3600, maxDownloads: 2 },
      (p) => phases.push(p.phase),
    )

    const request = vi.mocked(api.createFile).mock.calls[0]![0]
    expect(request.size).toBe(encryptedSize(plaintext.length))
    expect(request.expires_in).toBe(3600)
    expect(request.max_downloads).toBe(2)
    expect(fromBase64Url(request.auth_key)).toHaveLength(32)
    expect(JSON.stringify(request)).not.toContain('notes.txt')
    // The metadata travels sealed: its bytes do not hold the name.
    const sentMeta = fromBase64Url(request.meta)
    expect(new TextDecoder().decode(sentMeta)).not.toContain('notes.txt')

    const [id, blob, ownerToken] = vi.mocked(api.uploadContent).mock.calls[0]!
    expect(id).toBe('AAAAAAAAAAAAAAAAAAAAAA')
    expect(ownerToken).toBe('owner')
    expect(blob.size).toBe(encryptedSize(plaintext.length))
    expect(phases).toContain('encrypting')

    const location = parseLocation(
      new URL(share.link).pathname,
      new URL(share.link).hash,
    )
    expect(location?.id).toBe('AAAAAAAAAAAAAAAAAAAAAA')
    // The secret in the link decrypts what was uploaded.
    const keys = await deriveKeys(location!.secret!)
    expect((await decryptMetadata(keys.metaKey, sentMeta)).name).toBe(
      'notes.txt',
    )
    const ciphertext = new Uint8Array(await blob.arrayBuffer())
    expect(
      await collect(decryptStream(streamOf(ciphertext), keys.fileKey)),
    ).toEqual(plaintext)
    expect(toBase64Url(await exportAuthKey(keys.authKey))).toBe(
      request.auth_key,
    )
  })
})

describe('uploadFile where fetch streams a request body', () => {
  async function upload(
    plaintext: Uint8Array<ArrayBuffer>,
    onProgress: (progress: Progress) => void = () => {},
  ) {
    vi.mocked(api.createFile).mockResolvedValue({
      id: 'AAAAAAAAAAAAAAAAAAAAAA',
      owner_token: 'owner',
      upload_url: '/x',
      expires_at: 1_800_000_000,
    })
    vi.mocked(api.canStreamUploads).mockReturnValueOnce(true)
    vi.stubGlobal('window', { location: { origin: 'https://share.example' } })
    const share = await uploadFile(
      new File([plaintext], 'notes.txt'),
      { expiresIn: 3600, maxDownloads: 1 },
      onProgress,
    )
    const url = new URL(share.link)
    return deriveKeys(parseLocation(url.pathname, url.hash)!.secret!)
  }

  it('streams the ciphertext and builds no Blob', async () => {
    const plaintext = randomBytes(200_000)
    let sent = new Uint8Array()
    vi.mocked(api.streamContent).mockImplementationOnce(
      async (id, body, size) => {
        expect(id).toBe('AAAAAAAAAAAAAAAAAAAAAA')
        expect(size).toBe(encryptedSize(plaintext.length))
        sent = await collect(body)
        return true
      },
    )
    const keys = await upload(plaintext)
    expect(api.uploadContent).not.toHaveBeenCalled()
    expect(sent).toHaveLength(encryptedSize(plaintext.length))
    expect(await collect(decryptStream(streamOf(sent), keys.fileKey))).toEqual(
      plaintext,
    )
  })

  it('sends a Blob when the stream is refused before its first byte', async () => {
    const plaintext = randomBytes(200_000)
    vi.mocked(api.streamContent).mockResolvedValueOnce(false)
    const actual = await vi.importActual<typeof import('./api.ts')>('./api.ts')
    vi.mocked(api.uploadContent).mockImplementationOnce(actual.uploadContent)
    let sent = new Blob()
    // An XMLHttpRequest whose upload completes at once.
    vi.stubGlobal(
      'XMLHttpRequest',
      class {
        status = 0
        upload: { onprogress?: (event: Partial<ProgressEvent>) => void } = {}
        onload?: () => void
        open() {}
        setRequestHeader() {}
        send(body: Blob) {
          sent = body
          this.upload.onprogress?.({
            lengthComputable: true,
            loaded: body.size,
            total: body.size,
          })
          this.status = 204
          this.onload?.()
        }
      },
    )
    const progress: Progress[] = []
    const keys = await upload(plaintext, (p) => progress.push(p))
    expect(progress.at(-1)).toEqual({ phase: 'uploading', fraction: 1 })
    const ciphertext = new Uint8Array(await sent.arrayBuffer())
    expect(
      await collect(decryptStream(streamOf(ciphertext), keys.fileKey)),
    ).toEqual(plaintext)
  })
})

// A dropped folder, or a file moved or deleted since it was chosen.
describe('uploadFile with a file that cannot be read', () => {
  const unreadable = {
    name: 'photos',
    type: '',
    size: 4096,
    stream: () =>
      new ReadableStream<Uint8Array>({
        pull(controller) {
          controller.error(new DOMException('gone', 'NotFoundError'))
        },
      }),
  }

  beforeEach(() => {
    vi.mocked(api.createFile).mockResolvedValue({
      id: 'AAAAAAAAAAAAAAAAAAAAAA',
      owner_token: 'owner',
      upload_url: '/x',
      expires_at: 1_800_000_000,
    })
  })

  const upload = () =>
    uploadFile(unreadable, { expiresIn: 3600, maxDownloads: 1 }, () => {})

  it('says so when fetch streams it, and sends nothing else', async () => {
    const { streamContent } =
      await vi.importActual<typeof import('./api.ts')>('./api.ts')
    vi.mocked(api.canStreamUploads).mockReturnValueOnce(true)
    vi.mocked(api.streamContent).mockImplementationOnce(streamContent)
    // Like a browser's fetch, which fails when the body does.
    vi.stubGlobal(
      'fetch',
      vi.fn(async (_url: string, init: RequestInit) => {
        await collect(init.body as ReadableStream<Uint8Array>).catch(() => {
          throw new TypeError('Failed to fetch')
        })
      }),
    )
    await expect(upload()).rejects.toBeInstanceOf(UnreadableFileError)
    expect(api.uploadContent).not.toHaveBeenCalled()
  })

  it('says so when a Blob is made of it', async () => {
    await expect(upload()).rejects.toBeInstanceOf(UnreadableFileError)
    expect(api.uploadContent).not.toHaveBeenCalled()
  })
})

async function sharedFile() {
  const secret = randomBytes(16)
  const keys = await deriveKeys(secret)
  const plaintext = encoder.encode('hello vault')
  const ciphertext = await collect(
    encryptStream(streamOf(plaintext), keys.fileKey),
  )
  const meta = await encryptMetadata(keys.metaKey, {
    name: 'hello.txt',
    type: 'text/plain',
    size: plaintext.length,
  })
  const challenge = randomBytes(32)
  vi.mocked(api.getMeta).mockResolvedValue({
    meta: toBase64Url(meta),
    size: ciphertext.length,
    downloads_left: 2,
    expires_at: 1_800_000_000,
    challenge: toBase64Url(challenge),
  })
  return { secret, keys, plaintext, ciphertext, challenge }
}

function memorySink() {
  const chunks: Uint8Array[] = []
  const sink: Sink & { discarded: boolean } = {
    kind: 'download',
    discarded: false,
    async consume(stream) {
      for await (const chunk of stream) chunks.push(chunk)
    },
    async discard() {
      sink.discarded = true
    },
  }
  return { sink, chunks }
}

describe('downloadShare', () => {
  it('signs the challenge, spends one download and decrypts the stream', async () => {
    const { secret, keys, plaintext, ciphertext, challenge } =
      await sharedFile()
    vi.mocked(api.requestDownload).mockResolvedValue({
      token: 'tok',
      downloads_left: 1,
    })
    vi.mocked(api.downloadContent).mockResolvedValue(streamOf(ciphertext, 7))
    vi.mocked(api.confirmDownload).mockResolvedValue()

    const info = await openShare('AAAAAAAAAAAAAAAAAAAAAA', secret)
    expect(info.name).toBe('hello.txt')
    expect(info.ciphertextSize).toBe(ciphertext.length)

    const { sink, chunks } = memorySink()
    const granted: number[] = []
    let last = 0
    await downloadShare(
      info,
      sink,
      (p) => (last = p.fraction),
      (left) => granted.push(left),
    )
    expect(granted).toEqual([1])
    expect(last).toBe(1)
    expect(new Uint8Array(chunks.flatMap((c) => [...c]))).toEqual(plaintext)
    // The whole file decrypted, so the server may spend the token (D014).
    expect(api.confirmDownload).toHaveBeenCalledExactlyOnceWith(info.id, 'tok')
    // The issued challenge goes back, signed with the link's auth key.
    const [, sent, signature] = vi.mocked(api.requestDownload).mock.calls[0]!
    expect(sent).toBe(toBase64Url(challenge))
    expect(signature).toBe(
      toBase64Url(await signChallenge(keys.authKey, challenge)),
    )
  })

  it('reports a wait until the next bytes arrive', async () => {
    const { secret, ciphertext } = await sharedFile()
    vi.mocked(api.requestDownload).mockResolvedValue({
      token: 'tok',
      downloads_left: 0,
    })
    // The connection drops while the first bytes wait for the sink.
    vi.mocked(api.downloadContent).mockImplementation(
      async (_id, _token, onWaiting) => {
        const chunks = [ciphertext.slice(0, 20), ciphertext.slice(20)]
        return new ReadableStream({
          async pull(controller) {
            if (chunks.length === 1) {
              onWaiting?.('server')
              await new Promise((resolve) => setTimeout(resolve, 20))
              onWaiting?.(null)
            }
            const chunk = chunks.shift()
            if (chunk) controller.enqueue(chunk)
            else controller.close()
          },
        })
      },
    )
    const info = await openShare('AAAAAAAAAAAAAAAAAAAAAA', secret)
    const { sink } = memorySink()
    const seen: Progress[] = []
    await downloadShare(info, sink, (p) => seen.push(p))
    expect(seen.at(-2)).toEqual({
      phase: 'waiting',
      fraction: 20 / ciphertext.length,
      waitsFor: 'server',
    })
    expect(seen.at(-1)).toEqual({ phase: 'decrypting', fraction: 1 })
  })

  it('discards the sink when no download was granted', async () => {
    const { secret } = await sharedFile()
    vi.mocked(api.requestDownload).mockRejectedValue(
      new ApiError(404, 'not_found'),
    )
    const info = await openShare('AAAAAAAAAAAAAAAAAAAAAA', secret)
    const { sink, chunks } = memorySink()
    await expect(downloadShare(info, sink, () => {})).rejects.toMatchObject({
      status: 404,
    })
    expect(sink.discarded).toBe(true)
    expect(chunks).toHaveLength(0)
  })

  // Whether a partial file is handed over is up to the sink (save.test.ts).
  it('fails on tampered ciphertext', async () => {
    const { secret, ciphertext } = await sharedFile()
    const bad = new Uint8Array(ciphertext)
    bad[bad.length - 1] ^= 1
    vi.mocked(api.requestDownload).mockResolvedValue({
      token: 'tok',
      downloads_left: 0,
    })
    vi.mocked(api.downloadContent).mockResolvedValue(streamOf(bad))
    const info = await openShare('AAAAAAAAAAAAAAAAAAAAAA', secret)
    const { sink } = memorySink()
    await expect(downloadShare(info, sink, () => {})).rejects.toThrow(
      'authentication failed',
    )
    expect(api.confirmDownload).not.toHaveBeenCalled()
  })

  // The token then expires as an unconfirmed one does (D014).
  it('succeeds when the confirmation fails', async () => {
    const { secret, plaintext, ciphertext } = await sharedFile()
    vi.mocked(api.requestDownload).mockResolvedValue({
      token: 'tok',
      downloads_left: 0,
    })
    vi.mocked(api.downloadContent).mockResolvedValue(streamOf(ciphertext))
    vi.mocked(api.confirmDownload).mockRejectedValue(new ApiError(0, 'network'))
    const info = await openShare('AAAAAAAAAAAAAAAAAAAAAA', secret)
    const { sink, chunks } = memorySink()
    await downloadShare(info, sink, () => {})
    expect(new Uint8Array(chunks.flatMap((c) => [...c]))).toEqual(plaintext)
  })
})

describe('a download that did not finish', () => {
  const id = 'AAAAAAAAAAAAAAAAAAAAAA'

  beforeEach(() => {
    vi.stubGlobal('localStorage', fakeStorage())
    vi.stubGlobal('navigator', { locks: fakeLocks() })
    vi.mocked(api.requestDownload).mockResolvedValue({
      token: 'tok',
      downloads_left: 0,
    })
    vi.mocked(api.confirmDownload).mockResolvedValue()
  })

  /** Opens the link and fails to download it with error. */
  async function failWith(
    secret: Uint8Array<ArrayBuffer>,
    ciphertext: Uint8Array<ArrayBuffer>,
    error: unknown,
  ) {
    vi.mocked(api.downloadContent).mockResolvedValueOnce(streamOf(ciphertext))
    const info = await openShare(id, secret)
    const { sink } = memorySink()
    sink.consume = () => Promise.reject(error)
    await expect(downloadShare(info, sink, () => {})).rejects.toBe(error)
  }

  it('starts over in a new tab with its token, and is then forgotten', async () => {
    const { secret, plaintext, ciphertext } = await sharedFile()
    await failWith(
      secret,
      ciphertext,
      new DOMException('cancelled', 'AbortError'),
    )
    expect(canStartOver(id)).toBe(true)

    // The link is used up, so the server says nothing more about it.
    vi.mocked(api.getMeta).mockRejectedValue(new ApiError(404, 'not_found'))
    vi.mocked(api.requestDownload).mockClear()
    vi.mocked(api.downloadContent).mockResolvedValueOnce(streamOf(ciphertext))
    const info = await openShare(id, secret)
    expect(info).toMatchObject({ name: 'hello.txt', downloadsLeft: null })
    const { sink, chunks } = memorySink()
    const granted = vi.fn()
    await downloadShare(info, sink, () => {}, granted)
    expect(new Uint8Array(chunks.flatMap((c) => [...c]))).toEqual(plaintext)
    expect(granted).not.toHaveBeenCalled()
    expect(api.requestDownload).not.toHaveBeenCalled()
    expect(vi.mocked(api.downloadContent).mock.lastCall!.slice(0, 2)).toEqual([
      id,
      'tok',
    ])
    expect(api.confirmDownload).toHaveBeenCalledExactlyOnceWith(id, 'tok')
    expect(canStartOver(id)).toBe(false)
    await expect(openShare(id, secret)).rejects.toMatchObject({ status: 404 })
  })

  it('takes a new download when the server refuses the token', async () => {
    const { secret, plaintext, ciphertext } = await sharedFile()
    await failWith(secret, ciphertext, new TypeError('interrupted'))
    vi.mocked(api.downloadContent)
      .mockRejectedValueOnce(new ApiError(404, 'not_found'))
      .mockResolvedValueOnce(streamOf(ciphertext))
    const info = await openShare(id, secret)
    const { sink, chunks } = memorySink()
    await downloadShare(info, sink, () => {})
    expect(new Uint8Array(chunks.flatMap((c) => [...c]))).toEqual(plaintext)
    expect(api.requestDownload).toHaveBeenCalledTimes(2)
  })

  it('is not kept when the file is damaged or gone', async () => {
    const { secret, ciphertext } = await sharedFile()
    for (const error of [
      new Error('record authentication failed'),
      new ApiError(404, 'not_found'),
    ]) {
      await failWith(secret, ciphertext, error)
      expect(canStartOver(id)).toBe(false)
    }
  })

  it('is not kept where storage is refused', async () => {
    const { secret, ciphertext } = await sharedFile()
    vi.stubGlobal('localStorage', undefined)
    await failWith(secret, ciphertext, new TypeError('interrupted'))
    expect(canStartOver(id)).toBe(false)
  })

  it('leaves no key in storage', async () => {
    const { secret, ciphertext } = await sharedFile()
    await failWith(secret, ciphertext, new TypeError('interrupted'))
    const [stored, ...others] = Object.values({ ...localStorage })
    expect(others).toEqual([])
    expect(Object.keys(JSON.parse(stored!) as object)).toEqual([
      'token',
      'meta',
      'size',
      'expires',
    ])
    const { fileKey, authKey } = await deriveKeys(secret)
    for (const key of [secret, fileKey, await exportAuthKey(authKey)])
      expect(stored).not.toContain(toBase64Url(key))
    expect(stored).not.toContain('hello.txt')
  })
})

describe('uploadFile with a password', () => {
  it('puts only the wrapped secret in the link and the owner token in the delete link', async () => {
    const file = new File([randomBytes(100)], 'secret.txt')
    vi.mocked(api.createFile).mockResolvedValue({
      id: 'AAAAAAAAAAAAAAAAAAAAAA',
      owner_token: toBase64Url(randomBytes(32)),
      upload_url: '/x',
      expires_at: 1_800_000_000,
    })
    vi.mocked(api.uploadContent).mockResolvedValue()
    vi.stubGlobal('window', { location: { origin: 'https://share.example' } })
    const share = await uploadFile(
      file,
      { expiresIn: 3600, maxDownloads: 1, password: 'open sesame' },
      () => {},
    )
    expect(share.protected).toBe(true)
    const url = new URL(share.link)
    const location = parseLocation(url.pathname, url.hash)
    expect(location?.wrapped).toBeDefined()
    expect(await unwrapSecret(location!.wrapped!, 'wrong')).toBeNull()
    const secret = await unwrapSecret(location!.wrapped!, 'open sesame')
    expect(secret).toHaveLength(16)
    const del = new URL(share.deleteLink)
    expect(del.pathname).toBe('/d/AAAAAAAAAAAAAAAAAAAAAA')
    expect(del.hash).toBe('#' + share.ownerToken)
  }, 30_000)
})

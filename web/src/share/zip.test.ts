import { execFileSync } from 'node:child_process'
import { mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, describe, expect, it, vi } from 'vitest'
import {
  decryptMetadata,
  decryptStream,
  deriveKeys,
  encryptedSize,
  fromBase64Url,
} from '../crypto/index.ts'
import { collect, randomBytes, streamOf } from '../crypto/testutil.ts'
import * as api from './api.ts'
import { parseLocation } from './link.ts'
import { uploadFile } from './share.ts'
import { packFiles } from './zip.ts'

vi.mock('./api.ts', async (importOriginal) => ({
  ...(await importOriginal<typeof import('./api.ts')>()),
  createFile: vi.fn(),
  canStreamUploads: vi.fn(),
  streamContent: vi.fn(),
}))

afterEach(() => {
  vi.clearAllMocks()
  vi.unstubAllGlobals()
})

const RECORD = 65_536

/** Unpacks a zip with the system's unzip: each file's bytes by name. */
async function unzip(zip: Uint8Array) {
  const dir = await mkdtemp(join(tmpdir(), 'vault-share-'))
  try {
    await writeFile(join(dir, 'in.zip'), zip)
    execFileSync('unzip', ['-q', 'in.zip', '-d', 'out'], { cwd: dir })
    const files = new Map<string, Uint8Array>()
    for (const name of await readdir(join(dir, 'out')))
      files.set(name, new Uint8Array(await readFile(join(dir, 'out', name))))
    return files
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
}

/**
 * Shares the files through the streamed upload. Returns what the server
 * received and what the link's key opens: the metadata and the zip.
 */
async function share(
  files: File[],
  readBody = (body: ReadableStream<Uint8Array>) => collect(body),
) {
  vi.mocked(api.createFile).mockResolvedValue({
    id: 'AAAAAAAAAAAAAAAAAAAAAA',
    owner_token: 'owner',
    upload_url: '/x',
    expires_at: 1_800_000_000,
  })
  vi.mocked(api.canStreamUploads).mockReturnValueOnce(true)
  let sent = new Uint8Array()
  vi.mocked(api.streamContent).mockImplementationOnce(async (_, body) => {
    sent = await readBody(body)
    return true
  })
  vi.stubGlobal('window', { location: { origin: 'https://share.example' } })
  const shared = await uploadFile(
    packFiles(files),
    { expiresIn: 3600, maxDownloads: 1 },
    () => {},
  )
  const url = new URL(shared.link)
  const keys = await deriveKeys(parseLocation(url.pathname, url.hash)!.secret!)
  const request = vi.mocked(api.createFile).mock.calls[0]![0]
  const meta = await decryptMetadata(keys.metaKey, fromBase64Url(request.meta))
  const zip = await collect(decryptStream(streamOf(sent), keys.fileKey))
  return { request, sent, meta, zip }
}

describe('packFiles', () => {
  it('leaves a single file as it is', () => {
    const file = new File(['notes'], 'notes.txt', { type: 'text/plain' })
    expect(packFiles([file])).toBe(file)
  })

  it('shares several files as one zip that unzip opens to the same names and bytes', async () => {
    const report = randomBytes(5_000)
    const photo = randomBytes(2_000)
    const { request, sent, meta, zip } = await share([
      new File([report], 'report.pdf', { type: 'application/pdf' }),
      new File([photo], 'photo.jpg', { type: 'image/jpeg' }),
      new File([], 'empty.txt'),
    ])
    expect(meta).toEqual({
      name: 'report.pdf and 2 more.zip',
      type: 'application/zip',
      size: zip.length,
    })
    expect(request.size).toBe(encryptedSize(zip.length))
    expect(sent).toHaveLength(request.size)
    expect(await unzip(zip)).toEqual(
      new Map([
        ['report.pdf', report],
        ['photo.jpg', photo],
        ['empty.txt', new Uint8Array()],
      ]),
    )
  })

  it('encrypts a zip of many records as it is packed', async () => {
    // Sixteen parts, which the file streams one at a time, as a browser
    // reads a file from disk in pieces.
    const parts = Array.from({ length: 16 }, () => randomBytes(RECORD))
    const last = randomBytes(1_000)
    let opened = false
    class Watched extends File {
      override stream() {
        opened = true
        return super.stream()
      }
    }
    let openedAtFirstChunk = true
    const { request, sent, zip } = await share(
      [new File(parts, 'large.bin'), new Watched([last], 'last.txt')],
      async (body) => {
        const reader = body.getReader()
        const first = (await reader.read()).value!
        openedAtFirstChunk = opened
        reader.releaseLock()
        return Buffer.concat([first, await collect(body)])
      },
    )
    // The first ciphertext went out before the last file was read.
    expect(openedAtFirstChunk).toBe(false)
    expect(sent).toHaveLength(request.size)
    expect(sent.length).toBeGreaterThan(16 * RECORD)
    expect(await unzip(zip)).toEqual(
      new Map([
        ['large.bin', new Uint8Array(Buffer.concat(parts))],
        ['last.txt', last],
      ]),
    )
  })

  it('gives repeated names, in any case, distinct entries', async () => {
    const files = ['a.txt', 'a.txt', 'A.TXT', 'a'].map(
      (name, i) => new File([`file ${i}`], name),
    )
    const zip = await collect(packFiles(files).stream())
    const text = new TextEncoder()
    expect(await unzip(zip)).toEqual(
      new Map([
        ['a.txt', text.encode('file 0')],
        ['a (2).txt', text.encode('file 1')],
        ['A (3).TXT', text.encode('file 2')],
        ['a', text.encode('file 3')],
      ]),
    )
  })
})

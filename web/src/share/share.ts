// Upload and download flows: everything the server receives is ciphertext.

import {
  decryptMetadata,
  decryptStream,
  deriveKeys,
  encryptMetadata,
  encryptStream,
  encryptedSize,
  exportAuthKey,
  fromBase64Url,
  generateSecret,
  signChallenge,
  toBase64Url,
  wrapSecret,
  type DerivedKeys,
} from '../crypto/index.ts'
import { ApiError } from '../http.ts'
import * as api from './api.ts'
import {
  claimDownload,
  forgetDownload,
  keepDownload,
  keptDownload,
  unfinishedDownload,
} from './kept.ts'
import { buildDeleteLink, buildLink } from './link.ts'
import type { Sink } from './save.ts'

export type ExpiresIn = 3600 | 86400 | 604800

/** What uploadFile shares: a File, or the zip of several (packFiles). */
export interface Upload {
  name: string
  type: string
  size: number
  /** How many files the zip holds; unset for a File. */
  files?: number
  stream(): ReadableStream<Uint8Array>
}

export interface UploadOptions {
  expiresIn: ExpiresIn
  maxDownloads: number
  /** When set, the link carries the secret wrapped under this password. */
  password?: string
  /** Called once the server has a record, before the content goes up. */
  onCreated?: (id: string, ownerToken: string) => void
  /**
   * When set, called before the content goes up, so a file whose upload
   * breaks off is already kept. Resolves to whether it was kept.
   */
  keep?: (share: NewShare) => Promise<boolean>
}

/** A file the server has a record of and no content for yet. */
export interface NewShare {
  id: string
  ownerToken: string
  secret: Uint8Array<ArrayBuffer>
  /** What the link carries: the secret, or the secret wrapped under a password. */
  linkKey: Uint8Array<ArrayBuffer>
}

/** A download waits while its connection is down and then goes on (D014). */
export interface Progress {
  phase: 'encrypting' | 'uploading' | 'decrypting' | 'waiting'
  fraction: number
  /** What a waiting download waits for. */
  waitsFor?: api.WaitsFor
}

/** A chosen file was moved, changed or deleted since, or is a folder. */
export class UnreadableFileError extends Error {}

export interface Share {
  id: string
  link: string
  deleteLink: string
  ownerToken: string
  expiresAt: Date
  protected: boolean
  /** What keep resolved to; unset without one. */
  kept?: boolean
}

export async function uploadFile(
  file: Upload,
  options: UploadOptions,
  onProgress: (progress: Progress) => void,
): Promise<Share> {
  const secret = generateSecret()
  // Wrapping happens first: a failure here must not leave a stored file behind.
  const key = options.password
    ? await wrapSecret(secret, options.password)
    : secret
  const keys = await deriveKeys(secret)
  const meta = await encryptMetadata(keys.metaKey, {
    name: file.name,
    type: file.type || 'application/octet-stream',
    size: file.size,
  })
  const size = encryptedSize(file.size)
  const created = await api.createFile({
    size,
    meta: toBase64Url(meta),
    auth_key: toBase64Url(await exportAuthKey(keys.authKey)),
    expires_in: options.expiresIn,
    max_downloads: options.maxDownloads,
  })
  options.onCreated?.(created.id, created.owner_token)
  const kept = await options.keep?.({
    id: created.id,
    ownerToken: created.owner_token,
    secret,
    linkKey: key,
  })

  const uploading = (fraction: number) =>
    onProgress({ phase: 'uploading', fraction })
  let unreadable = false
  const read = () => watched(file.stream(), () => (unreadable = true))
  try {
    const streamed =
      api.canStreamUploads() &&
      (await api.streamContent(
        created.id,
        encryptStream(read(), keys.fileKey),
        size,
        created.owner_token,
        uploading,
      ))
    if (!streamed && !unreadable) {
      const counted = read().pipeThrough(
        counter(file.size, (fraction) =>
          onProgress({ phase: 'encrypting', fraction }),
        ),
      )
      // The browser streams the Blob into its own storage as records are sealed.
      const ciphertext = await new Response(
        encryptStream(counted, keys.fileKey),
        { headers: { 'Content-Type': 'application/octet-stream' } },
      ).blob()
      await api.uploadContent(
        created.id,
        ciphertext,
        created.owner_token,
        uploading,
      )
    }
  } catch (error) {
    if (!unreadable) throw error
  }
  // fetch and Response report a body that fails to read as a network error.
  if (unreadable) throw new UnreadableFileError()
  const origin = window.location.origin
  return {
    id: created.id,
    link: buildLink(origin, created.id, key),
    deleteLink: buildDeleteLink(origin, created.id, created.owner_token),
    ownerToken: created.owner_token,
    expiresAt: new Date(created.expires_at * 1000),
    protected: Boolean(options.password),
    kept,
  }
}

/**
 * Deletes the file. One that is already gone counts as deleted, and the
 * promise then resolves to false.
 */
export async function deleteShare(
  id: string,
  ownerToken: string,
): Promise<boolean> {
  try {
    await api.deleteFile(id, ownerToken)
    return true
  } catch (error) {
    if (error instanceof ApiError && error.status === 404) return false
    throw error
  }
}

export interface ShareInfo {
  id: string
  name: string
  size: number
  ciphertextSize: number
  /**
   * What the link still allows. Null for a download this browser began and
   * did not finish, which it can start over without spending another.
   */
  downloadsLeft: number | null
  /** When the link expires, or the unfinished download. */
  expiresAt: Date
  keys: DerivedKeys
}

export async function openShare(
  id: string,
  secret: Uint8Array<ArrayBuffer>,
): Promise<ShareInfo> {
  const kept = await unfinishedDownload(id)
  const [keys, meta] = await Promise.all([
    deriveKeys(secret),
    kept
      ? { ...kept, downloads_left: null, expires_at: kept.expires / 1000 }
      : api.getMeta(id),
  ])
  const file = await decryptMetadata(keys.metaKey, fromBase64Url(meta.meta))
  return {
    id,
    name: file.name,
    size: file.size,
    ciphertextSize: meta.size,
    downloadsLeft: meta.downloads_left,
    expiresAt: new Date(meta.expires_at * 1000),
    keys,
  }
}

/**
 * Streams the file into the sink. Takes one download from the link, or none
 * when this browser has one it did not finish; onGranted reports the
 * downloads left once one is taken, which happens before any byte arrives.
 * The transfer resumes after network errors until its token is refused.
 * Once the sink has the whole file, the download is confirmed, which spends
 * the token; a confirmation that fails leaves the token to expire (D014).
 * Until then the download is kept in this browser, so after a failure or in
 * a new tab it can start over (D045). A damaged file is not kept: it would
 * fail again.
 */
export async function downloadShare(
  info: ShareInfo,
  sink: Sink,
  onProgress: (progress: Progress) => void,
  onGranted: (downloadsLeft: number) => void = () => {},
): Promise<void> {
  const release = await claimDownload(info.id)
  try {
    await transfer(info, sink, onProgress, onGranted, release !== null)
  } catch (error) {
    if (release && (isDamage(error) || refused(error))) forgetDownload(info.id)
    throw error
  } finally {
    release?.()
  }
}

/**
 * Whether the file failed its check. decryptStream throws a plain Error; the
 * network fails with an ApiError or a TypeError and the sink with a
 * DOMException.
 */
export function isDamage(error: unknown): boolean {
  return error instanceof Error && error.constructor === Error
}

/** Whether the server no longer takes the token, or has no such file. */
function refused(error: unknown): boolean {
  return error instanceof ApiError && error.status === 404
}

async function transfer(
  info: ShareInfo,
  sink: Sink,
  onProgress: (progress: Progress) => void,
  onGranted: (downloadsLeft: number) => void,
  keep: boolean,
): Promise<void> {
  let waiting: api.WaitsFor | null = null
  let arrived = 0
  const report = () =>
    onProgress(
      waiting
        ? { phase: 'waiting', fraction: arrived, waitsFor: waiting }
        : { phase: 'decrypting', fraction: arrived },
    )
  const open = (token: string) =>
    api.downloadContent(info.id, token, (waitsFor) => {
      waiting = waitsFor
      if (waiting) report()
    })
  let body: ReadableStream<Uint8Array> | null = null
  let token: string
  try {
    token = (keep && keptDownload(info.id)?.token) || ''
    if (token)
      body = await open(token).catch((error: unknown) => {
        // The link may still allow a new download.
        if (refused(error)) return null
        throw error
      })
    if (!body) {
      const meta = await api.getMeta(info.id) // a fresh challenge
      const signature = await signChallenge(
        info.keys.authKey,
        fromBase64Url(meta.challenge),
      )
      const asked = Date.now()
      const granted = await api.requestDownload(
        info.id,
        meta.challenge,
        toBase64Url(signature),
      )
      onGranted(granted.downloads_left)
      token = granted.token
      if (keep)
        keepDownload(
          info.id,
          { token, meta: meta.meta, size: meta.size },
          asked,
        )
      body = await open(token)
    }
  } catch (error) {
    await sink.discard().catch(() => {})
    throw error
  }
  const counted = body.pipeThrough(
    counter(info.ciphertextSize, (fraction) => {
      arrived = fraction
      report()
    }),
  )
  await sink.consume(decryptStream(counted, info.keys.fileKey))
  if (keep) forgetDownload(info.id)
  await api.confirmDownload(info.id, token).catch(() => {})
}

/** Whether a download of the file can start over without taking another. */
export function canStartOver(id: string): boolean {
  return keptDownload(id) !== null
}

/** Passes stream on and calls onFailure when it fails to read. */
function watched(
  stream: ReadableStream<Uint8Array>,
  onFailure: () => void,
): ReadableStream<Uint8Array> {
  const reader = stream.getReader()
  return new ReadableStream<Uint8Array>(
    {
      async pull(controller) {
        try {
          const { done, value } = await reader.read()
          if (done) controller.close()
          else controller.enqueue(value)
        } catch (error) {
          onFailure()
          controller.error(error)
        }
      },
      cancel: (reason) => reader.cancel(reason),
    },
    { highWaterMark: 0 },
  )
}

function counter(total: number, onFraction: (fraction: number) => void) {
  let seen = 0
  return new TransformStream<Uint8Array, Uint8Array>({
    transform(chunk, controller) {
      seen += chunk.length
      onFraction(total > 0 ? Math.min(1, seen / total) : 1)
      controller.enqueue(chunk)
    },
  })
}

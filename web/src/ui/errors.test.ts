import { describe, expect, it } from 'vitest'
import { ApiError } from '../http.ts'
import { UnreadableFileError } from '../share/share.ts'
import { describeError } from './errors.ts'

describe('describeError', () => {
  it('names the limit that cut an upload off', () => {
    const limits = [
      ['stalled', 'Less than 64 KiB'],
      ['time_limit', '3 hours'],
      ['expired', 'expired before the upload finished'],
    ]
    for (const [code, limit] of limits)
      expect(describeError(new ApiError(400, code!), 'upload')).toContain(limit)
  })

  it('says that the service is full', () => {
    expect(describeError(new ApiError(503, 'capacity'), 'upload')).toBe(
      'The service is full right now. Try a smaller file, or try again later.',
    )
  })

  it('says that the storage is out of reach, and what that cost', () => {
    const down = new ApiError(503, 'storage_unavailable')
    expect(describeError(down, 'upload')).toBe(
      'The server cannot reach its storage right now. Nothing was shared. Try again later.',
    )
    for (const task of ['download', 'stream'] as const)
      expect(describeError(down, task)).toBe(
        'The server cannot reach its storage right now. This try did not count as a download. Try again later.',
      )
    expect(describeError(down, 'delete')).toBe(
      'The server cannot reach its storage right now. Try again later.',
    )
  })

  it('says whose budget is used up', () => {
    expect(
      describeError(new ApiError(429, 'account_budget', 14_400), 'upload'),
    ).toBe(
      'Your account has used up its uploads for now. Try again in 4 hours.',
    )
  })

  it('says how long to wait when the server does', () => {
    const tooMany = (retryAfter?: number) =>
      describeError(new ApiError(429, 'rate_limited', retryAfter), 'upload')
    expect(tooMany(6)).toBe(
      'Too many uploads from your network. Try again in 6 seconds.',
    )
    expect(tooMany(17_000)).toBe(
      'Too many uploads from your network. Try again in 5 hours.',
    )
    expect(tooMany()).toBe(
      'Too many uploads from your network. Try again later.',
    )
    // The sixth sign-up within the hour.
    expect(
      describeError(new ApiError(429, 'rate_limited', 720), 'account'),
    ).toBe('Too many attempts from your network. Try again in 12 minutes.')
  })

  it('tells a file it cannot read from a server it cannot reach', () => {
    expect(describeError(new UnreadableFileError(), 'upload')).toBe(
      'The file could not be read. It may have been moved, changed or deleted. Nothing was shared.',
    )
    expect(describeError(new ApiError(0, 'network'), 'upload')).toBe(
      'The server could not be reached.',
    )
  })

  // Anything that opens a link, downloads or deletes.
  it('tells a refusal and a failure of the server from an unreachable one', () => {
    for (const task of ['download', 'stream', 'delete'] as const) {
      const said = (status: number, code: string, retryAfter?: number) =>
        describeError(new ApiError(status, code, retryAfter), task)
      expect(said(0, 'network')).toBe('The server could not be reached.')
      expect(said(429, 'rate_limited', 6)).toBe(
        'Too many requests from your network. Try again in 6 seconds.',
      )
      expect(said(429, 'rate_limited')).toBe(
        'Too many requests from your network. Try again later.',
      )
      for (const status of [500, 502, 503])
        expect(said(status, 'unknown')).toBe(
          'The server answered with an error. Try again later.',
        )
    }
  })

  it('says that a file does not fit on the device', () => {
    const full = new DOMException('no space', 'QuotaExceededError')
    expect(describeError(full, 'download')).toBe(
      'There is not enough space on this device to save the file. The download was discarded.',
    )
    expect(describeError(full, 'stream')).toBe(
      'There is not enough space on this device to save the file. The browser may have kept an incomplete part of the file in your downloads folder. Delete it.',
    )
  })

  it('blames the decryption only for data that fails its check', () => {
    const locked = new DOMException('locked', 'NoModificationAllowedError')
    expect(describeError(locked, 'download')).toBe(
      'The file could not be saved. The download was discarded.',
    )
  })

  it('says that a failed stream may have left part of the file', () => {
    const kept =
      'The browser may have kept an incomplete part of the file in your downloads folder. Delete it.'
    const failures = [
      [
        new DOMException('cancelled', 'AbortError'),
        'The download was cancelled, or there is not enough space on this device to save the file.',
      ],
      [new TypeError('network error'), 'The connection was interrupted.'],
      [new Error('bad record'), 'The file could not be decrypted.'],
    ] as const
    for (const [error, cause] of failures)
      expect(describeError(error, 'stream')).toBe(`${cause} ${kept}`)
    expect(describeError(new ApiError(0, 'network'), 'stream')).toBe(
      'The server could not be reached.',
    )
    expect(describeError(new Error('bad record'), 'download')).toBe(
      'The file could not be decrypted. The download was discarded.',
    )
  })
})

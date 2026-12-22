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
  })

  it('tells a file it cannot read from a server it cannot reach', () => {
    expect(describeError(new UnreadableFileError(), 'upload')).toBe(
      'The file could not be read. It may have been moved, changed or deleted. Nothing was shared.',
    )
    expect(describeError(new ApiError(0, 'network'), 'upload')).toBe(
      'The server could not be reached.',
    )
  })

  it('says that a failed stream may have left part of the file', () => {
    const kept =
      'The browser may have kept an incomplete part of the file in your downloads folder. Delete it.'
    const failures = [
      [
        new DOMException('cancelled', 'AbortError'),
        'The download was cancelled.',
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

import { describe, expect, it } from 'vitest'
import { ApiError } from '../http.ts'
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

  it('tells a download cancelled in the browser from a damaged one', () => {
    expect(
      describeError(new DOMException('cancelled', 'AbortError'), 'download'),
    ).toBe('The download was cancelled.')
    expect(describeError(new Error('bad record'), 'download')).toBe(
      'The file could not be decrypted. The download was discarded.',
    )
  })
})

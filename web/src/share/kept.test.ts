import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import {
  claimDownload,
  forgetDownload,
  keepDownload,
  keptDownload,
  sweepDownloads,
  unfinishedDownload,
} from './kept.ts'
import { fakeLocks, fakeStorage } from './kept.testutil.ts'

const id = 'AAAAAAAAAAAAAAAAAAAAAA'
const download = { token: 'tok', meta: 'sealed', size: 1000 }
const lifetime = (3 * 60 + 5) * 60_000

beforeEach(() => {
  vi.useFakeTimers({ toFake: ['Date'], now: 1_800_000_000_000 })
  vi.stubGlobal('localStorage', fakeStorage())
  vi.stubGlobal('navigator', { locks: fakeLocks() })
})

afterEach(() => {
  vi.useRealTimers()
  vi.unstubAllGlobals()
})

it('keeps a download until its token expires', () => {
  const asked = Date.now()
  keepDownload(id, download, asked)
  expect(keptDownload(id)).toEqual({ ...download, expires: asked + lifetime })
  vi.setSystemTime(asked + lifetime - 1)
  expect(keptDownload(id)).not.toBeNull()
  vi.setSystemTime(asked + lifetime)
  expect(keptDownload(id)).toBeNull()
})

it('sweeps what has expired or cannot be read, and nothing else', () => {
  keepDownload(id, download, Date.now() - lifetime)
  keepDownload('BBBBBBBBBBBBBBBBBBBBBB', download, Date.now())
  localStorage.setItem('vault-share/download/broken', '{')
  localStorage.setItem('vault-share/account-key', 'sealed')
  sweepDownloads()
  expect(Object.keys(localStorage)).toEqual([
    'vault-share/download/BBBBBBBBBBBBBBBBBBBBBB',
    'vault-share/account-key',
  ])
})

it('gives a download to one tab at a time', async () => {
  keepDownload(id, download, Date.now())
  const release = await claimDownload(id)
  expect(release).not.toBeNull()
  expect(await claimDownload(id)).toBeNull()
  expect(await unfinishedDownload(id)).toBeNull()
  release!()
  await new Promise((resolve) => setTimeout(resolve))
  expect(await unfinishedDownload(id)).toMatchObject(download)
  expect(await claimDownload(id)).not.toBeNull()
})

it('keeps nothing where storage is refused, and fails nowhere', () => {
  const refuse = () => {
    throw new DOMException('denied', 'SecurityError')
  }
  vi.stubGlobal('localStorage', {
    getItem: refuse,
    setItem: refuse,
    removeItem: refuse,
  })
  keepDownload(id, download, Date.now())
  expect(keptDownload(id)).toBeNull()
  forgetDownload(id)
  sweepDownloads()
})

it('takes up nothing in a browser without Web Locks', async () => {
  keepDownload(id, download, Date.now())
  vi.stubGlobal('navigator', {})
  expect(await claimDownload(id)).toBeNull()
  expect(await unfinishedDownload(id)).toBeNull()
})

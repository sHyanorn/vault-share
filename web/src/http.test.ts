import { afterEach, expect, it, vi } from 'vitest'
import { onSessionEnded, request, type ApiError } from './http.ts'

afterEach(() => vi.unstubAllGlobals())

function refuseWith(status: number, code: string) {
  vi.stubGlobal(
    'fetch',
    vi.fn(
      async () => new Response(JSON.stringify({ error: { code } }), { status }),
    ),
  )
}

it('tells the listener when the server says the session is gone', async () => {
  const ended = vi.fn()
  const stop = onSessionEnded(ended)

  refuseWith(401, 'login_failed')
  await expect(request('POST', '/session')).rejects.toMatchObject({
    code: 'login_failed',
  })
  expect(ended).not.toHaveBeenCalled()

  refuseWith(401, 'unauthenticated')
  await expect(request('GET', '/account/files')).rejects.toMatchObject({
    status: 401,
    code: 'unauthenticated',
  })
  expect(ended).toHaveBeenCalledTimes(1)

  stop()
  await expect(request('GET', '/account/files')).rejects.toThrow()
  expect(ended).toHaveBeenCalledTimes(1)
})

it('keeps the wait that a refusal names', async () => {
  const refuse = (headers: HeadersInit) =>
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => new Response('', { status: 429, headers })),
    )
  refuse({ 'Retry-After': '17000' })
  await expect(request('POST', '/files')).rejects.toMatchObject({
    status: 429,
    retryAfter: 17_000,
  })
  for (const headers of [{}, { 'Retry-After': 'soon' }] as HeadersInit[]) {
    refuse(headers)
    const error = await request('POST', '/files').catch((e: unknown) => e)
    expect((error as ApiError).retryAfter).toBeUndefined()
  }
})

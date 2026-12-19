import { expect, it, vi } from 'vitest'

it('holds each event only until the next ping or the end of the downloads', async () => {
  const listeners = new Map<string, (event: unknown) => void>()
  vi.stubGlobal('self', {
    addEventListener: (type: string, listener: (event: unknown) => void) =>
      listeners.set(type, listener),
  })
  // The page holds the download's lock throughout.
  vi.stubGlobal('navigator', {
    locks: { request: () => new Promise(() => {}) },
  })
  await import('./sw')
  const held: boolean[] = []
  const send = (data: unknown, ports: unknown[] = []) =>
    listeners.get('message')?.({
      data,
      ports,
      waitUntil: (promise: Promise<unknown>) => {
        const index = held.push(false) - 1
        void promise.then(() => (held[index] = true))
      },
    })
  const settle = () => new Promise((resolve) => setTimeout(resolve))

  send({ id: 'a', name: 'a.bin' }, [{ postMessage: () => {} }])
  send('ping')
  send('ping')
  await settle()
  expect(held).toEqual([true, true, false])

  let response: Response | undefined
  listeners.get('fetch')?.({
    request: { url: 'https://vault.example/dl/a' },
    respondWith: (answer: Response) => (response = answer),
  })
  await response?.body?.cancel()
  await settle()
  expect(held).toEqual([true, true, true])
})

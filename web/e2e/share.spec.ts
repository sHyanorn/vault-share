import { execFileSync } from 'node:child_process'
import { createHash, randomBytes } from 'node:crypto'
import { createReadStream } from 'node:fs'
import { createServer, request } from 'node:http'
import type { AddressInfo } from 'node:net'
import {
  mkdir,
  mkdtemp,
  open,
  readdir,
  readFile,
  rm,
  writeFile,
} from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join, relative } from 'node:path'
import { Transform } from 'node:stream'
import {
  errors,
  expect,
  test,
  type Browser,
  type Download,
  type Locator,
  type Page,
  type Route,
} from '@playwright/test'

// A headless browser cannot answer the save dialog, so downloads take the
// path of browsers without the File System Access API: Chromium and WebKit
// stream them to disk through the service worker, Firefox saves a Blob (D015).
test.beforeEach(async ({ context }) => {
  await context.addInitScript(() => {
    delete (globalThis as { showSaveFilePicker?: unknown }).showSaveFilePicker
  })
})

interface Options {
  password?: string
  downloads?: number
}

async function share(
  page: Page,
  name: string,
  content: Buffer,
  options: Options = {},
) {
  await firstLoad(page, '/')
  return createLink(page, name, content, options)
}

/**
 * Loads url in a page that has loaded nothing yet. The response asks for
 * cross-origin isolation (D016), so WebKit moves the page to a new process;
 * when the old process reports the start of its load after that move began,
 * WebKit takes it for a new load and drops the one in the new process, and
 * the page never commits. Such a load is started again, once, and the test
 * notes it.
 */
async function firstLoad(page: Page, url: string) {
  try {
    await page.goto(url, { waitUntil: 'commit', timeout: 10_000 })
  } catch (error) {
    if (
      test.info().project.name !== 'webkit' ||
      !(error instanceof errors.TimeoutError)
    )
      throw error
    test.info().annotations.push({
      type: 'webkit dropped the first load',
      description: url,
    })
    await page.goto(url, { waitUntil: 'commit' })
  }
  await page.waitForLoadState()
}

/** Shares a file from the upload page as it stands. */
async function createLink(
  page: Page,
  name: string,
  content: Buffer,
  options: Options = {},
) {
  await page.setInputFiles('input[type=file]', {
    name,
    mimeType: 'application/octet-stream',
    buffer: content,
  })
  for (let n = 1; n < (options.downloads ?? 1); n++) {
    await page.getByRole('button', { name: 'More' }).click()
  }
  if (options.password !== undefined) {
    await page.getByRole('button', { name: 'Add a password' }).click()
    await page.getByLabel('Password').fill(options.password)
  }
  await submit(page, page.getByText('Your link is ready'))
  const [link, deleteLink] = await page
    .locator('.share-link code')
    .allTextContents()
  return { link: link!, deleteLink: deleteLink! }
}

/** Deletes the share that page has just made, so no test leaves a file. */
async function deleteShared(page: Page) {
  await page.getByRole('button', { name: 'Delete file' }).click()
  await page.getByRole('button', { name: 'Delete', exact: true }).click()
  await expect(page.getByText('The link no longer works.')).toBeVisible()
}

/**
 * Shares the chosen file and waits for outcome. Every test is the same client
 * to the create budget, which refills one file in 6 s, so a refused create is
 * sent again.
 */
async function submit(page: Page, outcome: Locator, button = 'Create link') {
  await page.getByRole('button', { name: button }).click()
  await settle(page, outcome)
}

async function settle(page: Page, outcome: Locator) {
  const spent = page.getByText(/^Too many uploads from your network/)
  for (;;) {
    await expect(outcome.or(spent)).toBeVisible({ timeout: 300_000 })
    if (!(await spent.isVisible())) return
    await page.waitForTimeout(6_500)
    await page.getByRole('button', { name: 'Try again' }).click()
    await expect(spent).toBeHidden()
  }
}

async function download(page: Page) {
  const button = page.getByRole('button', { name: 'Download' })
  const confirmed = confirmation(page)
  const [file] = await Promise.all([
    page.waitForEvent('download'),
    button.click(),
  ])
  const saved = await readFile(await file.path())
  expect((await confirmed).status()).toBe(204)
  await expect(page.getByText('Downloaded.')).toBeVisible()
  return saved
}

/**
 * The server's answer to the page's confirmation that a download arrived
 * whole, which spends its token (D014).
 */
function confirmation(page: Page) {
  return page.waitForResponse(
    (response) =>
      response.request().method() === 'DELETE' &&
      /^\/api\/v1\/files\/[^/]+\/content$/.test(
        new URL(response.url()).pathname,
      ),
  )
}

const gone = 'This file is no longer available'

test('a shared file downloads once, decrypted, and is then gone', async ({
  page,
  context,
}) => {
  // Many 64 KiB records, and above 2 MB, where the S3 client asks the
  // service to accept the request before it sends the body.
  const content = randomBytes(3 << 20)
  const { link } = await share(page, 'report.pdf', content)
  expect(new URL(link).hash).toMatch(/^#[A-Za-z0-9_-]{22}$/)

  const recipient = await context.newPage()
  await recipient.goto(link)
  await expect(
    recipient.getByRole('heading', { name: 'report.pdf' }),
  ).toBeVisible()
  expect((await download(recipient)).equals(content)).toBe(true)
  await recipient.reload()
  await expect(recipient.getByText(gone)).toBeVisible()
})

/**
 * Cuts the next content response in page after its first bytes. The page
 * reads the whole response, as the network takes all the server sends, and
 * then gets those bytes and a network error.
 */
async function cutContent(page: Page, bytes: number) {
  await page.evaluate((bytes) => {
    const native = globalThis.fetch
    let cut = false
    globalThis.fetch = async (input, init) => {
      const response = await native(input, init)
      if (cut || !String(input).includes('/content?')) return response
      cut = true
      const whole = new Uint8Array(await response.arrayBuffer())
      let sent = false
      const body = new ReadableStream<Uint8Array>({
        pull(controller) {
          if (sent) controller.error(new TypeError('network error'))
          else controller.enqueue(whole.subarray(0, bytes))
          sent = true
        },
      })
      return new Response(body, response)
    }
  }, bytes)
}

// The server cannot tell bytes in flight from bytes the recipient holds: it
// sends the whole file, and the page gets the first record only. The token
// resumes the rest and is spent once the page confirms the file (D014).
test('a one-download link cut after its first record resumes, and goes once confirmed', async ({
  page,
  context,
}) => {
  const content = randomBytes(1 << 20)
  const { link } = await share(page, 'cut.bin', content)
  const recipient = await context.newPage()
  await recipient.goto(link)
  await cutContent(recipient, 65_536)
  const answers: string[] = []
  let url = ''
  recipient.on('response', (response) => {
    if (!response.url().includes('/content?')) return
    url = response.url()
    answers.push(`${response.request().method()} ${response.status()}`)
  })
  const saved = await download(recipient)
  await expect(recipient.getByText('Downloaded.')).toBeVisible()
  expect(createHash('sha256').update(saved).digest('hex')).toBe(
    createHash('sha256').update(content).digest('hex'),
  )
  expect(answers).toEqual(['GET 200', 'GET 206', 'DELETE 204'])
  expect((await recipient.request.get(url)).status()).toBe(404)
  await recipient.reload()
  await expect(recipient.getByText(gone)).toBeVisible()
})

// Every try to go on fails until the connection is back.
test('a download whose connection dropped says that it waits', async ({
  page,
  context,
}) => {
  const content = randomBytes(1 << 20)
  const { link } = await share(page, 'waits.bin', content)
  const recipient = await context.newPage()
  await recipient.goto(link)
  await cutContent(recipient, 65_536)
  let down = true
  await recipient.route('**/content?*', (route) =>
    down && route.request().headers()['range']
      ? route.abort('internetdisconnected')
      : route.fallback(),
  )
  const saved = download(recipient)
  await expect(recipient.getByText('Waiting for the connection')).toBeVisible()
  await expect(
    recipient.getByText('The download goes on by itself.'),
  ).toBeVisible()
  down = false
  expect((await saved).equals(content)).toBe(true)
})

test('a file over the limit is refused when it is chosen', async ({ page }) => {
  await page.route('**/api/v1/session', (route) =>
    route.fulfill({
      status: 401,
      json: { error: { code: 'unauthenticated' }, max_file_bytes: 1_000_000 },
    }),
  )
  await page.goto('/')
  await expect(page.getByText('up to 1.00 MB')).toBeVisible()
  await page.setInputFiles('input[type=file]', {
    name: 'film.mp4',
    mimeType: 'video/mp4',
    buffer: Buffer.alloc(1_500_000),
  })
  await expect(
    page.getByText('Too large: 1.50 MB. This server takes up to 1.00 MB.'),
  ).toBeVisible()
  await expect(page.getByRole('button', { name: 'Create link' })).toBeDisabled()
  await page.setInputFiles('input[type=file]', {
    name: 'photo.jpg',
    mimeType: 'image/jpeg',
    buffer: Buffer.alloc(900_000),
  })
  await expect(page.getByRole('alert')).toHaveCount(0)
  await expect(page.getByRole('button', { name: 'Create link' })).toBeEnabled()
})

/** Drops real files and folders on the drop area, as a file manager does. */
async function dropOn(page: Page, paths: string[]) {
  const box = (await page.locator('.drop').boundingBox())!
  const cdp = await page.context().newCDPSession(page)
  for (const type of ['dragEnter', 'dragOver', 'drop'] as const)
    await cdp.send('Input.dispatchDragEvent', {
      type,
      x: box.x + box.width / 2,
      y: box.y + box.height / 2,
      data: { items: [], files: paths, dragOperationsMask: 1 },
    })
}

/** Every file below dir by its path in dir. */
async function filesBelow(dir: string) {
  const files: Record<string, Buffer> = {}
  for (const entry of await readdir(dir, {
    recursive: true,
    withFileTypes: true,
  })) {
    const path = join(entry.parentPath, entry.name)
    if (entry.isFile()) files[relative(dir, path)] = await readFile(path)
  }
  return files
}

test('a folder goes up as one zip that keeps its paths', async ({
  page,
  context,
}) => {
  const dir = await mkdtemp(join(tmpdir(), 'vault-share-folder-'))
  try {
    // More files than a browser lists at once, folders in folders, a file
    // without bytes and a folder without files.
    const trip = join(dir, 'in', 'trip')
    await mkdir(join(trip, 'day 2', 'old town'), { recursive: true })
    await mkdir(join(trip, 'empty'))
    for (let i = 0; i < 120; i++)
      await writeFile(join(trip, `IMG_${i}.jpg`), randomBytes(1000 + i))
    await writeFile(
      join(trip, 'day 2', 'old town', 'mapa.pdf'),
      randomBytes(200_000),
    )
    await writeFile(join(trip, 'day 2', 'none.txt'), '')
    await writeFile(join(dir, 'in', 'notes.txt'), randomBytes(500))

    /** What the recipient of the chosen files unpacks. */
    const unpacked = async (step: string) => {
      await submit(page, page.getByText('Your link is ready'))
      const link = await page.locator('.share-link code').first().innerText()
      const recipient = await context.newPage()
      await recipient.goto(link)
      const zip = join(dir, `${step}.zip`)
      await writeFile(zip, await download(recipient))
      await recipient.close()
      execFileSync('unzip', ['-q', zip, '-d', join(dir, step)])
      return filesBelow(join(dir, step))
    }

    await page.goto('/')
    await dropOn(page, [trip, join(dir, 'in', 'notes.txt')])
    await expect(page.getByText('trip and 1 more.zip')).toBeVisible()
    await expect(page.getByText('· 123 files')).toBeVisible()
    const sent = await filesBelow(join(dir, 'in'))
    expect(Object.keys(sent)).toHaveLength(123)
    expect(await unpacked('dropped')).toEqual(sent)

    await page.goto('/')
    await expect(
      page.getByRole('button', { name: 'Choose a folder' }),
    ).toHaveAccessibleDescription(
      'Skips symbolic links and unreadable folders.',
    )
    await page.locator('input[type=file][hidden]').setInputFiles(trip)
    await expect(page.getByText('trip.zip')).toBeVisible()
    await expect(page.getByText('· 122 files')).toBeVisible()
    delete sent['notes.txt']
    expect(await unpacked('chosen')).toEqual(sent)
  } finally {
    await rm(dir, { recursive: true })
  }
})

test('a folder that holds nothing to share says why', async ({ page }) => {
  const dir = await mkdtemp(join(tmpdir(), 'vault-share-folder-'))
  try {
    await page.goto('/')
    await dropOn(page, [dir])
    await expect(
      page.getByText('There are no files in the folder.'),
    ).toBeVisible()
    // A browser that lists the folder and lets nobody read it.
    await page.evaluate(() => {
      type Refuse = (error: DOMException) => void
      const readEntries = (_: unknown, refuse: Refuse) =>
        refuse(new DOMException('denied', 'NotReadableError'))
      const { DataTransferItem: item } = globalThis as unknown as {
        DataTransferItem: { prototype: { webkitGetAsEntry: unknown } }
      }
      item.prototype.webkitGetAsEntry = () => ({
        isDirectory: true,
        createReader: () => ({ readEntries }),
      })
    })
    await dropOn(page, [dir])
    await expect(
      page.getByText(
        'Something in the folder could not be read, so nothing was taken.',
      ),
    ).toBeVisible()
    await expect(
      page.getByRole('button', { name: 'Create link' }),
    ).toBeDisabled()
  } finally {
    await rm(dir, { recursive: true })
  }
})

test('a file deleted after it was chosen says it could not be read', async ({
  page,
}) => {
  const dir = await mkdtemp(join(tmpdir(), 'vault-share-gone-'))
  try {
    const path = join(dir, 'gone.bin')
    await writeFile(path, randomBytes(1000))
    await page.goto('/')
    await page.setInputFiles('input[type=file]', path)
    await rm(path)
    await submit(
      page,
      page.getByText(
        'The file could not be read. It may have been moved, changed or deleted. Nothing was shared.',
      ),
    )
  } finally {
    await rm(dir, { recursive: true })
  }
})

// The delete right after the failure cannot reach the server either, so it
// goes out again before the second try (D021).
test('a failed upload deletes its record before the next try', async ({
  page,
}) => {
  let down = true
  const sent: string[] = []
  await page.route('**/api/v1/files**', async (route) => {
    const method = route.request().method()
    const url = new URL(route.request().url())
    // An upload over HTTP/1.1 is tried as a stream and then as a Blob,
    const step = `${method} ${url.pathname.split('/')[4] ?? ''}`
    // and a create over the budget is sent again.
    if (method === 'DELETE' || sent.at(-1) !== step) sent.push(step)
    if (down && method !== 'POST') await route.abort('internetdisconnected')
    else await route.fallback()
  })
  await page.goto('/')
  await page.setInputFiles('input[type=file]', {
    name: 'retry.bin',
    mimeType: 'application/octet-stream',
    buffer: randomBytes(1000),
  })
  await submit(page, page.getByText('The server could not be reached.'))
  await expect.poll(() => sent.length).toBe(3)
  down = false
  await submit(page, page.getByText('Your link is ready'), 'Try again')
  const [, first] = sent[1]!.split(' ')
  const second = (await page.locator('.share-link code').first().innerText())
    .split('/f/')[1]!
    .split('#')[0]
  expect(sent).toEqual([
    'POST ',
    `PUT ${first}`,
    `DELETE ${first}`,
    `DELETE ${first}`,
    'POST ',
    `PUT ${second}`,
  ])
  await deleteShared(page)
})

// Only a request that gets no answer means a server out of reach.
test('a recipient is told a refusal, an error and a dead server apart', async ({
  page,
  context,
}) => {
  const content = randomBytes(1000)
  const { link } = await share(page, 'causes.bin', content)
  const visit = await context.newPage()
  type Answer = Parameters<Route['fulfill']>[0]
  const tooMany: Answer = {
    status: 429,
    headers: { 'Retry-After': '40' },
    json: { error: { code: 'rate_limited' } },
  }
  // What Caddy answers while vaultd is down.
  const badGateway: Answer = { status: 502 }
  let answer: Answer | null = null
  const answering = (route: Route) =>
    answer ? route.fulfill(answer) : route.abort('connectionrefused')

  await visit.route('**/meta', answering)
  await visit.goto(link)
  await expect(visit.getByText('The server could not be reached')).toBeVisible()
  const again = visit.getByRole('button', { name: 'Try again' })
  answer = badGateway
  await again.click()
  await expect(
    visit.getByText('The server answered with an error'),
  ).toBeVisible()
  await expect(visit.getByText('Try again later.')).toBeVisible()
  answer = tooMany
  await again.click()
  await expect(
    visit.getByText('Too many requests from your network'),
  ).toBeVisible()
  await expect(visit.getByText('Try again in 40 seconds.')).toBeVisible()
  await visit.unroute('**/meta', answering)
  await again.click()

  await visit.route('**/download', answering)
  await visit.getByRole('button', { name: 'Download' }).click()
  await expect(
    visit.getByText(
      'Too many requests from your network. Try again in 40 seconds.',
    ),
  ).toBeVisible()
  answer = badGateway
  await again.click()
  await expect(
    visit.getByText('The server answered with an error. Try again later.'),
  ).toBeVisible()
  await visit.unroute('**/download', answering)

  // None of it took the one download.
  const confirmed = confirmation(visit)
  const [file] = await Promise.all([
    visit.waitForEvent('download'),
    again.click(),
  ])
  expect((await readFile(await file.path())).equals(content)).toBe(true)
  expect((await confirmed).status()).toBe(204)
})

// The server's own refusal: requests of the same client spend its budget
// until the page has met it.
test('a recipient over the request budget is told how long to wait', async ({
  page,
}) => {
  const id = randomBytes(16).toString('base64url')
  let met = false
  const spend = (async () => {
    while (!met)
      await Promise.all(
        Array.from({ length: 20 }, () =>
          page.request.get(`/api/v1/files/${id}/meta`),
        ),
      )
  })()
  // Until the budget is spent, the link of no file is just gone.
  await expect(async () => {
    await page.goto(`/f/${id}#${randomBytes(16).toString('base64url')}`)
    await expect(
      page.getByText('Too many requests from your network'),
    ).toBeVisible({ timeout: 500 })
  }).toPass({ timeout: 30_000 })
  await expect(page.getByText('Try again in 1 second.')).toBeVisible()
  met = true
  await spend
  // Two requests come back each second. The tests that follow are the same
  // client, so they get the whole budget of 60 back.
  await page.waitForTimeout(30_000)
  await page.getByRole('button', { name: 'Try again' }).click()
  await expect(page.getByText(gone)).toBeVisible()
})

// The browser itself refuses to write past the space it has: a file in its
// private file system, opened as the save dialog would open one, with less
// room than the download needs.
test('a file that does not fit on the device says so', async ({
  page,
  context,
  baseURL,
}) => {
  const content = randomBytes(3 << 20)
  const { link } = await share(page, 'large.bin', content)
  const visit = await context.newPage()
  await visit.goto(link)
  await visit.evaluate(async () => {
    const { storage } = navigator as unknown as {
      storage: { getDirectory(): Promise<{ getFileHandle: Function }> }
    }
    const root = await storage.getDirectory()
    const file = await root.getFileHandle('large.bin', { create: true })
    Object.assign(globalThis, { showSaveFilePicker: async () => file })
  })
  const cdp = await context.newCDPSession(visit)
  const room = (quotaSize?: number) =>
    cdp.send('Storage.overrideQuotaForOrigin', {
      origin: new URL(baseURL!).origin,
      quotaSize,
    })
  await room(1 << 20)
  await visit.getByRole('button', { name: 'Download' }).click()
  await expect(
    visit.getByText(
      'There is not enough space on this device to save the file. The download was discarded.',
    ),
  ).toBeVisible()

  // With room again, the same download starts over (D045).
  await room()
  await visit.getByRole('button', { name: 'Try again' }).click()
  await expect(visit.getByText('Saved to your device.')).toBeVisible()
})

/** Starts the download and waits until a part of it has arrived. */
async function downloadPart(page: Page) {
  await holdContent(page)
  await Promise.all([
    page.waitForEvent('download'),
    page.getByRole('button', { name: 'Download' }).click(),
  ])
  await letThrough(page, 3 * 65_536)
  await expect(page.getByRole('progressbar')).not.toHaveAttribute(
    'aria-valuenow',
    '0',
  )
}

// The link allows one download, which is taken when the token is issued
// (D014), so only the token kept in this browser can start it over (D045).
test('a tab closed halfway does not lose a one-download link', async ({
  page,
  context,
  browser,
}) => {
  const content = randomBytes(1 << 20)
  const { link } = await share(page, 'closed.bin', content)
  const key = link.split('#')[1]!
  const sent: string[] = []
  context.on('request', (request) =>
    sent.push(
      `${request.url()} ${JSON.stringify(request.headers())} ${request.postData()}`,
    ),
  )
  const visit = await context.newPage()
  await visit.goto(link)
  await expect(visit.getByText('Last download')).toBeVisible()
  await downloadPart(visit)

  // Meanwhile the link is used up for every other tab and browser.
  const second = await context.newPage()
  await second.goto(link)
  await expect(second.getByText(gone)).toBeVisible()
  await second.close()
  const stored = await visit.evaluate(() =>
    JSON.stringify([{ ...localStorage }, { ...sessionStorage }]),
  )
  expect(stored).toContain('vault-share/download/')
  expect(stored).not.toContain(key)
  await visit.close()
  const stranger = await browser.newContext({ ignoreHTTPSErrors: true })
  const other = await stranger.newPage()
  await other.goto(link)
  await expect(other.getByText(gone)).toBeVisible()
  await stranger.close()

  const again = await context.newPage()
  await again.goto(link)
  await expect(again.getByText('Download not finished')).toBeVisible()
  expect((await download(again)).equals(content)).toBe(true)
  await again.reload()
  await expect(again.getByText(gone)).toBeVisible()
  expect(await again.evaluate(() => Object.keys(localStorage))).toEqual([])
  expect(sent.length).toBeGreaterThan(5)
  for (const request of sent) expect(request).not.toContain(key)
})

test('any page load removes a kept download that has expired', async ({
  page,
}) => {
  await page.goto('/')
  await page.evaluate(() =>
    localStorage.setItem(
      'vault-share/download/AAAAAAAAAAAAAAAAAAAAAA',
      JSON.stringify({ token: 't', meta: 'm', size: 1, expires: Date.now() }),
    ),
  )
  await page.goto('/signin')
  await expect(page.getByLabel('Username')).toBeVisible()
  expect(await page.evaluate(() => Object.keys(localStorage))).toEqual([])
})

test('the browser asks before a tab with a transfer under way closes', async ({
  page,
  context,
}) => {
  /** Whether closing page asks; the answer is to stay. */
  const asks = async (page: Page) => {
    let asked = false
    page.once('dialog', async (dialog) => {
      asked = dialog.type() === 'beforeunload'
      await dialog.dismiss()
    })
    await page.close({ runBeforeUnload: true })
    await new Promise((resolve) => setTimeout(resolve, 500))
    return asked
  }
  let letGo = () => {}
  const held = new Promise<void>((resolve) => (letGo = resolve))
  await page.route('**/api/v1/files', async (route) => {
    await held
    await route.fallback()
  })
  await page.goto('/')
  await page.setInputFiles('input[type=file]', {
    name: 'asks.bin',
    mimeType: 'application/octet-stream',
    buffer: randomBytes(1 << 20),
  })
  await submit(page, page.getByRole('progressbar'))
  expect(await asks(page)).toBe(true)
  letGo()
  await settle(page, page.getByText('Your link is ready'))
  const link = await page.locator('.share-link code').first().innerText()

  const visit = await context.newPage()
  await visit.goto(link)
  await downloadPart(visit)
  expect(await asks(visit)).toBe(true)
  await visit.close()
  await deleteShared(page)
  // Nothing under way, nothing to ask.
  expect(await asks(page)).toBe(false)
})

async function writeRandomFile(path: string, mib: number) {
  const file = await open(path, 'w')
  for (let i = 0; i < mib; i++) await file.write(randomBytes(1 << 20))
  await file.close()
}

async function sha256(stream: AsyncIterable<Buffer>) {
  const hash = createHash('sha256')
  for await (const chunk of stream) hash.update(chunk)
  return hash.digest('hex')
}

/** The peak resident memory of each kind of process of the browser, in MiB. */
async function peakMemory(browser: Browser) {
  const cdp = await browser.newBrowserCDPSession()
  const { processInfo } = await cdp.send('SystemInfo.getProcessInfo')
  const peaks: Record<string, number> = {}
  for (const { type, id } of processInfo) {
    const status = await readFile(`/proc/${id}/status`, 'utf8')
    const mib = Math.round(
      Number(/^VmHWM:\s+(\d+) kB$/m.exec(status)![1]) / 1024,
    )
    peaks[type] = Math.max(peaks[type] ?? 0, mib)
  }
  return peaks
}

// Chromium streams the upload over HTTP/2, so no process holds the
// ciphertext whole: a file eight times larger raises no process's peak
// memory by 64 MiB. Each upload runs in a browser of its own.
test('an upload holds no whole copy of the file in memory', async ({
  playwright,
  baseURL,
  context,
}) => {
  test.skip(process.platform !== 'linux', 'peak memory comes from /proc')
  test.setTimeout(600_000)
  const dir = await mkdtemp(join(tmpdir(), 'vault-share-'))
  try {
    const uploads = []
    for (const mib of [64, 512]) {
      const path = join(dir, `${mib}.bin`)
      await writeRandomFile(path, mib)
      const browser = await playwright.chromium.launch()
      const page = await browser.newPage({ baseURL, ignoreHTTPSErrors: true })
      await page.goto('/')
      await page.setInputFiles('input[type=file]', path)
      await submit(page, page.getByText('Your link is ready'))
      const link = await page.locator('.share-link code').first().textContent()
      uploads.push({ mib, path, link: link!, peaks: await peakMemory(browser) })
      await browser.close()
    }
    // Each share downloads and decrypts to its file.
    for (const { path, link } of uploads) {
      const visit = await context.newPage()
      await visit.goto(link)
      const confirmed = confirmation(visit)
      const [file] = await Promise.all([
        visit.waitForEvent('download'),
        visit.getByRole('button', { name: 'Download' }).click(),
      ])
      expect(await sha256(createReadStream(await file.path()))).toBe(
        await sha256(createReadStream(path)),
      )
      expect((await confirmed).status()).toBe(204)
      await expect(visit.getByText('Downloaded.')).toBeVisible()
      await file.delete()
      await visit.close()
    }
    const [small, large] = uploads
    for (const { mib, peaks } of uploads)
      console.log(`peak MiB, ${mib} MiB upload: ${JSON.stringify(peaks)}`)
    for (const [type, peak] of Object.entries(large!.peaks))
      expect(peak - small!.peaks[type]!, type).toBeLessThan(64)
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})

/** An HTTP proxy that passes each response at mibPerSecond. */
async function slowProxy(mibPerSecond: number) {
  const proxy = createServer((req, res) => {
    const upstream = request(
      req.url!,
      { method: req.method, headers: req.headers },
      (response) => {
        res.writeHead(response.statusCode!, response.headers)
        const start = Date.now()
        let sent = 0
        const paced = new Transform({
          transform(chunk: Buffer, _, done) {
            sent += chunk.length
            const due = start + (sent / mibPerSecond / 1048576) * 1000
            setTimeout(() => done(null, chunk), due - Date.now())
          },
        })
        response.pipe(paced).pipe(res)
      },
    )
    req.pipe(upstream)
  })
  await new Promise<void>((resolve) => proxy.listen(0, '127.0.0.1', resolve))
  return proxy
}

/**
 * The peak resident memory of each kind of process from pid down, in MiB:
 * Chromium's by their --type, WebKit's by their name.
 */
async function peakMemoryUnder(pid: number) {
  const parents = new Map<number, number>()
  for (const entry of await readdir('/proc')) {
    if (!/^\d+$/.test(entry)) continue
    const stat = await readFile(`/proc/${entry}/stat`, 'utf8').catch(() => '')
    // The parent follows the name, which may hold spaces, and the state.
    parents.set(
      Number(entry),
      Number(stat.slice(stat.lastIndexOf(')') + 2).split(' ')[1]),
    )
  }
  const peaks: Record<string, number> = {}
  for (const child of parents.keys()) {
    let ancestor = child
    while (ancestor && ancestor !== pid) ancestor = parents.get(ancestor)!
    if (ancestor !== pid) continue
    const status = await readFile(`/proc/${child}/status`, 'utf8').catch(
      () => '',
    )
    const hwm = /^VmHWM:\s+(\d+) kB$/m.exec(status)
    if (!hwm) continue
    // Chromium rewrites its processes' command lines with spaces.
    const args = (await readFile(`/proc/${child}/cmdline`, 'utf8')).split(
      /[\0 ]/,
    )
    const type =
      args.find((arg) => arg.startsWith('--utility-sub-type=')) ??
      args.find((arg) => arg.startsWith('--type=')) ??
      /^Name:\s+(.*)$/m.exec(status)![1]!
    const mib = Math.round(Number(hwm[1]) / 1024)
    peaks[type] = Math.max(peaks[type] ?? 0, mib)
  }
  return peaks
}

// Chromium and WebKit stream a download to disk through the service worker,
// so no process holds the decrypted file whole: a file eight times larger
// raises no process's peak memory by 64 MiB. Each download runs in a browser
// of its own. Firefox saves a Blob: it holds a download streamed this way
// in memory too, and more of it, and can save one cut short as if whole once
// it stops an idle worker (D015).
test('a streamed download holds no whole copy of the file in memory', async ({
  playwright,
  browserName,
  baseURL,
  launchOptions,
}) => {
  test.skip(process.platform !== 'linux', 'peak memory comes from /proc')
  test.skip(browserName === 'firefox', 'Firefox saves a Blob (D015)')
  test.setTimeout(900_000)
  const dir = await mkdtemp(join(tmpdir(), 'vault-share-'))
  try {
    const uploader = await playwright.chromium.launch()
    const shares = []
    for (const mib of [64, 512]) {
      const path = join(dir, `${mib}.bin`)
      await writeRandomFile(path, mib)
      const page = await uploader.newPage({ baseURL, ignoreHTTPSErrors: true })
      await firstLoad(page, '/')
      await page.setInputFiles('input[type=file]', path)
      await submit(page, page.getByText('Your link is ready'))
      const link = await page.locator('.share-link code').first().textContent()
      shares.push({ mib, path, link: link! })
      await page.close()
    }
    await uploader.close()
    // WebKit takes a service worker's download as fast as the page supplies
    // it and holds in memory what it has not yet written to disk (WebKit bug
    // 327657). Over a network slower than its writes nothing piles up, so
    // WebKit downloads through a proxy that passes 8 MiB a second.
    const proxy = browserName === 'webkit' ? await slowProxy(8) : undefined
    const downloads = []
    for (const { mib, path, link } of shares) {
      const server = await playwright[browserName].launchServer({
        ...launchOptions,
        ...(proxy && {
          proxy: {
            server: `http://127.0.0.1:${(proxy.address() as AddressInfo).port}`,
          },
        }),
      })
      const browser = await playwright[browserName].connect(server.wsEndpoint())
      const page = await browser.newPage({ ignoreHTTPSErrors: true })
      await page.addInitScript(() => {
        delete (globalThis as { showSaveFilePicker?: unknown })
          .showSaveFilePicker
      })
      await firstLoad(page, link)
      const [file] = await Promise.all([
        page.waitForEvent('download'),
        page.getByRole('button', { name: 'Download' }).click(),
      ])
      expect(new URL(file.url()).pathname).toMatch(/^\/dl\//)
      expect(await sha256(await file.createReadStream())).toBe(
        await sha256(createReadStream(path)),
      )
      downloads.push({
        mib,
        peaks: await peakMemoryUnder(server.process().pid!),
      })
      await browser.close()
      await server.close()
    }
    proxy?.close()
    const [small, large] = downloads
    for (const { mib, peaks } of downloads)
      console.log(`peak MiB, ${mib} MiB download: ${JSON.stringify(peaks)}`)
    for (const [type, peak] of Object.entries(large!.peaks))
      expect(peak - (small!.peaks[type] ?? 0), type).toBeLessThan(64)
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})

test('a streamed download falls back to a Blob without a service worker', async ({
  page,
  browser,
  baseURL,
}) => {
  const content = randomBytes(200_000)
  const { link } = await share(page, 'photos.zip', content)
  const context = await browser.newContext({
    baseURL,
    ignoreHTTPSErrors: true,
    serviceWorkers: 'block',
  })
  await context.addInitScript(() => {
    delete (globalThis as { showSaveFilePicker?: unknown }).showSaveFilePicker
  })
  const recipient = await context.newPage()
  await firstLoad(recipient, link)
  const [file] = await Promise.all([
    recipient.waitForEvent('download'),
    recipient.getByRole('button', { name: 'Download' }).click(),
  ])
  expect(file.url()).toMatch(/^blob:/)
  expect((await readFile(await file.path())).equals(content)).toBe(true)
  await context.close()
})

// Safari before 15.4 has service workers but neither of these.
test('a streamed download falls back to a Blob without Web Locks', async ({
  page,
  context,
}) => {
  const content = randomBytes(200_000)
  const { link } = await share(page, 'photos.zip', content)
  await context.addInitScript(() => {
    delete (Object.getPrototypeOf(navigator) as { locks?: unknown }).locks
    delete (Object.getPrototypeOf(crypto) as { randomUUID?: unknown })
      .randomUUID
  })
  const recipient = await context.newPage()
  await firstLoad(recipient, link)
  const [file] = await Promise.all([
    recipient.waitForEvent('download'),
    recipient.getByRole('button', { name: 'Download' }).click(),
  ])
  expect(file.url()).toMatch(/^blob:/)
  expect((await readFile(await file.path())).equals(content)).toBe(true)
})

test('without streamed request bodies an upload goes up whole', async ({
  page,
  context,
}) => {
  // Firefox's fetch, which cannot stream a request body: it never reads
  // duplex and sends the stream's text.
  await page.addInitScript(() => {
    const Native = Request
    globalThis.Request = class extends Native {
      constructor(input: string | URL | Request, init?: RequestInit) {
        super(
          input,
          init?.body instanceof ReadableStream
            ? { method: init.method, body: String(init.body) }
            : init,
        )
      }
    }
  })
  const content = randomBytes(3 << 20)
  await page.goto('/')
  const put = page.waitForRequest((r) => r.method() === 'PUT')
  const { link } = await createLink(page, 'whole.bin', content)
  // A Blob goes up with its length, a stream without one.
  expect((await (await put).allHeaders())['content-length']).toBeDefined()

  const recipient = await context.newPage()
  await recipient.goto(link)
  expect((await download(recipient)).equals(content)).toBe(true)
})

test('a file can allow several downloads', async ({ page, context }) => {
  const content = randomBytes(1_000)
  const { link } = await share(page, 'notes.txt', content, { downloads: 2 })
  // Each visit is a fresh page, as when the recipient opens the link again.
  for (const left of ['2 downloads left', 'Last download']) {
    const visit = await context.newPage()
    await visit.goto(link)
    await expect(visit.getByText(left)).toBeVisible()
    expect((await download(visit)).equals(content)).toBe(true)
    await visit.close()
  }
  const late = await context.newPage()
  await late.goto(link)
  await expect(late.getByText(gone)).toBeVisible()
})

test('several files go up as one zip that unzip opens', async ({
  page,
  context,
}) => {
  const files = [
    {
      name: 'report.pdf',
      mimeType: 'application/pdf',
      buffer: randomBytes(100_000),
    },
    { name: 'photo.jpg', mimeType: 'image/jpeg', buffer: randomBytes(3_000) },
  ]
  await firstLoad(page, '/')
  await page.setInputFiles('input[type=file]', files)
  const name = 'report.pdf and 1 more.zip'
  await expect(page.getByText(name)).toBeVisible()
  await submit(page, page.getByText('Your link is ready'))
  const link = await page.locator('.share-link code').first().textContent()

  const recipient = await context.newPage()
  await firstLoad(recipient, link!)
  await expect(recipient.getByRole('heading', { name })).toBeVisible()
  const zip = await download(recipient)
  const dir = await mkdtemp(join(tmpdir(), 'vault-share-'))
  try {
    await writeFile(join(dir, 'share.zip'), zip)
    execFileSync('unzip', ['-q', 'share.zip', '-d', 'out'], { cwd: dir })
    expect((await readdir(join(dir, 'out'))).sort()).toEqual([
      'photo.jpg',
      'report.pdf',
    ])
    for (const file of files) {
      const unpacked = await readFile(join(dir, 'out', file.name))
      expect(unpacked.equals(file.buffer), file.name).toBe(true)
    }
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})

test('a password protects the link', async ({ page, context }) => {
  const content = randomBytes(5_000)
  const { link } = await share(page, 'keys.txt', content, {
    password: 'correct horse battery',
  })
  const recipient = await context.newPage()
  await recipient.goto(link)
  await expect(
    recipient.getByText('This file is password protected'),
  ).toBeVisible()
  await recipient.getByLabel('Password').fill('wrong guess')
  await recipient.getByRole('button', { name: 'Unlock' }).click()
  await expect(recipient.getByText('Wrong password. Try again.')).toBeVisible({
    timeout: 30_000,
  })
  await recipient.getByLabel('Password').fill('correct horse battery')
  await recipient.getByRole('button', { name: 'Unlock' }).click()
  expect((await download(recipient)).equals(content)).toBe(true)
})

test('a password field left empty shares without a password', async ({
  page,
  context,
}) => {
  const content = randomBytes(1_000)
  const { link } = await share(page, 'plain.txt', content, { password: '' })
  expect(new URL(link).hash).toMatch(/^#[A-Za-z0-9_-]{22}$/)
  const recipient = await context.newPage()
  await recipient.goto(link)
  expect((await download(recipient)).equals(content)).toBe(true)
})

test('the next file does not inherit the last password', async ({
  page,
  context,
}) => {
  const first = await share(page, 'sealed.txt', randomBytes(1_000), {
    password: 'correct horse battery',
  })
  await page.getByRole('button', { name: 'Share another file' }).click()
  const content = randomBytes(1_000)
  const { link } = await createLink(page, 'open.txt', content)
  expect(new URL(link).hash).toMatch(/^#[A-Za-z0-9_-]{22}$/)
  const recipient = await context.newPage()
  await recipient.goto(link)
  expect((await download(recipient)).equals(content)).toBe(true)

  const owner = await context.newPage()
  await owner.goto(first.deleteLink)
  await owner.getByRole('button', { name: 'Delete file' }).click()
  await expect(owner.getByText('The share link no longer works.')).toBeVisible()
})

test('the delete link removes the file', async ({ page, context }) => {
  const { link, deleteLink } = await share(
    page,
    'draft.docx',
    randomBytes(2_000),
  )
  const owner = await context.newPage()
  await owner.goto(deleteLink)
  await owner.getByRole('button', { name: 'Delete file' }).click()
  await expect(owner.getByText('The share link no longer works.')).toBeVisible()
  const recipient = await context.newPage()
  await recipient.goto(link)
  await expect(recipient.getByText(gone)).toBeVisible()
})

// A 200,000-byte file is three full records of 65,536 bytes after the
// 21-byte header, and a last record of 3,460. Each damage leaves at least
// one valid record in front of the error, so plaintext reaches the sink
// before decryption fails.
const RECORD = 65_536
const HEADER = 21
const damages: [string, (body: Buffer) => Buffer][] = [
  ['no last record', (body) => body.subarray(0, HEADER + 3 * RECORD)],
  [
    'data after the last record',
    (body) => Buffer.concat([body, Buffer.alloc(16)]),
  ],
  [
    'a changed byte in the third record',
    (body) => {
      const out = Buffer.from(body)
      out[HEADER + 2 * RECORD + 100]! ^= 1
      return out
    },
  ],
]
const unchanged = (body: Buffer) => body

/** Opens the link with the ciphertext the server sends passed through damage. */
async function openDamaged(
  page: Page,
  link: string,
  damage: (body: Buffer) => Buffer,
) {
  await page.route('**/api/v1/files/*/content?*', async (route) => {
    const response = await route.fetch()
    const headers = response.headers()
    delete headers['content-length']
    await route.fulfill({
      response,
      headers,
      body: damage(await response.body()),
    })
  })
  await firstLoad(page, link)
}

/** What the browser's own download ended for: it does not say which (D015). */
const cancelledOrFull =
  'The download was cancelled, or there is not enough space on this device to save the file.'

/** What follows the cause of a failed streamed download (D015). */
const kept =
  'The browser may have kept an incomplete part of the file in your downloads folder. Delete it.'

async function expectDiscarded(
  page: Page,
  message = 'The file could not be decrypted. The download was discarded.',
) {
  await expect(page.getByText('Download failed')).toBeVisible()
  await expect(page.getByText(message)).toBeVisible()
}

/**
 * Holds back the ciphertext of the next download in page until letThrough
 * passes on its first bytes; the rest never arrives.
 */
async function holdContent(page: Page) {
  await page.evaluate(() => {
    let allow!: (bytes: number) => void
    const allowed = new Promise<number>((resolve) => (allow = resolve))
    const native = globalThis.fetch
    Object.assign(globalThis, { letThrough: allow })
    let held = false
    globalThis.fetch = async (input, init) => {
      const response = await native(input, init)
      if (held || !String(input).includes('/content?')) return response
      held = true
      const reader = response.body!.getReader()
      let sent = 0
      const body = new ReadableStream<Uint8Array>({
        async pull(controller) {
          const limit = await allowed
          if (sent >= limit) return new Promise<void>(() => {})
          const { done, value } = await reader.read()
          if (done) return controller.close()
          controller.enqueue(value.subarray(0, limit - sent))
          sent += value.length
        },
      })
      return new Response(body, response)
    }
  })
}

function letThrough(page: Page, bytes = Infinity) {
  return page.evaluate(
    (bytes) =>
      (globalThis as unknown as { letThrough(bytes: number): void }).letThrough(
        bytes,
      ),
    bytes,
  )
}

/**
 * Downloads a damaged file. Firefox, which saves a Blob, offers no download.
 * In Chromium and WebKit the service worker's download starts, then the
 * damaged content arrives and the download fails.
 */
async function downloadDamaged(page: Page, browserName: string, name: string) {
  await holdContent(page)
  const downloads: Download[] = []
  page.on('download', (download) => downloads.push(download))
  await page.getByRole('button', { name: 'Download' }).click()
  if (browserName !== 'firefox')
    await expect.poll(() => downloads.length, name).toBe(1)
  await letThrough(page)
  if (browserName === 'firefox') await expectDiscarded(page)
  else await expectDiscarded(page, `The file could not be decrypted. ${kept}`)
  if (browserName === 'firefox') expect(downloads, name).toHaveLength(0)
  else expect(await downloads[0]!.failure(), name).not.toBeNull()
}

test('a damaged download is never saved whole', async ({
  page,
  context,
  browserName,
}) => {
  const content = randomBytes(200_000)
  const { link } = await share(page, 'photos.zip', content, { downloads: 4 })
  for (const [name, damage] of damages) {
    const visit = await context.newPage()
    await openDamaged(visit, link, damage)
    await downloadDamaged(visit, browserName, name)
    await visit.close()
  }
  // The same route without damage delivers the file, so the failures above
  // come from the damage alone.
  const visit = await context.newPage()
  await openDamaged(visit, link, unchanged)
  expect((await download(visit)).equals(content)).toBe(true)
})

test('a damaged download written to disk is aborted, never committed', async ({
  page,
  context,
}) => {
  const content = randomBytes(200_000)
  const { link } = await share(page, 'photos.zip', content, { downloads: 4 })
  const attempts = [...damages, ['no damage', unchanged] as const]
  for (const [name, damage] of attempts) {
    const visit = await context.newPage()
    await openDamaged(visit, link, damage)
    // A save dialog whose file records what reaches it, installed after the
    // page loads so the beforeEach removal of the API does not undo it.
    await visit.evaluate(() => {
      const file = { bytes: [] as number[], closed: false, aborted: false }
      Object.assign(globalThis, {
        savedFile: file,
        showSaveFilePicker: async () => ({
          createWritable: async () =>
            new WritableStream<Uint8Array>({
              write(chunk) {
                file.bytes.push(...chunk)
              },
              close() {
                file.closed = true
              },
              abort() {
                file.aborted = true
              },
            }),
        }),
      })
    })
    await visit.getByRole('button', { name: 'Download' }).click()
    if (damage === unchanged) {
      await expect(visit.getByText('Saved to your device.')).toBeVisible()
    } else {
      await expectDiscarded(visit)
    }
    const file = await visit.evaluate(
      () =>
        (
          globalThis as unknown as {
            savedFile: { bytes: number[]; closed: boolean; aborted: boolean }
          }
        ).savedFile,
    )
    if (damage === unchanged) {
      expect(file).toMatchObject({ closed: true, aborted: false })
      expect(Buffer.from(file.bytes).equals(content)).toBe(true)
    } else {
      expect(file, name).toMatchObject({ closed: false, aborted: true })
      // Plaintext of the valid records had reached the file before the error.
      expect(file.bytes.length, name).toBeGreaterThan(0)
      expect(file.bytes.length, name).toBeLessThan(content.length)
    }
    await visit.close()
  }
})

test('a damaged download that used up the link says so, with no retry', async ({
  page,
  context,
  browserName,
}) => {
  // One download, the default: spending it on a damaged file must still
  // report the damage, and not offer a retry the server would refuse.
  const content = randomBytes(200_000)
  const { link } = await share(page, 'photos.zip', content)
  const visit = await context.newPage()
  const [name, damage] = damages[2]!
  await openDamaged(visit, link, damage)
  await downloadDamaged(visit, browserName, name)
  await expect(visit.getByText('No downloads are left')).toBeVisible()
  await expect(visit.getByRole('button', { name: 'Try again' })).toHaveCount(0)
})

// The content stops after its third record, so the download is in progress
// when the page goes away.
test('a streamed download fails when its page closes', async ({
  page,
  context,
  browserName,
}) => {
  test.skip(browserName === 'firefox', 'Firefox saves a Blob (D015)')
  const { link } = await share(page, 'notes.bin', randomBytes(1 << 20))
  const visit = await context.newPage()
  await firstLoad(visit, link)
  await holdContent(visit)
  const [download] = await Promise.all([
    visit.waitForEvent('download'),
    visit.getByRole('button', { name: 'Download' }).click(),
  ])
  await letThrough(visit, HEADER + 3 * RECORD)
  await expect(visit.getByRole('progressbar')).not.toHaveAttribute(
    'aria-valuenow',
    '0',
  )
  await visit.close()
  expect(await download.failure()).not.toBeNull()
})

// Unregistering makes Chromium's worker redundant at once, as a newer one
// taking over does; WebKit keeps it until the download ends.
test('a streamed download fails when its service worker is replaced', async ({
  page,
  context,
  browserName,
}) => {
  test.skip(browserName !== 'chromium', 'only Chromium replaces it at once')
  const content = randomBytes(1 << 20)
  const { link } = await share(page, 'notes.bin', content, { downloads: 2 })
  const visit = await context.newPage()
  await firstLoad(visit, link)
  await holdContent(visit)
  const [download] = await Promise.all([
    visit.waitForEvent('download'),
    visit.getByRole('button', { name: 'Download' }).click(),
  ])
  await letThrough(visit, HEADER + 3 * RECORD)
  await expect(visit.getByRole('progressbar')).not.toHaveAttribute(
    'aria-valuenow',
    '0',
  )
  await visit.evaluate(
    "navigator.serviceWorker.getRegistration('/dl/').then((r) => r.unregister())",
  )
  await expectDiscarded(visit, `The connection was interrupted. ${kept}`)
  expect(await download.failure()).not.toBeNull()
  // The page asks for the worker afresh, so trying again works.
  await visit.getByRole('button', { name: 'Try again' }).click()
  await expect(visit.getByText('Downloaded.')).toBeVisible()
})

// A browser can stop the worker that feeds a download while it runs, as
// WebKit does when a record reaches a download already cancelled (D015);
// Chromium stops it here on request.
test('a streamed download fails when its service worker stops', async ({
  page,
  context,
  browserName,
}) => {
  test.skip(browserName !== 'chromium', 'only Chromium stops it on request')
  const { link } = await share(page, 'notes.bin', randomBytes(1 << 20))
  const visit = await context.newPage()
  await firstLoad(visit, link)
  await holdContent(visit)
  const [download] = await Promise.all([
    visit.waitForEvent('download'),
    visit.getByRole('button', { name: 'Download' }).click(),
  ])
  await letThrough(visit, HEADER + 3 * RECORD)
  await expect(visit.getByRole('progressbar')).not.toHaveAttribute(
    'aria-valuenow',
    '0',
  )
  const devtools = await context.newCDPSession(visit)
  await devtools.send('ServiceWorker.enable')
  await devtools.send('ServiceWorker.stopAllWorkers')
  await expectDiscarded(visit, `The connection was interrupted. ${kept}`)
  expect(await download.failure()).not.toBeNull()
})

test('a streamed download cancelled in the browser stops the page', async ({
  page,
  context,
  browserName,
}) => {
  test.skip(browserName === 'firefox', 'Firefox saves a Blob (D015)')
  // A name the download's header must encode.
  const name = "Notes (final) résumé's.bin"
  const { link } = await share(page, name, randomBytes(1 << 20))
  const visit = await context.newPage()
  await firstLoad(visit, link)
  await holdContent(visit)
  const [download] = await Promise.all([
    visit.waitForEvent('download'),
    visit.getByRole('button', { name: 'Download' }).click(),
  ])
  // WebKit on Linux, as Playwright 1.65 builds it, turns the spaces in the
  // name of any download into underscores, and WebKit on macOS gives the
  // name with its accents decomposed.
  expect(download.suggestedFilename().normalize()).toBe(
    browserName === 'webkit' && process.platform === 'linux'
      ? name.replaceAll(' ', '_')
      : name,
  )
  await letThrough(visit, HEADER + 3 * RECORD)
  // WebKit ends the process of the worker when a record the worker sent
  // reaches the download after it was cancelled, and loads every page of
  // that process again (D015). Where that is another page, as the one that
  // shared the file can be, this page says the download was interrupted;
  // where it is this page, the page starts afresh and cannot say so. The
  // test navigates no further, so any navigation from here on is the
  // browser's.
  let reloaded = ''
  visit.on('framenavigated', (frame) => {
    if (frame === visit.mainFrame()) reloaded ||= frame.url()
  })
  await download.cancel()
  const cancelled = visit.getByText(`${cancelledOrFull} ${kept}`)
  const stopped = visit.getByText(`The connection was interrupted. ${kept}`)
  await expect
    .poll(
      async () => reloaded !== '' || (await cancelled.or(stopped).isVisible()),
    )
    .toBe(true)
  if (browserName === 'webkit' && (reloaded || (await stopped.isVisible()))) {
    test.info().annotations.push({
      type: 'webkit stopped the worker',
      description: reloaded
        ? `WebKit loaded ${reloaded} again after the download was cancelled`
        : 'The page said the download was interrupted',
    })
  } else {
    await expect(cancelled).toBeVisible()
  }
  expect(await download.failure()).not.toBeNull()
})

// Once the page has handed every byte let through to the download, no record
// is on its way to it, so WebKit keeps the worker too and every engine must
// say that the download was cancelled.
test('a streamed download cancelled once its progress stops says so', async ({
  page,
  context,
  browserName,
}) => {
  test.skip(browserName === 'firefox', 'Firefox saves a Blob (D015)')
  const { link } = await share(page, 'notes.bin', randomBytes(1 << 20))
  const visit = await context.newPage()
  await firstLoad(visit, link)
  await holdContent(visit)
  const [download] = await Promise.all([
    visit.waitForEvent('download'),
    visit.getByRole('button', { name: 'Download' }).click(),
  ])
  await letThrough(visit, HEADER + 3 * RECORD)
  // 1 MiB of plaintext makes 1,048,886 bytes of ciphertext, of which those
  // let through are 19%. The bar gets there as the page reads the bytes; a
  // second later it has decrypted them and handed them on.
  await expect(visit.getByRole('progressbar')).toHaveAttribute(
    'aria-valuenow',
    '19',
  )
  await visit.waitForTimeout(1_000)
  await download.cancel()
  await expectDiscarded(visit, `${cancelledOrFull} ${kept}`)
  expect(await download.failure()).not.toBeNull()
})

test('a link without its key is refused before anything is fetched', async ({
  page,
}) => {
  const api: string[] = []
  page.on('request', (r) => {
    if (new URL(r.url()).pathname.startsWith('/api/')) api.push(r.url())
  })
  await page.goto(`/f/${randomBytes(16).toString('base64url')}`)
  await expect(page.getByText('This link is incomplete')).toBeVisible()
  // A request sent after the message appears must be caught too.
  await page.waitForLoadState('networkidle')
  expect(api).toEqual([])
})

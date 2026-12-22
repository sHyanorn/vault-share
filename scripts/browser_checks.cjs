#!/usr/bin/env node
// Browser-side security checks against a local vault-share instance, in
// headless Chromium through Playwright: the key never leaves the fragment,
// the CSP and frame-ancestors hold, and file names render as text.
//
//   node scripts/browser_checks.cjs https://localhost [screenshot dir]
//
// Needs the playwright package and its Chromium on the module path: after
// npm ci and npx playwright install chromium in web/, NODE_PATH=web/node_modules.
// Certificates are not verified here; scripts/blackbox.py checks TLS. CI runs
// these checks on every push.
'use strict'

const crypto = require('node:crypto')
const fs = require('node:fs')
const http = require('node:http')
const path = require('node:path')
const { chromium } = require('playwright')

const base = new URL(process.argv[2] ?? 'https://localhost').origin
const shots = process.argv[3]
const counts = { PASS: 0, FAIL: 0 }

function ok(cond, what, detail = '') {
  const status = cond ? 'PASS' : 'FAIL'
  counts[status]++
  console.log(`${status}  ${what}${!cond && detail ? `  (${detail})` : ''}`)
}

async function shot(page, name) {
  if (!shots) return
  await page.waitForFunction(() => document.getAnimations().every((a) => a.playState !== 'running'))
  await page.screenshot({ path: path.join(shots, name) })
}

// Request bodies, taken by interception: Playwright reports none for a Blob
// sent by XHR. Interception sees none for a stream sent by fetch, the upload's
// path in Chromium (D015), so the page hands over each chunk of such a body,
// by URL, as the request takes it. The pull-based wrapper reads nothing ahead
// of the request, so a stream refused over HTTP/1.1 still falls back.
const bodies = new WeakMap()
const streamed = new Map()

async function captureBodies(context) {
  await context.exposeBinding('streamedChunk', (_, url, chunk) =>
    streamed.set(url, Buffer.concat([streamed.get(url) ?? Buffer.alloc(0), Buffer.from(chunk)])))
  await context.addInitScript(() => {
    const send = window.fetch
    window.fetch = async (input, init) => {
      if (!(init?.body instanceof ReadableStream)) return send(input, init)
      const url = new URL(input, location.href).href
      // A request refused before its first byte has an empty body.
      await window.streamedChunk(url, new Uint8Array())
      const reader = init.body.getReader()
      const body = new ReadableStream({
        async pull(controller) {
          const { done, value } = await reader.read()
          if (done) return controller.close()
          await window.streamedChunk(url, value)
          controller.enqueue(value)
        },
        cancel: (reason) => reader.cancel(reason),
      }, { highWaterMark: 0 })
      return send(input, { ...init, body })
    }
  })
  await context.route('**/*', (route) => {
    bodies.set(route.request(), route.request().postDataBuffer())
    return route.fallback()
  })
}

// Every request the browser sends from now on, with headers and body.
function record(context) {
  const requests = []
  context.on('request', (req) => requests.push(req))
  return async () =>
    Promise.all(
      requests.map(async (req) => ({
        method: req.method(),
        url: req.url(),
        headers: await req.allHeaders().catch(() => req.headers()),
        body: bodies.get(req) ?? streamed.get(req.url()) ?? null,
      })),
    )
}

function missingBodies(requests) {
  return requests.filter((r) => ['POST', 'PUT'].includes(r.method) && !r.body)
}

// The forms bytes take inside a larger text value: hex, and base64 or
// base64url at each of the three alignments, cut to the characters that do
// not depend on the neighbouring bytes.
function byteForms(bytes) {
  const forms = [bytes.toString('hex'), bytes.toString('hex').toUpperCase()]
  for (const shift of [0, 1, 2]) {
    const padded = Buffer.concat([Buffer.alloc(shift), bytes])
    const skip = [0, 2, 3][shift]
    const tail = padded.length % 3 ? 1 : 0
    for (const encoding of ['base64url', 'base64']) {
      const text = padded.toString(encoding).replace(/=+$/, '')
      forms.push(text.slice(skip, text.length - tail))
    }
  }
  return forms
}

function decoded(text) {
  try {
    return decodeURIComponent(text.replace(/\+/g, ' '))
  } catch {
    return ''
  }
}

// Where a secret shows up in the recorded requests: raw, percent- or
// form-encoded, hex or base64. Text secrets are searched as their UTF-8 bytes too.
function findLeaks(requests, secrets) {
  const found = []
  for (const req of requests) {
    const body = req.body ?? Buffer.alloc(0)
    const fields = [req.url, ...Object.values(req.headers), body.toString('latin1')]
    const text = [...fields, ...fields.map(decoded)].join('\n')
    for (const { label, bytes, value } of secrets) {
      const raw = bytes ?? Buffer.from(value)
      const forms = [...(value ? [value] : []), ...byteForms(raw)]
      if (forms.some((f) => text.includes(f)) || body.includes(raw))
        found.push(`${label} in ${req.method} ${new URL(req.url).pathname}`)
    }
  }
  return found
}

// The key tree of web/src/crypto/keys.ts, recomputed outside the browser.
function deriveKeys(secret) {
  const key = (label) =>
    Buffer.from(crypto.hkdfSync('sha256', secret, Buffer.alloc(0), `vault-share/${label}`, 32))
  return { fileKey: key('file'), metaKey: key('meta'), authKey: key('auth') }
}

// The checks share the client's create budget with the tests that ran before
// them. It refills one file in 6 s, so a refused create is sent again.
async function createLink(page, done) {
  await page.getByRole('button', { name: 'Create link' }).click()
  const spent = page.getByText(/^Too many uploads from your network/)
  for (;;) {
    await page.getByText(done).or(spent).waitFor({ timeout: 60_000 })
    if (!(await spent.isVisible())) return
    await page.waitForTimeout(6_500)
    await page.getByRole('button', { name: 'Try again' }).click()
    await spent.waitFor({ state: 'hidden' })
  }
}

async function upload(page, name, content, password) {
  await page.goto(base + '/')
  await page.setInputFiles('input[type=file]', { name, mimeType: 'text/html', buffer: content })
  if (password) {
    await page.getByRole('button', { name: 'Add a password' }).click()
    await page.getByLabel('Password').fill(password)
  }
  await createLink(page, 'Your link is ready')
  return page.locator('.share-link code').first().textContent()
}

async function checkFragment(context) {
  const requests = record(context)
  const page = await context.newPage()
  const dialogs = []
  context.on('dialog', (d) => dialogs.push(d.message()) && d.dismiss())
  const name = '<img src=x onerror=alert(document.domain)>.html'
  const content = crypto.randomBytes(200_000) // several 64 KiB records
  const link = await upload(page, name, content)
  await shot(page, 'upload-link-ready.png')
  const fragment = new URL(link).hash.slice(1)
  const secret = Buffer.from(fragment, 'base64url')
  ok(secret.length === 16, 'the share link carries a 16-byte key in the fragment')

  const recipient = await context.newPage()
  await recipient.goto(link)
  const button = recipient.getByRole('button', { name: 'Download' })
  await button.waitFor()
  // Characters that are invalid in file names (<>:"/\\|?*) become underscores
  // before React renders the name as text.
  const title = await recipient.locator('.hero h1').textContent()
  ok(title === name.replace(/[\\/:*?"<>|]/g, '_'), 'a file name made of markup is shown as plain text', title)
  ok((await recipient.locator('img[src="x"]').count()) === 0, 'no element is created from the file name')
  await shot(recipient, 'file-name-as-text.png')
  const [download] = await Promise.all([recipient.waitForEvent('download'), button.click()])
  const saved = fs.readFileSync(await download.path())
  ok(saved.equals(content), 'the download decrypts to the original bytes')
  // Until the server has the confirmation, the browser asks before a reload.
  await recipient.getByText('Downloaded.').waitFor()
  await recipient.reload()
  await recipient.getByText('This file is no longer available').waitFor()
  ok(true, 'after its one permitted download the link shows the file as gone')
  await shot(recipient, 'link-after-burn.png')
  ok(dialogs.length === 0, 'no script ran from the file name', dialogs.join(', '))

  const sent = await requests()
  const missing = missingBodies(sent)
  ok(missing.length === 0, `every request body was captured, the ${content.length}-byte upload included`,
    missing.map((r) => `${r.method} ${new URL(r.url).pathname}`).join(', '))
  const keys = deriveKeys(secret)
  const leaks = findLeaks(sent, [
    { label: 'fragment', value: fragment },
    { label: 'secret', bytes: secret },
    { label: 'file key', bytes: keys.fileKey },
    { label: 'metadata key', bytes: keys.metaKey },
    { label: 'file name', value: name },
    { label: 'plaintext', bytes: content.subarray(100_000, 100_064) },
  ])
  const api = sent.filter((r) => r.url.startsWith(base + '/api/'))
  ok(api.length >= 5 && leaks.length === 0,
    `none of ${sent.length} requests (${api.length} to the API) carries the fragment, the secret, the file or metadata key, the file name or the plaintext`,
    leaks.join('; '))
  const authUses = findLeaks(sent, [{ label: 'auth key', bytes: keys.authKey }])
  ok(authUses.length === 1 && authUses[0] === 'auth key in POST /api/v1/files',
    'the auth key reaches the server once, in the create request, as designed', authUses.join('; '))
  const referers = sent.filter((r) => r.headers.referer)
  ok(referers.length === 0, 'no request carries a Referer header', referers.map((r) => r.url).join(', '))
  await page.close()
  await recipient.close()
}

async function checkPassword(context) {
  const requests = record(context)
  const page = await context.newPage()
  const password = 'correct horse battery staple'
  const link = await upload(page, 'notes.txt', crypto.randomBytes(1000), password)
  const deleteLink = new URL(await page.locator('.share-link code').nth(1).textContent())
  const fragment = new URL(link).hash.slice(1)
  ok(Buffer.from(fragment, 'base64url').length === 60, 'a protected link carries the 60-byte wrapped secret instead')
  const recipient = await context.newPage()
  await recipient.goto(link)
  await recipient.getByText('This file is password protected').waitFor()
  const before = (await requests()).length
  await recipient.getByLabel('Password').fill('wrong guess')
  await recipient.getByRole('button', { name: 'Unlock' }).click()
  await recipient.getByText('Wrong password. Try again.').waitFor({ timeout: 30_000 })
  ok((await requests()).length === before, 'a wrong password is rejected in the browser without contacting the server')
  await shot(recipient, 'password-wrong.png')
  await recipient.getByLabel('Password').fill(password)
  await recipient.getByRole('button', { name: 'Unlock' }).click()
  await recipient.getByRole('button', { name: 'Download' }).waitFor({ timeout: 30_000 })
  ok(true, 'the right password unlocks the share')
  const sent = await requests()
  const leaks = findLeaks(sent, [
    { label: 'password', value: password },
    { label: 'wrapped secret', value: fragment },
    { label: 'wrapped secret', bytes: Buffer.from(fragment, 'base64url') },
  ])
  ok(missingBodies(sent).length === 0 && leaks.length === 0, 'neither the password nor the wrapped secret is sent',
    leaks.join('; '))
  const id = deleteLink.pathname.split('/').pop()
  const removed = await context.request.delete(`${base}/api/v1/files/${id}`, {
    headers: { Authorization: `Bearer ${deleteLink.hash.slice(1)}` },
  })
  ok(removed.status() === 204, 'the delete link removes the share', String(removed.status()))
  await page.close()
  await recipient.close()
}

async function checkCSP(context) {
  const page = await context.newPage()
  await page.goto(base + '/')
  const result = await page.evaluate(async () => {
    const violations = []
    document.addEventListener('securitypolicyviolation', (e) => violations.push(e.violatedDirective))
    document.body.insertAdjacentHTML('beforeend', '<img src="/missing.png" onerror="window.__handler = 1">')
    const inline = document.createElement('script')
    inline.textContent = 'window.__inline = 1'
    document.body.append(inline)
    const remote = document.createElement('script')
    remote.src = 'https://attacker.example/x.js'
    document.body.append(remote)
    const frame = document.createElement('iframe')
    frame.src = 'javascript:parent.__frame = 1'
    document.body.append(frame)
    // Code evaluated through DevTools is exempt from the page's CSP, so the
    // string is compiled later by a timer, as page code would.
    setTimeout('window.__timer = 1', 0)
    await new Promise((resolve) => setTimeout(resolve, 1500))
    return {
      ran: ['__handler', '__inline', '__frame', '__timer'].filter((k) => k in window),
      violations: [...new Set(violations)].sort(),
    }
  })
  ok(result.ran.length === 0, 'injected handlers, inline and remote scripts, javascript: URLs and string timers do not run',
    result.ran.join(', '))
  ok(['script-src', 'script-src-attr', 'script-src-elem'].every((d) => result.violations.includes(d)),
    `the browser reports violations of ${result.violations.join(', ')}`)
  await page.close()
}

// A create request for a one-download file with random metadata.
function createBody(size, authKey = crypto.randomBytes(32)) {
  return {
    size,
    meta: crypto.randomBytes(40).toString('base64url'),
    auth_key: authKey.toString('base64url'),
    expires_in: 3600,
    max_downloads: 1,
  }
}

// Uploaded bytes are never executable in the app's origin, even when they are
// a script: the content endpoint answers application/octet-stream with nosniff.
async function checkUploadedScript(context) {
  const api = context.request
  const authKey = crypto.randomBytes(32)
  const payload = Buffer.from('window.__uploaded = 1;'.padEnd(64))
  const create = () => api.post(base + '/api/v1/files', { data: createBody(payload.length, authKey) })
  let created = await create()
  while (created.status() === 429) { // the budget of createLink
    await new Promise((resolve) => setTimeout(resolve, Number(created.headers()['retry-after']) * 1000))
    created = await create()
  }
  const { id, owner_token: owner } = await created.json()
  await api.put(`${base}/api/v1/files/${id}/content`, {
    data: payload,
    headers: { Authorization: `Bearer ${owner}`, 'Content-Type': 'application/octet-stream' },
  })
  const { challenge } = await (await api.get(`${base}/api/v1/files/${id}/meta`)).json()
  const signature = crypto.createHmac('sha256', authKey).update(Buffer.from(challenge, 'base64url')).digest('base64url')
  const { token } = await (await api.post(`${base}/api/v1/files/${id}/download`, { data: { challenge, signature } })).json()
  const page = await context.newPage()
  const messages = []
  page.on('console', (m) => messages.push(m.text()))
  await page.goto(base + '/')
  const ran = await page.evaluate(async (src) => {
    const script = document.createElement('script')
    script.src = src
    document.body.append(script)
    await new Promise((resolve) => setTimeout(resolve, 1500))
    return '__uploaded' in window
  }, `/api/v1/files/${id}/content?token=${token}`)
  ok(!ran && messages.some((m) => m.includes('MIME type')),
    'an uploaded script does not run in the app origin: the browser refuses its MIME type', messages.join(' | '))
  await page.close()
}

async function attackerSite(html) {
  const server = http.createServer((_, res) => res.writeHead(200, { 'Content-Type': 'text/html' }).end(html))
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
  return { server, url: `http://127.0.0.1:${server.address().port}/` }
}

async function checkFraming(context) {
  const { server, url } = await attackerSite(
    `<!doctype html><title>attacker</title><p>Framing ${base}</p><iframe src="${base}/" width="640" height="360"></iframe>`,
  )
  const page = await context.newPage()
  const messages = []
  page.on('console', (m) => messages.push(m.text()))
  await page.goto(url)
  await page.waitForTimeout(2000)
  const framed = page.frames().find((f) => f !== page.mainFrame())
  const loaded = framed ? await framed.locator('#root').count().catch(() => 0) : 0
  ok(loaded === 0, 'a page on another origin cannot frame the app', framed?.url())
  ok(messages.some((m) => m.includes("frame-ancestors 'none'")), 'the browser cites frame-ancestors when it refuses the frame')
  await shot(page, 'framing-refused.png')
  await page.close()
  server.close()
}

// The page on the other site sees no answer either way, so the server's
// status comes from the browser's network log.
async function checkCrossSite(browser) {
  const { server, url } = await attackerSite('<!doctype html><title>attacker</title>')
  const context = await browser.newContext({ ignoreHTTPSErrors: true })
  const page = await context.newPage()
  const cdp = await context.newCDPSession(page)
  await cdp.send('Network.enable')
  const seen = new Map()
  const entry = (id) => seen.get(id) ?? seen.set(id, {}).get(id)
  cdp.on('Network.requestWillBeSent', (e) => Object.assign(entry(e.requestId), { method: e.request.method, url: e.request.url }))
  cdp.on('Network.requestWillBeSentExtraInfo', (e) => {
    const name = Object.keys(e.headers).find((k) => k.toLowerCase() === 'sec-fetch-site')
    entry(e.requestId).site = name && e.headers[name]
  })
  cdp.on('Network.responseReceivedExtraInfo', (e) => (entry(e.requestId).status = e.statusCode))
  await page.goto(url)
  const body = JSON.stringify(createBody(64))
  const id = crypto.randomBytes(16).toString('base64url')
  await page.evaluate(
    async ({ base, body, id }) => {
      const quiet = (p) => p.then(() => {}, () => {})
      await quiet(fetch(`${base}/api/v1/files`, { method: 'POST', mode: 'no-cors', headers: { 'Content-Type': 'text/plain' }, body }))
      await quiet(fetch(`${base}/api/v1/files/${id}/meta`, { mode: 'no-cors' }))
    },
    { base, body, id },
  )
  await page.waitForTimeout(500)
  const api = [...seen.values()].filter((r) => r.url?.startsWith(base + '/api/'))
  for (const [method, what] of [['POST', 'create'], ['GET', 'read']]) {
    const r = api.find((x) => x.method === method)
    ok(r?.site === 'cross-site' && r?.status === 403,
      `a ${what} sent from a page on another site is refused by the server [${r?.status}, Sec-Fetch-Site ${r?.site}]`)
  }
  ok(!api.some((r) => r.method === 'OPTIONS'), 'the browser sends them without a CORS preflight')
  await context.close()
  server.close()
}

// Accounts (D026): neither the password nor anything that opens the account
// key leaves the browser, and scripts on the page cannot read the session.
async function checkAccount(browser) {
  const context = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1000, height: 700 }, deviceScaleFactor: 2 })
  await captureBodies(context)
  const requests = record(context)
  const page = await context.newPage()
  const username = `bc-${crypto.randomBytes(4).toString('hex')}`
  const password = 'correct horse battery staple'
  await page.goto(base + '/signup')
  await page.getByLabel('Username').fill(username)
  await page.getByLabel('Password').fill(password)
  await page.getByRole('button', { name: 'Create account' }).click()
  await page.getByRole('link', { name: username }).waitFor({ timeout: 60_000 })
  await page.setInputFiles('input[type=file]', { name: 'ledger.txt', mimeType: 'text/plain', buffer: crypto.randomBytes(3000) })
  await createLink(page, 'Saved to My files')
  const link = await page.locator('.share-link code').first().textContent()
  const shareSecret = Buffer.from(new URL(link).hash.slice(1), 'base64url')
  // A fresh load: the account opens again from what this browser kept.
  await page.goto(base + '/files')
  await page.getByText('ledger.txt').waitFor({ timeout: 30_000 })
  await shot(page, 'my-files.png')
  ok(true, 'after a reload My files opens the account again and shows the file name')

  // The key tree of web/src/crypto/account.ts, recomputed outside the browser.
  const sent = await requests()
  const signup = sent.find((r) => r.method === 'POST' && new URL(r.url).pathname === '/api/v1/account')
  const req = JSON.parse(signup.body.toString())
  const { argon2id } = require('hash-wasm')
  const master = Buffer.from(await argon2id({
    password: password.normalize('NFKC'), salt: Buffer.from(req.salt, 'base64url'),
    memorySize: 65536, iterations: 2, parallelism: 1, hashLength: 32, outputType: 'binary',
  }))
  const derive = (label) => Buffer.from(crypto.hkdfSync('sha256', master, Buffer.alloc(0), label, 32))
  const auth = derive('vault-share/account-auth')
  const wrap = derive('vault-share/account-wrap')
  ok(Buffer.from(req.auth, 'base64url').equals(auth), 'sign-up sends the auth secret derived from the password, as D026 has it')
  const sealed = Buffer.from(req.sealed_key, 'base64url')
  const decipher = crypto.createDecipheriv('aes-256-gcm', wrap, sealed.subarray(0, 12), { authTagLength: 16 })
  decipher.setAAD(Buffer.from('vault-share/account-key'))
  decipher.setAuthTag(sealed.subarray(sealed.length - 16))
  const accountKey = Buffer.concat([decipher.update(sealed.subarray(12, sealed.length - 16)), decipher.final()])
  const leaks = findLeaks(sent, [
    { label: 'password', value: password },
    { label: 'master key', bytes: master },
    { label: 'wrapping key', bytes: wrap },
    { label: 'account key', bytes: accountKey },
    { label: 'share secret', bytes: shareSecret },
    { label: 'file name', value: 'ledger.txt' },
  ])
  ok(missingBodies(sent).length === 0 && leaks.length === 0,
    `none of ${sent.length} requests carries the password, the master, wrapping or account key, the share secret or the file name`,
    leaks.join('; '))
  const session = (await context.cookies()).find((c) => c.name === '__Host-vault_session')
  ok(session?.httpOnly && session.secure && session.sameSite === 'Strict', 'the session cookie is HttpOnly, Secure and SameSite=Strict')
  ok((await page.evaluate(() => document.cookie)) === '', 'scripts on the page see no cookie at all')
  const stored = await page.evaluate(() => Object.entries(localStorage))
  const kept = stored.length === 1 ? Buffer.from(stored[0][1], 'base64url') : Buffer.alloc(0)
  ok(stored.length === 1 && stored[0][0] === 'vault-share/account' && kept.length === 60 && !kept.includes(accountKey.subarray(0, 8)),
    "local storage holds only the account key sealed under the session's device key", JSON.stringify(stored.map(([k]) => k)))

  await page.goto(base + '/account')
  await page.getByRole('button', { name: 'Delete account' }).click()
  await page.getByLabel('Password').fill(password)
  await page.getByRole('button', { name: 'Delete account' }).last().click()
  await page.getByText('Your account and its files are deleted.').waitFor({ timeout: 60_000 })
  const left = await page.evaluate(() => Object.keys(localStorage))
  ok(left.length === 0, 'deleting the account clears what this browser kept', left.join(', '))
  await context.close()
}

async function main() {
  const host = new URL(base).hostname
  if (!['localhost', '127.0.0.1', '[::1]'].includes(host)) {
    console.error(`${host} is not local; run these checks against a local instance`)
    process.exit(2)
  }
  if (shots) fs.mkdirSync(shots, { recursive: true })
  const browser = await chromium.launch()
  const context = await browser.newContext({
    ignoreHTTPSErrors: true,
    acceptDownloads: true,
    viewport: { width: 1000, height: 700 },
    deviceScaleFactor: 2,
  })
  // Without the save dialog the browser downloads the file, so Playwright
  // receives it decrypted.
  await context.addInitScript(() => delete window.showSaveFilePicker)
  await captureBodies(context)
  console.log(`vault-share browser checks against ${base}`)
  const ownContext = [checkCrossSite, checkAccount]
  for (const check of [checkFragment, checkPassword, checkCSP, checkUploadedScript, checkFraming, checkCrossSite, checkAccount]) {
    try {
      await check(ownContext.includes(check) ? browser : context)
    } catch (error) {
      ok(false, `${check.name} stopped`, error.message.split('\n')[0])
    }
  }
  await browser.close()
  console.log(`\n${counts.PASS} passed, ${counts.FAIL} failed`)
  process.exit(counts.FAIL ? 1 : 0)
}

main()

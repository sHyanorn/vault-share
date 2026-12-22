import { randomBytes } from 'node:crypto'
import { expect, test, type Page } from '@playwright/test'

const card = (page: Page) => page.locator('.card')

test('an invitation makes one account', async ({ page, browser }) => {
  const printed = process.env.E2E_INVITATION
  test.skip(!printed, 'E2E_INVITATION is no link of `vaultd invite`')
  // The stack may be published on another port than its own name says.
  const { hash } = new URL(printed!)
  const username = `e2e-${randomBytes(4).toString('hex')}`
  const urls: string[] = []
  page.on('request', (request) => urls.push(request.url()))

  await page.goto(`/invite${hash}`)
  await page.getByLabel('Username').fill(username)
  await page.getByLabel('Password').fill('correct horse battery staple')
  expect(new URL(page.url()).hash).toBe('')
  await page.getByRole('button', { name: 'Create account' }).click()
  await expect(page.getByRole('link', { name: username })).toBeVisible({
    timeout: 60_000,
  })
  await page.goBack()
  expect(new URL(page.url()).hash).toBe('')
  expect(urls.filter((url) => url.includes(hash.slice(1)))).toEqual([])

  const other = await browser.newContext({ ignoreHTTPSErrors: true })
  const second = await other.newPage()
  await second.goto(`/invite${hash}`)
  await expect(card(second)).toContainText('This invitation is used up.')
  await expect(second.getByLabel('Username')).toHaveCount(0)
  await other.close()
})

test('an invitation that makes no account says why', async ({ page }) => {
  const link = () => `/invite#${randomBytes(16).toString('base64url')}`
  await page.goto(link())
  await expect(card(page)).toContainText('does not know this invitation')
  await expect(page.getByLabel('Username')).toHaveCount(0)

  // Loaded again, the page no longer has the token.
  await page.reload()
  await expect(card(page)).toContainText(
    'Open the link of your invitation again.',
  )

  // Another link in the same tab changes only the fragment.
  await page.route('**/api/v1/account/invitation', (route) =>
    route.fulfill({
      status: 403,
      json: { error: { code: 'invitation_expired', message: '' } },
    }),
  )
  await page.goto(link())
  await expect(card(page)).toContainText('This invitation has expired.')
})

test('an invitation that could not be checked still shows the form', async ({
  page,
}) => {
  for (const status of [500, 429, 0]) {
    await page.route('**/api/v1/account/invitation', (route) =>
      status === 0
        ? route.abort()
        : route.fulfill({
            status,
            json: { error: { code: 'internal', message: '' } },
          }),
    )
    await page.goto('about:blank')
    await page.goto(`/invite#${randomBytes(16).toString('base64url')}`)
    await expect(page.getByLabel('Username')).toBeVisible()
  }
})

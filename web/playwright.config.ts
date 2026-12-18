import { defineConfig, devices } from '@playwright/test'

// Chromium runs every test. Firefox, which saves every download through a
// Blob, and WebKit, which streams it through the service worker as Chromium
// does without the save dialog, run the damaged-download, streamed-download
// and several-files tests when E2E_ENGINES names them.
const engines = (process.env.E2E_ENGINES ?? 'chromium').split(/\s+/)
const everyEngine = /damaged download|streamed download|several files/

// End-to-end tests drive a running stack, by default the Compose stack at
// https://localhost. Its certificate comes from Caddy's local CA, which the
// browser does not know; scripts/blackbox.py checks TLS with that CA.
export default defineConfig({
  testDir: 'e2e',
  // A share may wait up to a minute for its link.
  timeout: 120_000,
  // Every test is the same client to the server's rate limits.
  workers: 1,
  forbidOnly: Boolean(process.env.CI),
  reporter: 'list',
  use: {
    baseURL: process.env.E2E_BASE_URL ?? 'https://localhost',
    ignoreHTTPSErrors: true,
    trace: 'retain-on-failure',
  },
  projects: [
    {
      name: 'chromium',
      use: {
        ...devices['Desktop Chrome'],
        // Chromium registers no service worker from a server whose
        // certificate it does not trust, which ignoreHTTPSErrors leaves as
        // is, and would save downloads through a Blob.
        launchOptions: { args: ['--ignore-certificate-errors'] },
      },
    },
    {
      name: 'firefox',
      use: { ...devices['Desktop Firefox'] },
      grep: everyEngine,
    },
    {
      name: 'webkit',
      use: { ...devices['Desktop Safari'] },
      grep: everyEngine,
    },
  ].filter((project) => engines.includes(project.name)),
})

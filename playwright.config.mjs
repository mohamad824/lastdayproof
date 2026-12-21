// Playwright e2e for the local harness (e2e/): real frontend + real
// core engine, mocked @forge/react/@forge/bridge. NOT live Atlassian
// proof. See docs/TESTING.md.
import { defineConfig } from '@playwright/test';

export default defineConfig({
  testDir: 'e2e',
  testMatch: '**/*.spec.mjs',
  outputDir: 'e2e/artifacts/test-results',
  timeout: 30_000,
  reporter: [['list']],
  use: {
    baseURL: 'http://127.0.0.1:4173',
    headless: true,
    viewport: { width: 1280, height: 900 },
  },
  webServer: {
    command: 'node e2e/build.mjs && node e2e/serve.mjs',
    url: 'http://127.0.0.1:4173',
    reuseExistingServer: !process.env.CI,
    timeout: 60_000,
  },
});

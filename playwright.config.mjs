// Playwright e2e for the local harness (e2e/): real frontend + real
// core engine, mocked @forge/react/@forge/bridge. NOT live Atlassian
// proof. See docs/TESTING.md.
import { defineConfig } from '@playwright/test';
import { randomInt } from 'node:crypto';

// Never reuse an existing server: a stale harness left on a fixed port
// would silently serve old code and make the run flaky/meaningless.
// Each run gets its own ephemeral-range port (override with E2E_PORT
// for a reproducible run), so parallel runs cannot collide either.
const port = process.env.E2E_PORT
  ? Number(process.env.E2E_PORT)
  : randomInt(49152, 65536);
if (!Number.isInteger(port) || port < 1 || port > 65535)
  throw new Error(`invalid E2E_PORT: ${process.env.E2E_PORT}`);
// Pin the chosen port into the environment: Playwright workers
// re-evaluate this config, and must inherit the same port the
// webServer was started on instead of rolling a new random one.
process.env.E2E_PORT = String(port);
const baseURL = `http://127.0.0.1:${port}`;

export default defineConfig({
  testDir: 'e2e',
  testMatch: '**/*.spec.mjs',
  outputDir: 'e2e/artifacts/test-results',
  timeout: 30_000,
  reporter: [['list']],
  use: {
    baseURL,
    headless: true,
    viewport: { width: 1280, height: 900 },
  },
  webServer: {
    command: 'node e2e/build.mjs && node e2e/serve.mjs',
    url: baseURL,
    reuseExistingServer: false,
    env: { E2E_PORT: String(port) },
    timeout: 60_000,
  },
});

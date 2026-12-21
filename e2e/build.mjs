#!/usr/bin/env node
// Bundle the real frontend for the local Playwright harness.
// @forge/react -> semantic-DOM mock, @forge/bridge -> real-core mock.
import { build } from 'esbuild';
import { mkdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
mkdirSync(join(here, 'artifacts'), { recursive: true });
await build({
  entryPoints: [join(here, 'harness.jsx')],
  bundle: true,
  platform: 'browser',
  format: 'iife',
  jsx: 'automatic',
  outfile: join(here, 'artifacts', 'harness.js'),
  alias: {
    '@forge/react': join(here, 'mocks', 'forge-react.jsx'),
    '@forge/bridge': join(here, 'mocks', 'forge-bridge.js'),
    // engine.js imports createHash from node:crypto; shim it for the
    // browser (pure-JS SHA-256, vector-verified) so receipts hash
    // identically to production.
    'node:crypto': join(here, 'mocks', 'node-crypto.js'),
  },
  logLevel: 'info',
});

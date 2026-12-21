#!/usr/bin/env node
// Run the Auth0 free/trial kit with the M2M client secret supplied on
// stdin ONLY — never argv, env, file, chat, or log. The connector
// keypair and test-user password are generated in memory for this run;
// only the public key leaves the process (inside trustedConnector).
//
//   printf '%s' "$SECRET" | node connector/idp/run-auth0-stdin.mjs --check
//   printf '%s' "$SECRET" | node connector/idp/run-auth0-stdin.mjs --run [out.json]
//
// Env (non-secret): AUTH0_DOMAIN, AUTH0_M2M_CLIENT_ID,
// AUTH0_TEST_USER_EMAIL, SUBJECT_ACCOUNT_ID. The subject default is a
// labelled test binding, not a real Atlassian accountId.
import { randomBytes } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { freeTenantPlan, runFreeTenantProof }
  from './auth0-free-tenant-kit.mjs';
import { generateConnectorKeyPair }
  from '../../src/core/signed-evidence.js';

const mode = process.argv[2] || '--run';
const outPath = process.argv[3] || null;
// --run-token: stdin carries a short-lived Management API token minted
// by the Secure-Vault connector helper, so the client secret itself
// never reaches this process at all.
const tokenMode = mode === '--run-token';
let secret = '';
process.stdin.setEncoding('utf8');
for await (const chunk of process.stdin) secret += chunk;
secret = secret.trim();
if (!secret) {
  console.error(JSON.stringify({ ok: false,
    error: tokenMode ? 'Auth0 Management API token missing on stdin'
      : 'Auth0 M2M client secret missing on stdin' }));
  process.exit(2);
}
const keys = generateConnectorKeyPair();
const env = {
  AUTH0_DOMAIN: process.env.AUTH0_DOMAIN,
  AUTH0_CONFIRM_NON_PRODUCTION_TENANT: '1',
  AUTH0_M2M_CLIENT_ID: process.env.AUTH0_M2M_CLIENT_ID,
  ...(tokenMode
    ? { AUTH0_MANAGEMENT_API_TOKEN: secret }
    : { AUTH0_M2M_CLIENT_SECRET: secret }),
  AUTH0_TEST_USER_EMAIL: process.env.AUTH0_TEST_USER_EMAIL,
  AUTH0_TEST_USER_PASSWORD: randomBytes(24).toString('base64url'),
  SUBJECT_ACCOUNT_ID: process.env.SUBJECT_ACCOUNT_ID ||
    'lastdayproof-test-leaver',
  CONNECTOR_PRIVATE_KEY_PEM: keys.privateKey,
  CONNECTOR_PUBLIC_KEY: keys.publicKey,
};
secret = '';
if (mode === '--check') {
  const plan = freeTenantPlan(env);
  console.log(JSON.stringify({ ready: plan.ready, checks: plan.checks },
    null, 2));
  process.exit(plan.ready ? 0 : 1);
}
if (mode !== '--run' && mode !== '--run-token') {
  console.error('usage: run-auth0-stdin.mjs ' +
    '[--check|--run|--run-token] [out.json]');
  process.exit(2);
}
const result = await runFreeTenantProof(env);
const text = JSON.stringify(result, null, 2);
if (outPath) writeFileSync(outPath, text + '\n', { mode: 0o600 });
console.log(text);
process.exit(result.ok ? 0 : 1);

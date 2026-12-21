#!/usr/bin/env node
// REAL Atlassian Admin API connector (run by an org admin, outside Forge:
// Atlassian documents "Forge and OAuth2 apps cannot access this REST
// resource" for the API Access API, so this cannot run inside the app).
// Reads user API tokens for the org, filters the leaver, signs metadata-only
// evidence for apiTokens + credentialExposure. The organization API key
// stays in the admin's environment and is never sent to LastDayProof.
// A personal Jira API token is NOT a substitute: this needs an organization
// API key (Atlassian Administration > Organization settings > API keys)
// with read:tokens:admin (or an unscoped org key).
// Env: ATLASSIAN_ADMIN_API_KEY, SUBJECT_ACCOUNT_ID, CONNECTOR_PRIVATE_KEY_PEM
//      ATLASSIAN_ORG_ID (optional: discovered via GET /admin/v1/orgs when
//      the key sees exactly one org), SUBJECT_EMAIL (optional),
//      CONNECTOR_ID (optional)
// `node connector/atlassian-admin.mjs --check` reports which env vars are
// present (never their values) and exits 2 while any required one is absent.
import { buildSignedEvidence, completenessFor } from '../src/core/signed-evidence.js';
import { mapAtlassianApiTokens, paginateCursor } from './lib.mjs';
import { redactForOperator } from './redact.mjs';
const env = process.env;
const REQUIRED = ['ATLASSIAN_ADMIN_API_KEY', 'SUBJECT_ACCOUNT_ID', 'CONNECTOR_PRIVATE_KEY_PEM'];
if (process.argv.includes('--check')) {
  const report = { connector: 'atlassian-admin', source: 'atlassian-admin-api-access',
    endpoint: 'GET https://api.atlassian.com/admin/api-access/v1/orgs/{orgId}/api-tokens',
    requiredScope: 'read:tokens:admin (organization API key; Forge/OAuth2 cannot access this resource)',
    env: Object.fromEntries([...REQUIRED, 'ATLASSIAN_ORG_ID', 'SUBJECT_EMAIL', 'CONNECTOR_ID']
      .map(k => [k, env[k] ? 'present' : 'absent'])),
    ready: REQUIRED.every(k => env[k]) };
  console.log(JSON.stringify(report, null, 2));
  process.exit(report.ready ? 0 : 2);
}
const missing = REQUIRED.filter(k => !env[k]);
if (missing.length) {
  console.error(`Missing env: ${missing.join(' ')} (run with --check for the full list; values are never printed)`);
  process.exit(2);
}
const apiKey = env.ATLASSIAN_ADMIN_API_KEY;
const accountId = env.SUBJECT_ACCOUNT_ID;
const email = env.SUBJECT_EMAIL;
const connectorId = env.CONNECTOR_ID || 'atlassian-admin-connector';
const privateKey = env.CONNECTOR_PRIVATE_KEY_PEM;
const source = 'atlassian-admin-api-access';
async function adminGet(url) {
  const u = new URL(url);
  if (u.protocol !== 'https:' || u.hostname !== 'api.atlassian.com')
    throw new Error(`refusing non-Atlassian pagination URL host ${u.hostname}`);
  const res = await fetch(u, { headers: { Authorization: `Bearer ${apiKey}`, Accept: 'application/json' } });
  if (!res.ok) {
    const hint = res.status === 401 || res.status === 403
      ? ' (check: organization API key, not a personal API token; scope read:tokens:admin; org admin)'
      : '';
    throw new Error(`Atlassian Admin API HTTP ${res.status} for ${u.pathname}${hint}`);
  }
  return res.json();
}
let org = env.ATLASSIAN_ORG_ID;
if (!org) {
  const orgs = await adminGet('https://api.atlassian.com/admin/v1/orgs');
  const list = orgs?.data || [];
  if (list.length !== 1)
    throw new Error(`ATLASSIAN_ORG_ID not set and key sees ${list.length} org(s); set ATLASSIAN_ORG_ID explicitly`);
  org = list[0].id;
}
const { items: tokens, complete, pages } = await paginateCursor(async next =>
  adminGet(next && next.startsWith('http')
    ? next
    : `https://api.atlassian.com/admin/api-access/v1/orgs/${encodeURIComponent(org)}/api-tokens` +
      (next ? `?cursor=${encodeURIComponent(next)}` : '')));
if (!complete) { console.error('Pagination incomplete: refusing to attest completeness'); process.exit(3); }
const now = new Date().toISOString();
const items = mapAtlassianApiTokens(tokens, { accountId, email }, now);
const credItems = items.map(t => ({ ...t, attribution: 'reliable', permission: 'api-token',
  location: 'atlassian-admin', rotationProof: t.revocationProof }));
const sign = (surface, list) => buildSignedEvidence({ connectorId, source, surface,
  checkedAt: now, subjectAccountId: accountId, items: list, privateKey,
  completeness: completenessFor(list,
    `Atlassian Admin API Access full org token list (${pages} page(s), ${tokens.length} token(s) org-wide), filtered to subject`,
    `org ${org} api-tokens`, now, connectorId) });
// Signed metadata-only evidence for the operator, redacted: token
// values and the org API key / connector private key never enter this
// object; any secret-named field would print as [redacted].
console.log(JSON.stringify(redactForOperator({ apiTokens: sign('apiTokens', items),
  credentialExposure: sign('credentialExposure', credItems) }), null, 2));

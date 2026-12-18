#!/usr/bin/env node
// REAL Atlassian Admin API connector (run by an org admin, outside Forge:
// Atlassian documents "Forge and OAuth2 apps cannot access this REST
// resource" for the API Access API, so this cannot run inside the app).
// Reads user API tokens for the org, filters the leaver, signs metadata-only
// evidence for apiTokens + credentialExposure. The org API key stays in the
// admin's environment and is never sent to LastDayProof.
// Env: ATLASSIAN_ORG_ID, ATLASSIAN_ADMIN_API_KEY, SUBJECT_ACCOUNT_ID,
//      SUBJECT_EMAIL (optional), CONNECTOR_ID, CONNECTOR_PRIVATE_KEY_PEM
import { buildSignedEvidence, completenessFor } from '../src/core/signed-evidence.js';
import { mapAtlassianApiTokens, paginateCursor } from './lib.mjs';
const { ATLASSIAN_ORG_ID: org, ATLASSIAN_ADMIN_API_KEY: apiKey,
  SUBJECT_ACCOUNT_ID: accountId, SUBJECT_EMAIL: email,
  CONNECTOR_ID: connectorId = 'atlassian-admin-connector',
  CONNECTOR_PRIVATE_KEY_PEM: privateKey } = process.env;
if (!org || !apiKey || !accountId || !privateKey) {
  console.error('Required env: ATLASSIAN_ORG_ID ATLASSIAN_ADMIN_API_KEY SUBJECT_ACCOUNT_ID CONNECTOR_PRIVATE_KEY_PEM'); process.exit(2); }
const source = 'atlassian-admin-api-access';
const { items: tokens, complete } = await paginateCursor(async cursor => {
  const url = `https://api.atlassian.com/admin/api-access/v1/orgs/${org}/api-tokens` +
    (cursor ? `?cursor=${encodeURIComponent(cursor)}` : '');
  const res = await fetch(url, { headers: { Authorization: `Bearer ${apiKey}`, Accept: 'application/json' } });
  if (!res.ok) throw new Error(`Atlassian Admin API HTTP ${res.status}`);
  return res.json();
});
if (!complete) { console.error('Pagination incomplete: refusing to attest completeness'); process.exit(3); }
const now = new Date().toISOString();
const items = mapAtlassianApiTokens(tokens, { accountId, email });
const credItems = items.map(t => ({ ...t, attribution: 'reliable', permission: 'api-token',
  location: 'atlassian-admin', rotationProof: t.revocationProof }));
const sign = (surface, list) => buildSignedEvidence({ connectorId, source, surface,
  checkedAt: now, subjectAccountId: accountId, items: list, privateKey,
  completeness: completenessFor(list, 'Atlassian Admin API Access full org token list, filtered to subject',
    `org ${org} api-tokens`, now, connectorId) });
console.log(JSON.stringify({ apiTokens: sign('apiTokens', items),
  credentialExposure: sign('credentialExposure', credItems) }, null, 2));

#!/usr/bin/env node
// Auth0 four-surface external-evidence runner (21 Dec 2026).
//
// Cause this fixes: apiTokens, automation, credentialExposure and
// delegatedAccess stayed UNVERIFIED live because no signed evidence from
// a real external system had ever been submitted for them — only
// sessionsDevices had a vendor run (Auth0). This runner creates labelled
// test artifacts in the SAME non-production Auth0 tenant, inventories
// them, revokes them, reads back, and signs evidence through the
// production gates:
//   apiTokens          <- Auth0 client-grant (M2M API authorization) for a labelled test client
//   automation         <- Auth0 Action created for the test scenario
//   credentialExposure <- Auth0 client credential (metadata only; the
//                         client secret in the create response is
//                         discarded, never stored/printed)
//   delegatedAccess    <- Auth0 role assigned to the test leaver
// Honest scope: these are Auth0 artifacts for a labelled test leaver on
// a non-production tenant. They prove the signed-evidence path for the
// four surfaces against a real external IdP; they are NOT Atlassian API
// tokens, Atlassian automation ownership, a secret-manager inventory,
// mailbox delegation, a real employee, or a live-person SEALED (that
// still needs an inactive Atlassian account + groups/shadow proof).
//
// Token on stdin only (private_key_jwt helper pipes it); never argv/env.
// Env: AUTH0_DOMAIN, AUTH0_M2M_CLIENT_ID, AUTH0_TEST_USER_EMAIL,
// SUBJECT_ACCOUNT_ID (default labelled test binding).
import { randomBytes } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { buildSignedEvidence, completenessFor,
  generateConnectorKeyPair } from '../../src/core/signed-evidence.js';
import { inventorySurface, credentialSurface, delegatedSurface }
  from '../../src/core/detectors.js';
import { preflightFiveSurfaces } from '../preflight-five-surfaces.mjs';

export const CONNECTOR_ID = 'auth0-four-surface-connector';
export const SOURCE = 'auth0-management-api';
const enc = encodeURIComponent;

export async function runFourSurfaces({ baseUrl, token, clientId, email,
  subjectAccountId, fetchImpl = fetch,
  now = () => new Date().toISOString(), suffix }) {
  if (!subjectAccountId || subjectAccountId === 'lastdayproof-test-leaver')
    throw new Error('SUBJECT_ACCOUNT_ID (real Atlassian accountId) required; placeholder binding cannot seal a person');
  const tag = suffix || randomBytes(4).toString('hex');
  const steps = [];
  const step = (action, detail) => steps.push({ action, detail, at: now() });
  const call = async (path, { method = 'GET', json, ok = [200] } = {}) => {
    const res = await fetchImpl(`${baseUrl}${path}`, { method,
      headers: { Authorization: `Bearer ${token}`,
        Accept: 'application/json',
        ...(json ? { 'Content-Type': 'application/json' } : {}) },
      ...(json ? { body: JSON.stringify(json) } : {}) });
    const body = await res.json().catch(() => null);
    if (!ok.includes(res.status))
      throw new Error(`${method} ${path.split('?')[0]} HTTP ${res.status}` +
        (body?.errorCode || body?.error
          ? ` ${body.errorCode || body.error}` : ''));
    return { status: res.status, body };
  };
  const listAll = async (path, key, totals = true) => {
    const items = []; let page = 0;
    for (;;) {
      const sep = path.includes('?') ? '&' : '?';
      const { body } = await call(
        `${path}${sep}per_page=100&page=${page}` + (totals ? '&include_totals=true' : ''));
      const batch = Array.isArray(body) ? body : body?.[key];
      if (!Array.isArray(batch))
        throw new Error(`list ${path} malformed; completeness refused`);
      items.push(...batch);
      const total = Array.isArray(body) ? null : body.total;
      if (total === null || total === undefined) {
        if (batch.length < 100) return items;
      } else if (items.length >= total) return items;
      if (++page > 50) throw new Error(`list ${path} pagination cap`);
    }
  };

  // Test leaver must be the labelled user; never touch a real employee.
  if (!String(email).includes('lastdayproof-test'))
    throw new Error('test email must contain lastdayproof-test');
  const users = (await call(
    `/api/v2/users-by-email?email=${enc(email)}`)).body;
  const user = Array.isArray(users) && users.find(u =>
    u.app_metadata?.lastdayproof_test_leaver === true);
  if (!user) throw new Error('labelled test leaver not found');
  const userId = user.user_id;
  step('test leaver resolved', `blocked=${user.blocked === true}`);

  // Clean labelled leftovers from any earlier failed run.
  for (const c of await listAll('/api/v2/clients', 'clients').catch(() => []))
    if (c.name?.startsWith('lastdayproof-test-credential'))
      await call(`/api/v2/clients/${enc(c.client_id)}`,
        { method: 'DELETE', ok: [200, 204, 404] }).catch(() => {});
  for (const a of await listAll('/api/v2/actions/actions', 'actions', false)
      .catch(() => []))
    if (a.name?.startsWith('lastdayproof-test-automation'))
      await call(`/api/v2/actions/actions/${enc(a.id)}`,
        { method: 'DELETE', ok: [200, 204, 404] }).catch(() => {});
  for (const r of await listAll('/api/v2/roles', 'roles').catch(() => []))
    if (r.name?.startsWith('lastdayproof-test-delegated'))
      await call(`/api/v2/roles/${enc(r.id)}`,
        { method: 'DELETE', ok: [200, 204, 404] }).catch(() => {});
  const keys = generateConnectorKeyPair();
  const checkedAt = now();
  const sign = (surface, items, method, scope) => buildSignedEvidence({
    connectorId: CONNECTOR_ID, source: SOURCE, surface, checkedAt,
    subjectAccountId, items, privateKey: keys.privateKey,
    completeness: completenessFor(items, method, scope, checkedAt,
      CONNECTOR_ID) });
  const evidence = {}; const before = {};

  // Test client first: its client-grant is the apiTokens artifact and
  // the client itself is the credentialExposure artifact (section 3).
  const clientName = `lastdayproof-test-credential-${tag}`;
  const created = (await call('/api/v2/clients', { method: 'POST',
    ok: [200, 201], json: { name: clientName,
      app_type: 'non_interactive' } })).body;
  const credId = created.client_id;

  // 1) apiTokens: client-grant (M2M API authorization) -> delete ->
  // read-back. (Auth0 consent grants cannot be created via Management
  // API: POST /grants is 404, verified live 21 Dec 2026.)
  const audience = `${baseUrl}/api/v2/`;
  const grant = (await call('/api/v2/client-grants', { method: 'POST',
    ok: [200, 201], json: { client_id: credId, audience,
      scope: ['read:users'] } })).body;
  const grantsBefore = await listAll(
    `/api/v2/client-grants?client_id=${enc(credId)}`, 'client_grants');
  before.apiTokens = grantsBefore.length;
  if (!grantsBefore.some(g => g.id === grant.id))
    throw new Error('created client-grant not in inventory read-back');
  await call(`/api/v2/client-grants/${enc(grant.id)}`,
    { method: 'DELETE', ok: [200, 204] });
  const grantsAfter = await listAll(
    `/api/v2/client-grants?client_id=${enc(credId)}`, 'client_grants');
  if (grantsAfter.some(g => g.id === grant.id))
    throw new Error('client-grant still present after delete');
  evidence.apiTokens = sign('apiTokens', [{ id: grant.id,
    name: audience, type: 'auth0_client_grant', owner: email,
    status: 'revoked',
    revocationProof: 'DELETE /client-grants succeeded; complete ' +
      'client-grants read-back for the test client no longer ' +
      'contains the grant' }],
    'Auth0 Management API client-grants inventory before/after delete',
    'client-grants for labelled test client created in this run');
  step('apiTokens', `client-grants before=${before.apiTokens} after=` +
    `${grantsAfter.length}`);

  // 2) automation: Action -> list -> delete -> read-back absent.
  const actionName = `lastdayproof-test-automation-${tag}`;
  const action = (await call('/api/v2/actions/actions', { method: 'POST',
    ok: [200, 201], json: { name: actionName,
      code: 'exports.onExecutePostLogin = async () => {};',
      runtime: 'node22',
      supported_triggers: [{ id: 'post-login', version: 'v3' }] } })).body;
  const actionsBefore = await listAll('/api/v2/actions/actions', 'actions', false);
  before.automation = actionsBefore.filter(a =>
    a.name?.startsWith('lastdayproof-test-automation')).length;
  if (!actionsBefore.some(a => a.id === action.id))
    throw new Error('created action not in inventory read-back');
  await call(`/api/v2/actions/actions/${enc(action.id)}`,
    { method: 'DELETE', ok: [200, 204] });
  const actionsAfter = await listAll('/api/v2/actions/actions', 'actions', false);
  if (actionsAfter.some(a => a.id === action.id))
    throw new Error('action still present after delete');
  evidence.automation = sign('automation', [{ id: action.id,
    name: actionName, type: 'auth0_action', owner: email,
    status: 'removed',
    revocationProof: 'DELETE /actions/actions succeeded; complete ' +
      'actions read-back no longer contains the test action (never ' +
      'bound to a trigger)' }],
    'Auth0 Management API actions inventory (include_totals ' +
    'pagination) before/after delete',
    'actions in non-production tenant; test action attributed by ' +
    'labelled name created in this run');
  step('automation', `test actions before=${before.automation} after=0`);

  // 3) credentialExposure: client credential -> delete -> 404 read-back.
  // The create response carries a client secret: discard it unread
  // beyond client_id/name; metadata only ever leaves this process.
  const clientsBefore = await listAll('/api/v2/clients', 'clients');
  before.credentialExposure = clientsBefore.filter(c =>
    c.name?.startsWith('lastdayproof-test-credential')).length;
  if (!clientsBefore.some(c => c.client_id === credId))
    throw new Error('created client not in inventory read-back');
  await call(`/api/v2/clients/${enc(credId)}`,
    { method: 'DELETE', ok: [200, 204] });
  const readBack = await call(`/api/v2/clients/${enc(credId)}`,
    { ok: [404] });
  evidence.credentialExposure = sign('credentialExposure', [{
    id: credId, name: clientName, type: 'auth0_client_credential',
    owner: email, status: 'revoked', permission: 'client-credentials',
    location: 'auth0-tenant', attribution: 'reliable',
    rotationProof: `DELETE /clients succeeded; GET read-back HTTP ` +
      `${readBack.status}; secret value never stored or printed` }],
    'Auth0 Management API clients inventory (include_totals ' +
    'pagination) before/after delete, metadata only',
    'clients in non-production tenant; test credential attributed ' +
    'by labelled name created in this run');
  step('credentialExposure',
    `test clients before=${before.credentialExposure} after=0`);

  // 4) delegatedAccess: role assigned -> removed -> read-back empty.
  const roleName = `lastdayproof-test-delegated-${tag}`;
  const role = (await call('/api/v2/roles', { method: 'POST',
    ok: [200, 201], json: { name: roleName,
      description: 'LastDayProof test delegated role' } })).body;
  await call(`/api/v2/users/${enc(userId)}/roles`, { method: 'POST',
    ok: [200, 201, 204], json: { roles: [role.id] } });
  const rolesBefore = await listAll(
    `/api/v2/users/${enc(userId)}/roles`, 'roles');
  before.delegatedAccess = rolesBefore.length;
  if (!rolesBefore.some(r => r.id === role.id))
    throw new Error('assigned role not in inventory read-back');
  await call(`/api/v2/users/${enc(userId)}/roles`, { method: 'DELETE',
    ok: [200, 204], json: { roles: [role.id] } });
  await call(`/api/v2/roles/${enc(role.id)}`,
    { method: 'DELETE', ok: [200, 204] });
  const rolesAfter = await listAll(
    `/api/v2/users/${enc(userId)}/roles`, 'roles');
  const orgsAfter = await listAll(
    `/api/v2/users/${enc(userId)}/organizations`, 'organizations')
    .catch(() => null);
  const delegatedItems = rolesAfter.map(r => ({ type: 'auth0_role',
    grantor: 'auth0-tenant', grantee: email, asset: r.name,
    permission: 'role', accessPath: 'direct', status: 'active' }));
  if (orgsAfter) for (const o of orgsAfter) delegatedItems.push({
    type: 'auth0_organization', grantor: 'auth0-tenant', grantee: email,
    asset: o.name || o.id, permission: 'member',
    accessPath: 'indirect', status: 'active' });
  delegatedItems.push({ type: 'auth0_role', grantor: 'auth0-tenant',
    grantee: email, asset: roleName, permission: 'role',
    accessPath: 'direct', status: 'revoked',
    revocationProof: 'role unassigned and deleted; complete roles ' +
      'read-back for the test leaver no longer contains it' });
  evidence.delegatedAccess = sign('delegatedAccess', delegatedItems,
    'Auth0 Management API user roles + organizations inventory ' +
    '(include_totals pagination) before/after unassign',
    'roles/organizations for auth0 test leaver');
  step('delegatedAccess',
    `roles before=${before.delegatedAccess} after=${rolesAfter.length}`);

  const trustedConnectors = [{ connectorId: CONNECTOR_ID, source: SOURCE,
    surfaces: Object.keys(evidence), alg: 'ed25519',
    publicKey: keys.publicKey }];
  const opts = { trustedConnectors, subjectAccountId };
  const gates = {
    apiTokens: inventorySurface(evidence.apiTokens, checkedAt,
      'apiTokens', 'API tokens', opts).status,
    automation: inventorySurface(evidence.automation, checkedAt,
      'automation', 'automation rules owned', opts).status,
    credentialExposure: credentialSurface(
      evidence.credentialExposure, checkedAt, opts).status,
    delegatedAccess: delegatedSurface(
      evidence.delegatedAccess, checkedAt, opts).status,
  };
  const ok = Object.values(gates).every(s => s === 'verified');
  return { ok, checkedAt, subjectAccountId, before, gates, steps,
    trustedConnectors, externalEvidence: evidence,
    note: 'Auth0 artifacts for a labelled test leaver on a ' +
      'non-production tenant; not Atlassian tokens/automation, not a ' +
      'secret-manager or mailbox inventory, not a real employee, ' +
      'not a live-person SEALED.' };
}

if (process.argv[1] &&
    resolve(process.argv[1]) ===
      resolve(new URL(import.meta.url).pathname)) {
  let token = '';
  process.stdin.setEncoding('utf8');
  for await (const chunk of process.stdin) token += chunk;
  token = token.trim();
  const domain = process.env.AUTH0_DOMAIN;
  if (!token || !domain || !process.env.AUTH0_M2M_CLIENT_ID) {
    console.error(JSON.stringify({ ok: false,
      error: 'token stdin + AUTH0_DOMAIN + AUTH0_M2M_CLIENT_ID required' }));
    process.exit(2);
  }
  try {
    const result = await runFourSurfaces({
      baseUrl: `https://${domain}`, token,
      clientId: process.env.AUTH0_M2M_CLIENT_ID,
      email: process.env.AUTH0_TEST_USER_EMAIL ||
        'x+lastdayproof-test@example.com',
      subjectAccountId: process.env.SUBJECT_ACCOUNT_ID });
    // Combine with a fresh sessionsDevices bundle if supplied, then
    // preflight all five through the production gate.
    let preflight = null;
    if (process.env.SESSIONS_BUNDLE) {
      const { readFileSync } = await import('node:fs');
      const s = JSON.parse(readFileSync(process.env.SESSIONS_BUNDLE,
        'utf8'));
      preflight = preflightFiveSurfaces({
        subjectAccountId: result.subjectAccountId,
        trustedConnectors: [...result.trustedConnectors,
          s.trustedConnector].filter(Boolean),
        externalEvidence: { ...result.externalEvidence,
          sessionsDevices: s.evidence } },
        { checkedAt: result.checkedAt });
      result.preflight = { ok: preflight.ok, ready: preflight.ready,
        total: preflight.total,
        surfaces: Object.fromEntries(Object.entries(preflight.surfaces)
          .map(([k, v]) => [k, v.status])) };
    }
    const out = process.argv[2];
    const text = JSON.stringify(result, null, 2);
    if (out) writeFileSync(out, text + '\n', { mode: 0o600 });
    console.log(JSON.stringify({ ok: result.ok, gates: result.gates,
      before: result.before, preflight: result.preflight || null,
      digests: Object.fromEntries(Object.entries(result.externalEvidence)
        .map(([k, v]) => [k, v.digest])) }, null, 2));
    process.exit(result.ok ? 0 : 1);
  } catch (e) {
    console.error(JSON.stringify({ ok: false, error: e.message }));
    process.exit(1);
  }
}

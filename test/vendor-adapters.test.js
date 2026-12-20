// Production vendor IdP adapters (connector/idp/vendor-adapters.mjs):
// Okta / Entra / Google Workspace.
//
// ALL fixtures below are SYNTHETIC, vendor-shaped responses invented for
// these tests, and every HTTP call goes to an injected mock fetch. No
// production Okta/Entra/Google tenant, credential, or network endpoint
// is touched; nothing here upgrades any live surface (sessionsDevices
// stays UNVERIFIED live until an operator runs the adapter with real
// org admin credentials).
import test from 'node:test';
import assert from 'node:assert/strict';
import { transformOktaInventory, transformEntraInventory,
  transformGoogleInventory, createOktaClient, createEntraClient,
  createGoogleClient, buildVendorEvidence, vendorTrustedConnector,
  runOktaRevocation, runEntraRevocation, runGoogleRevocation,
  VendorApiError, VendorIncompleteError, VendorUnreachableError,
  VENDOR_SOURCES } from '../connector/idp/vendor-adapters.mjs';
import { SESSION_TYPES, sessionSurface } from '../src/core/detectors.js';
import { generateConnectorKeyPair } from '../src/core/signed-evidence.js';

const NOW = '2026-12-20T00:00:00.000Z';
const receipt = (extra = {}) => ({ ok: true, at: NOW, ...extra });
const byType = items => Object.fromEntries(
  SESSION_TYPES.map(t => [t, items.filter(i => i.type === t)]));
const statusOf = (items, type) => byType(items)[type].map(i => i.status);
const deviceProof = { trusted_device: { status: 'REVOKED', revokedAt: NOW,
  proof: 'synthetic device-inventory export: device wiped + trust revoked' } };

// --- Synthetic vendor fixtures -------------------------------------------
const oktaUser = status => ({ id: '00uSynthetic1', status,
  profile: { login: 'leaver@example.invalid' } });
const oktaGrant = (status = 'ACTIVE') => ({ id: 'grant-synthetic-1',
  clientId: '0oaSynthetic', userId: '00uSynthetic1', scopeId: 'openid',
  status, created: NOW, lastUpdated: NOW });
const entraUser = accountEnabled => ({ id: 'entra-synthetic-1',
  accountEnabled, userPrincipalName: 'leaver@example.invalid' });
const entraGrant = () => ({ id: 'oauth2-grant-synthetic-1',
  clientId: 'app-synthetic-1', consentType: 'Principal',
  principalId: 'entra-synthetic-1', resourceId: 'graph-synthetic',
  scope: 'User.Read Mail.Read' });
const googleUser = suspended => ({ id: 'google-synthetic-1',
  primaryEmail: 'leaver@example.invalid', suspended });
const googleToken = () => ({ clientId: 'client-synthetic-1',
  displayText: 'Synthetic Third Party', anonymous: false, nativeApp: false,
  userKey: 'leaver@example.invalid', scopes: ['https://example.invalid/scope'] });
const complete = { complete: true, pages: 1 };

test('okta mapping: ACTIVE grant + ACTIVE session enumerated, rest UNVERIFIED without revoke proof', () => {
  const inv = transformOktaInventory({ user: oktaUser('ACTIVE'),
    grants: [oktaGrant()], pagination: complete,
    sessions: [{ id: 'sess-1', status: 'ACTIVE', device: 'laptop' }] });
  assert.deepEqual(statusOf(inv.items, 'personal_access_token'), ['ACTIVE']);
  assert.deepEqual(statusOf(inv.items, 'active_session'), ['ACTIVE']);
  for (const t of ['refresh_token', 'trusted_device', 'persistent_login'])
    assert.deepEqual(statusOf(inv.items, t), ['UNVERIFIED'], t);
  assert.equal(inv.accountState, 'enabled');
  assert.equal(inv.completeness.complete, true);
});

test('disabled/suspended/deprovisioned account alone never proves sessions revoked (all vendors)', () => {
  const okta = transformOktaInventory({ user: oktaUser('DEPROVISIONED'),
    grants: [], pagination: complete });
  const entra = transformEntraInventory({ user: entraUser(false),
    oauth2PermissionGrants: [], pagination: complete });
  const google = transformGoogleInventory({ user: googleUser(true),
    tokens: [], pagination: complete });
  for (const inv of [okta, entra, google]) {
    assert.equal(inv.accountState, 'disabled');
    assert.ok(inv.items.every(i => i.status === 'UNVERIFIED'),
      `${inv.vendor}: empty list + disabled account must stay UNVERIFIED`);
  }
});

test('okta full proof legs: clear-sessions + empty grants + DEPROVISIONED revokes 4 types; trusted_device needs explicit proof', () => {
  const input = { user: oktaUser('DEPROVISIONED'), grants: [],
    pagination: complete,
    revokeReceipts: { clearSessions: receipt(),
      grantsDeleted: receipt({ count: 1 }), deactivate: receipt() } };
  const inv = transformOktaInventory(input);
  for (const t of ['active_session', 'refresh_token', 'persistent_login',
      'personal_access_token']) {
    assert.deepEqual(statusOf(inv.items, t), ['REVOKED'], t);
    assert.equal(byType(inv.items)[t][0].revokedAt, NOW, t);
  }
  assert.deepEqual(statusOf(inv.items, 'trusted_device'), ['UNVERIFIED']);
  const withDevice = transformOktaInventory(
    { ...input, additionalProofs: deviceProof });
  assert.ok(withDevice.items.every(i => i.status === 'REVOKED'));
});

test('entra mapping: grant presence is ACTIVE; full legs revoke 4 types and record the access-token limitation', () => {
  const before = transformEntraInventory({ user: entraUser(true),
    oauth2PermissionGrants: [entraGrant()], pagination: complete });
  assert.deepEqual(statusOf(before.items, 'personal_access_token'), ['ACTIVE']);
  assert.deepEqual(statusOf(before.items, 'active_session'), ['UNVERIFIED']);
  const after = transformEntraInventory({ user: entraUser(false),
    oauth2PermissionGrants: [], pagination: complete,
    revokeReceipts: { grantsDeleted: receipt({ count: 1 }),
      revokeSignInSessions: receipt(), disable: receipt() } });
  for (const t of ['active_session', 'refresh_token', 'persistent_login',
      'personal_access_token'])
    assert.deepEqual(statusOf(after.items, t), ['REVOKED'], t);
  assert.deepEqual(statusOf(after.items, 'trusted_device'), ['UNVERIFIED']);
  assert.match(byType(after.items).active_session[0].proof,
    /access tokens may live until expiry/);
});

test('google mapping: token presence is ACTIVE; signOut alone does not revoke OAuth tokens', () => {
  const before = transformGoogleInventory({ user: googleUser(false),
    tokens: [googleToken()], pagination: complete });
  assert.deepEqual(statusOf(before.items, 'personal_access_token'), ['ACTIVE']);
  const signOutOnly = transformGoogleInventory({ user: googleUser(true),
    tokens: [], pagination: complete,
    revokeReceipts: { signOut: receipt(), suspend: receipt() } });
  assert.deepEqual(statusOf(signOutOnly.items, 'active_session'), ['REVOKED']);
  assert.deepEqual(statusOf(signOutOnly.items, 'refresh_token'), ['UNVERIFIED']);
  assert.deepEqual(statusOf(signOutOnly.items, 'personal_access_token'),
    ['UNVERIFIED']);
  const full = transformGoogleInventory({ user: googleUser(true), tokens: [],
    pagination: complete,
    revokeReceipts: { signOut: receipt(), suspend: receipt(),
      tokensDeleted: receipt({ count: 1 }) } });
  for (const t of ['active_session', 'refresh_token', 'persistent_login',
      'personal_access_token'])
    assert.deepEqual(statusOf(full.items, t), ['REVOKED'], t);
  assert.deepEqual(statusOf(full.items, 'trusted_device'), ['UNVERIFIED']);
});

test('malformed / unknown fields fail closed to UNVERIFIED and refuse completeness', () => {
  const okta = transformOktaInventory({ user: oktaUser('SOME_NEW_STATUS'),
    grants: [oktaGrant('PENDING_REVIEW'), { status: 'ACTIVE' }, null],
    sessions: [{ id: 's1', status: 'REVOKED' }], // no revokedAt
    pagination: complete,
    revokeReceipts: { clearSessions: receipt() } });
  assert.equal(okta.accountState, 'unknown');
  assert.equal(okta.completeness.complete, false);
  assert.ok(okta.items.every(i => i.status === 'UNVERIFIED'));
  const entra = transformEntraInventory(
    { user: { id: 'x', accountEnabled: 'false' }, // string, not boolean
      oauth2PermissionGrants: [{ id: 'g1' }], pagination: complete,
      revokeReceipts: { revokeSignInSessions: receipt() } });
  assert.equal(entra.accountState, 'unknown');
  assert.ok(entra.items.every(i => i.status === 'UNVERIFIED'));
  const google = transformGoogleInventory(
    { user: { id: 'x' }, tokens: 'not-an-array', pagination: complete });
  assert.equal(google.completeness.complete, false);
  assert.ok(google.items.every(i => i.status === 'UNVERIFIED'));
  // A revoke receipt without ok/timestamp is not a proof leg.
  const badReceipt = transformGoogleInventory({ user: googleUser(true),
    tokens: [], pagination: complete,
    revokeReceipts: { signOut: { ok: true }, tokensDeleted: { at: NOW } } });
  assert.ok(badReceipt.items.every(i => i.status === 'UNVERIFIED'));
});

test('incomplete pagination refuses completeness and sign-ready evidence', () => {
  for (const pagination of [{ complete: false }, { complete: true,
      nextLink: 'https://example.invalid/next' }, undefined]) {
    const inv = transformEntraInventory({ user: entraUser(false),
      oauth2PermissionGrants: [], pagination,
      revokeReceipts: { revokeSignInSessions: receipt() } });
    assert.equal(inv.completeness.complete, false);
    assert.throws(() => buildVendorEvidence({ vendor: 'entra',
      connectorId: 'c1', subjectAccountId: 'subj-1', checkedAt: NOW,
      inventory: inv }), VendorIncompleteError);
  }
});

test('malformed additionalProofs never upgrade a type to REVOKED', () => {
  const inv = transformOktaInventory({ user: oktaUser('DEPROVISIONED'),
    grants: [], pagination: complete,
    revokeReceipts: { clearSessions: receipt() },
    additionalProofs: { trusted_device: { status: 'REVOKED' } } });
  assert.deepEqual(statusOf(inv.items, 'trusted_device'), ['UNVERIFIED']);
});

// --- Mock HTTP -------------------------------------------------------------
const respond = ({ status = 200, body = null, headers = {} } = {}) => ({
  status,
  headers: { get: name => headers[name.toLowerCase()] ?? null },
  text: async () => body === null ? '' : JSON.stringify(body),
});
function mockFetch(handler) {
  const calls = [];
  const fetchImpl = async (url, opts = {}) => {
    const call = { url, method: opts.method || 'GET',
      headers: opts.headers || {}, body: opts.body || null,
      signal: opts.signal };
    calls.push(call);
    return respond(await handler(call, calls));
  };
  return { calls, fetchImpl };
}

test('okta client: SSWS auth, user/grants URLs, Link-header pagination followed to exhaustion', async () => {
  const { calls, fetchImpl } = mockFetch(call => {
    if (call.url.endsWith('/api/v1/users/00uSynthetic1'))
      return { body: oktaUser('ACTIVE') };
    if (call.url.includes('/grants') && !call.url.includes('after='))
      return { body: [oktaGrant()],
        headers: { link: '<https://example.okta.com/api/v1/users/' +
          '00uSynthetic1/grants?after=page2>; rel="next"' } };
    if (call.url.includes('after=page2'))
      return { body: [{ ...oktaGrant('REVOKED'), id: 'grant-2' }] };
    throw new Error(`unexpected ${call.method} ${call.url}`);
  });
  const client = createOktaClient({ baseUrl: 'https://example.okta.com',
    apiToken: 'synthetic-token', fetchImpl });
  const inv = await client.inventory('00uSynthetic1');
  assert.equal(inv.grants.length, 2);
  assert.equal(inv.pagination.complete, true);
  assert.equal(inv.pagination.pages, 2);
  assert.ok(calls.every(c => c.headers.Authorization === 'SSWS synthetic-token'));
  assert.ok(calls.every(c => c.signal instanceof AbortSignal));
  assert.equal(calls[0].url,
    'https://example.okta.com/api/v1/users/00uSynthetic1');
});

test('entra client: Bearer Graph auth, @odata.nextLink followed, revoke sequence + bodies correct', async () => {
  const { calls, fetchImpl } = mockFetch(call => {
    if (call.method === 'GET' && call.url.includes('/users/entra-1?'))
      return { body: entraUser(true) };
    if (call.method === 'GET' && call.url.endsWith('/oauth2PermissionGrants'))
      return { body: { value: [entraGrant()],
        '@odata.nextLink':
          'https://graph.microsoft.com/v1.0/users/entra-1/oauth2PermissionGrants?$skiptoken=p2' } };
    if (call.method === 'GET' && call.url.includes('skiptoken'))
      return { body: { value: [] } };
    if (call.method === 'DELETE') return { status: 204 };
    if (call.url.endsWith('/revokeSignInSessions'))
      return { body: { value: true } };
    if (call.method === 'PATCH') return { status: 204 };
    throw new Error(`unexpected ${call.method} ${call.url}`);
  });
  const client = createEntraClient({ accessToken: 'synthetic-graph-token',
    fetchImpl, now: () => NOW });
  const before = await client.inventory('entra-1');
  assert.equal(before.oauth2PermissionGrants.length, 1);
  const receipts = await client.revoke('entra-1', before);
  assert.deepEqual(Object.keys(receipts),
    ['grantsDeleted', 'revokeSignInSessions', 'disable']);
  assert.ok(calls.every(c =>
    c.headers.Authorization === 'Bearer synthetic-graph-token'));
  const seq = calls.slice(3).map(c => `${c.method} ${new URL(c.url).pathname}`);
  assert.deepEqual(seq, [
    'DELETE /v1.0/oauth2PermissionGrants/oauth2-grant-synthetic-1',
    'POST /v1.0/users/entra-1/revokeSignInSessions',
    'PATCH /v1.0/users/entra-1']);
  assert.equal(JSON.parse(calls.at(-1).body).accountEnabled, false);
});

test('google client: Bearer auth, token pagination, delete/signOut/suspend sequence correct', async () => {
  const { calls, fetchImpl } = mockFetch(call => {
    if (call.method === 'GET' && call.url.endsWith('/tokens'))
      return { body: { kind: 'admin#directory#tokenList',
        items: [googleToken()], nextPageToken: 'page2' } };
    if (call.method === 'GET' && call.url.includes('pageToken=page2'))
      return { body: { kind: 'admin#directory#tokenList', items: [] } };
    if (call.method === 'GET') return { body: googleUser(false) };
    if (call.method === 'DELETE') return { status: 204 };
    if (call.url.endsWith('/signOut')) return { body: {} };
    if (call.method === 'PATCH') return { body: googleUser(true) };
    throw new Error(`unexpected ${call.method} ${call.url}`);
  });
  const client = createGoogleClient({ accessToken: 'synthetic-google-token',
    fetchImpl, now: () => NOW });
  const before = await client.inventory('leaver@example.invalid');
  assert.equal(before.tokens.length, 1);
  assert.match(calls[0].url, /users\/leaver%40example\.invalid$/);
  const receipts = await client.revoke('leaver@example.invalid', before);
  assert.deepEqual(Object.keys(receipts),
    ['tokensDeleted', 'signOut', 'suspend']);
  assert.ok(calls.every(c =>
    c.headers.Authorization === 'Bearer synthetic-google-token'));
  const seq = calls.slice(3).map(c => `${c.method} ${new URL(c.url).pathname}`);
  assert.deepEqual(seq, [
    'DELETE /admin/directory/v1/users/leaver%40example.invalid/tokens/client-synthetic-1',
    'POST /admin/directory/v1/users/leaver%40example.invalid/signOut',
    'PATCH /admin/directory/v1/users/leaver%40example.invalid']);
  assert.equal(JSON.parse(calls.at(-1).body).suspended, true);
});

test('pagination that repeats or leaves the vendor origin refuses completeness', async () => {
  const repeating = mockFetch(() => ({ body: { value: [],
    '@odata.nextLink':
      'https://graph.microsoft.com/v1.0/users/e1/oauth2PermissionGrants' } }));
  const entra = createEntraClient({ accessToken: 't',
    fetchImpl: repeating.fetchImpl });
  await assert.rejects(() => entra.listGrants('e1'), VendorIncompleteError);
  const foreign = mockFetch(() => ({ body: { value: [],
    '@odata.nextLink': 'https://evil.example.invalid/steal' } }));
  const entra2 = createEntraClient({ accessToken: 't',
    fetchImpl: foreign.fetchImpl });
  await assert.rejects(() => entra2.listGrants('e1'), VendorIncompleteError);
  assert.equal(foreign.calls.length, 1); // foreign URL never fetched
});

test('unreachable vendor / HTTP error fail closed (IdpUnreachable-style)', async () => {
  const down = createOktaClient({ baseUrl: 'https://example.okta.com',
    apiToken: 't',
    fetchImpl: async () => { throw Object.assign(
      new Error('timed out'), { name: 'TimeoutError' }); } });
  await assert.rejects(() => down.getUser('u1'), VendorUnreachableError);
  const fiveHundred = mockFetch(() => ({ status: 500,
    body: { errorSummary: 'synthetic boom' } }));
  const entra = createEntraClient({ accessToken: 't',
    fetchImpl: fiveHundred.fetchImpl });
  await assert.rejects(() => entra.getUser('e1'),
    e => e instanceof VendorApiError && e.status === 500);
  const run = await runEntraRevocation({ client: entra, userId: 'e1',
    subjectAccountId: 'subj-1', now: () => NOW });
  assert.equal(run.verdict, 'UNVERIFIED');
  assert.equal(run.evidence, null);
  assert.match(run.error, /HTTP 500/);
});

// --- Full inventory -> revoke -> read-back runs (stateful mocks) ----------
function statefulOkta() {
  const state = { deprovisioned: false, grants: [oktaGrant()] };
  return { state, ...mockFetch(call => {
    if (call.method === 'GET' && call.url.endsWith('/users/00uSynthetic1'))
      return { body: oktaUser(state.deprovisioned ? 'DEPROVISIONED' : 'ACTIVE') };
    if (call.method === 'GET' && call.url.endsWith('/grants'))
      return { body: state.grants };
    if (call.method === 'DELETE' && call.url.includes('/grants/')) {
      state.grants = []; return { status: 204 };
    }
    if (call.method === 'DELETE' && call.url.includes('/sessions?oauthTokens=true'))
      return { status: 204 };
    if (call.method === 'POST' && call.url.endsWith('/lifecycle/deactivate')) {
      state.deprovisioned = true; return { body: oktaUser('DEPROVISIONED') };
    }
    throw new Error(`unexpected ${call.method} ${call.url}`);
  }) };
}

test('full okta run: signed evidence passes the sessionSurface gate when every type is proven', async () => {
  const { calls, fetchImpl } = statefulOkta();
  const keys = generateConnectorKeyPair();
  const run = await runOktaRevocation({
    baseUrl: 'https://example.okta.com', apiToken: 'synthetic-token',
    fetchImpl, userId: '00uSynthetic1', subjectAccountId: 'subj-1',
    connectorId: 'okta-connector', privateKey: keys.privateKey,
    publicKey: keys.publicKey, additionalProofs: deviceProof,
    now: () => NOW });
  assert.equal(run.verdict, 'VERIFIED-REVOKED');
  assert.equal(run.gateChecked, true);
  assert.equal(run.gate.status, 'verified');
  assert.equal(run.source, 'okta-admin-api');
  assert.equal(run.before.items.find(
    i => i.type === 'personal_access_token').status, 'ACTIVE');
  const gate = sessionSurface(run.evidence, NOW,
    { trustedConnectors: [vendorTrustedConnector('okta', 'okta-connector',
        keys.publicKey)],
      subjectAccountId: 'subj-1' });
  assert.equal(gate.status, 'verified');
  assert.ok(calls.some(c => c.method === 'DELETE' &&
    c.url.includes('/sessions?oauthTokens=true')));
});

test('full entra run without trusted-device proof: signed evidence is rejected by the gate as UNVERIFIED', async () => {
  const state = { disabled: false, grants: [entraGrant()] };
  const { fetchImpl } = mockFetch(call => {
    if (call.method === 'GET' && call.url.includes('/users/entra-1?'))
      return { body: entraUser(!state.disabled) };
    if (call.method === 'GET' && call.url.endsWith('/oauth2PermissionGrants'))
      return { body: { value: state.grants } };
    if (call.method === 'DELETE') { state.grants = []; return { status: 204 }; }
    if (call.url.endsWith('/revokeSignInSessions'))
      return { body: { value: true } };
    if (call.method === 'PATCH') { state.disabled = true; return { status: 204 }; }
    throw new Error(`unexpected ${call.method} ${call.url}`);
  });
  const keys = generateConnectorKeyPair();
  const run = await runEntraRevocation({ accessToken: 'synthetic-token',
    fetchImpl, userId: 'entra-1', subjectAccountId: 'subj-1',
    connectorId: 'entra-connector', privateKey: keys.privateKey,
    publicKey: keys.publicKey, now: () => NOW });
  assert.equal(run.verdict, 'UNVERIFIED');
  assert.equal(run.gate.status, 'unavailable');
  assert.match(run.gate.detail, /trusted_device/);
  assert.equal(run.after.items.filter(i => i.status === 'REVOKED').length, 4);
});

test('full google run where a token survives deletion read-back stays OPEN at the gate', async () => {
  const state = { suspended: false };
  const { fetchImpl } = mockFetch(call => {
    if (call.method === 'GET' && call.url.endsWith('/tokens'))
      return { body: { items: [googleToken()] } }; // never actually deleted
    if (call.method === 'GET') return { body: googleUser(state.suspended) };
    if (call.method === 'DELETE') return { status: 204 };
    if (call.url.endsWith('/signOut')) return { body: {} };
    if (call.method === 'PATCH') {
      state.suspended = true; return { body: googleUser(true) };
    }
    throw new Error(`unexpected ${call.method} ${call.url}`);
  });
  const keys = generateConnectorKeyPair();
  const run = await runGoogleRevocation({ accessToken: 'synthetic-token',
    fetchImpl, userId: 'leaver@example.invalid', subjectAccountId: 'subj-1',
    connectorId: 'google-connector', privateKey: keys.privateKey,
    publicKey: keys.publicKey, additionalProofs: deviceProof,
    now: () => NOW });
  assert.equal(run.verdict, 'OPEN');
  assert.equal(run.gate.status, 'open');
});

test('incomplete before-inventory aborts before any revoke call', async () => {
  const { calls, fetchImpl } = mockFetch(call => {
    if (call.url.includes('/users/entra-1?')) return { body: entraUser(true) };
    return { body: { value: [], '@odata.nextLink':
      'https://graph.microsoft.com/v1.0/users/entra-1/oauth2PermissionGrants' } };
  });
  const run = await runEntraRevocation({ accessToken: 't', fetchImpl,
    userId: 'entra-1', subjectAccountId: 'subj-1', now: () => NOW });
  assert.equal(run.verdict, 'UNVERIFIED');
  assert.equal(run.evidence, null);
  assert.ok(calls.every(c => c.method === 'GET'),
    'no revoke call may be made on an incomplete inventory');
});

test('entra revokeSignInSessions returning value=false fails closed', async () => {
  const { fetchImpl } = mockFetch(call => {
    if (call.method === 'GET' && call.url.includes('/users/entra-1?'))
      return { body: entraUser(true) };
    if (call.method === 'GET') return { body: { value: [] } };
    if (call.url.endsWith('/revokeSignInSessions'))
      return { body: { value: false } };
    throw new Error(`unexpected ${call.method} ${call.url}`);
  });
  const run = await runEntraRevocation({ accessToken: 't', fetchImpl,
    userId: 'entra-1', subjectAccountId: 'subj-1', now: () => NOW });
  assert.equal(run.verdict, 'UNVERIFIED');
  assert.equal(run.evidence, null);
  assert.match(run.error, /value=true/);
});

test('unsigned evidence matches the sign-evidence.mjs inventory shape with vendor source labels', () => {
  const inv = transformGoogleInventory({ user: googleUser(true), tokens: [],
    pagination: complete, additionalProofs: deviceProof,
    revokeReceipts: { signOut: receipt(), tokensDeleted: receipt(),
      suspend: receipt() } });
  const built = buildVendorEvidence({ vendor: 'google',
    connectorId: 'google-connector', subjectAccountId: 'subj-1',
    checkedAt: NOW, inventory: inv });
  assert.equal(built.signed, false);
  assert.deepEqual(Object.keys(built.evidence).sort(),
    ['completeness', 'connectorId', 'items', 'source', 'subjectAccountId',
      'surface']);
  assert.equal(built.evidence.surface, 'sessionsDevices');
  assert.equal(built.evidence.source, VENDOR_SOURCES.google);
  assert.deepEqual(Object.keys(built.evidence.completeness).sort(),
    ['inventoryScope', 'method']);
  assert.ok(built.evidence.items.every(i => i.status === 'REVOKED'));
});

// Auth0 adapter + free/trial tenant kit: synthetic mock fetch only.
// No tenant is created, no network endpoint is touched, and no live
// surface is upgraded. In particular nothing here proves that a Free
// tenant (or its 22-day trial) is entitled to the Enterprise session /
// refresh-token Management API endpoints — that is proven only by a
// real run, and a 403 feature_not_enabled must fail closed.
import test from 'node:test';
import assert from 'node:assert/strict';
import { transformAuth0Inventory, createAuth0Client,
  runAuth0Revocation, buildVendorEvidence, vendorTrustedConnector,
  VendorIncompleteError, VENDOR_SOURCES }
  from '../connector/idp/vendor-adapters.mjs';
import { classifyAuth0Domain, validateTestEmail, freeTenantPlan,
  fetchManagementToken, ensureTestUser, runFreeTenantProof,
  AUTH0_REQUIRED_SCOPES }
  from '../connector/idp/auth0-free-tenant-kit.mjs';
import { SESSION_TYPES, sessionSurface } from '../src/core/detectors.js';
import { generateConnectorKeyPair } from '../src/core/signed-evidence.js';

const NOW = '2026-12-21T00:00:00.000Z';
const receipt = (extra = {}) => ({ ok: true, at: NOW, ...extra });
const statusOf = (items, type) =>
  items.filter(i => i.type === type).map(i => i.status);
const complete = { complete: true, pages: 4 };
const auth0User = blocked => ({ user_id: 'auth0|synthetic1', blocked,
  email: 'leaver@example.invalid' });
const session = () => ({ id: 'sess-synthetic-1',
  user_id: 'auth0|synthetic1', created_at: NOW, updated_at: NOW,
  last_interacted_at: NOW, expires_at: '2026-12-28T00:00:00.000Z',
  clients: [{ client_id: 'app-synthetic-1' }] });
const refreshToken = () => ({ id: 'rt-synthetic-1',
  user_id: 'auth0|synthetic1', client_id: 'app-synthetic-1',
  session_id: 'sess-synthetic-1', rotating: true, created_at: NOW });
const grant = () => ({ id: 'grant-synthetic-1',
  user_id: 'auth0|synthetic1', clientID: 'app-synthetic-1',
  audience: 'https://api.example.invalid', scope: ['openid'] });
const totp = () => ({ id: 'totp|dev_synthetic', type: 'totp',
  confirmed: true, name: 'Authenticator' });
const fullReceipts = () => ({ grantsDeleted: receipt({ count: 1 }),
  deleteRefreshTokens: receipt(), deleteSessions: receipt(),
  invalidateRememberBrowser: receipt(), block: receipt() });

const respond = ({ status = 200, body = null } = {}) => ({ status,
  headers: { get: () => null },
  text: async () => body === null ? '' : JSON.stringify(body) });
function mockFetch(handler) {
  const calls = [];
  return { calls, fetchImpl: async (url, opts = {}) => {
    const call = { url, method: opts.method || 'GET',
      headers: opts.headers || {}, body: opts.body || null,
      signal: opts.signal };
    calls.push(call);
    return respond(await handler(call, calls));
  } };
}

test('auth0 mapping: session/refresh-token/grant/device-factor enumerated ACTIVE, persistent_login UNVERIFIED without proof', () => {
  const inv = transformAuth0Inventory({ user: auth0User(false),
    sessions: [session()], refreshTokens: [refreshToken()],
    grants: [grant()], authenticationMethods: [totp(),
      { id: 'password|synthetic', type: 'password', confirmed: true }],
    pagination: complete });
  assert.deepEqual(statusOf(inv.items, 'active_session'), ['ACTIVE']);
  assert.deepEqual(statusOf(inv.items, 'refresh_token'), ['ACTIVE']);
  assert.deepEqual(statusOf(inv.items, 'personal_access_token'), ['ACTIVE']);
  // password method is not a device and is not counted either way.
  assert.deepEqual(statusOf(inv.items, 'trusted_device'), ['ACTIVE']);
  assert.deepEqual(statusOf(inv.items, 'persistent_login'), ['UNVERIFIED']);
  assert.equal(inv.accountState, 'enabled');
  assert.equal(inv.completeness.complete, true);
  assert.equal(inv.source, 'auth0-management-api');
});

test('blocked user alone with empty lists never proves sessions revoked', () => {
  const inv = transformAuth0Inventory({ user: auth0User(true),
    sessions: [], refreshTokens: [], grants: [],
    authenticationMethods: [], pagination: complete });
  assert.equal(inv.accountState, 'disabled');
  assert.ok(inv.items.every(i => i.status === 'UNVERIFIED'));
});

test('auth0 full proof legs: revoke receipts + empty read-backs + blocked revokes all five types', () => {
  const inv = transformAuth0Inventory({ user: auth0User(true),
    sessions: [], refreshTokens: [], grants: [],
    authenticationMethods: [{ id: 'password|synthetic',
      type: 'password', confirmed: true }],
    pagination: complete, revokeReceipts: fullReceipts() });
  assert.ok(inv.items.every(i => i.status === 'REVOKED'));
  assert.deepEqual(inv.items.map(i => i.type).sort(),
    [...SESSION_TYPES].sort());
  assert.match(inv.items.find(i => i.type === 'trusted_device').proof,
    /not a hardware wipe/);
  assert.match(inv.items.find(i => i.type === 'active_session').proof,
    /access tokens may live until expiry/);
  // Session deletion without refresh-token deletion is not enough.
  const partial = transformAuth0Inventory({ user: auth0User(true),
    sessions: [], refreshTokens: [], grants: [],
    authenticationMethods: [], pagination: complete,
    revokeReceipts: { deleteSessions: receipt(),
      invalidateRememberBrowser: receipt(), grantsDeleted: receipt() } });
  assert.deepEqual(statusOf(partial.items, 'refresh_token'), ['UNVERIFIED']);
  assert.deepEqual(statusOf(partial.items, 'active_session'), ['REVOKED']);
});

test('malformed / unknown auth0 fields fail closed to UNVERIFIED', () => {
  const inv = transformAuth0Inventory({
    user: { user_id: 'auth0|x', blocked: 'true' }, // string, not boolean
    sessions: [{ user_id: 'auth0|x' }], refreshTokens: 'nope',
    grants: [{ id: 'g1' }], // no clientID
    authenticationMethods: [{ id: 'm1', type: 'retina-scan',
        confirmed: true },
      { id: 'm2', type: 'totp', confirmed: false }],
    pagination: complete, revokeReceipts: fullReceipts() });
  assert.equal(inv.accountState, 'unknown');
  assert.equal(inv.completeness.complete, false);
  assert.ok(inv.items.every(i => i.status === 'UNVERIFIED'));
  // Excluded authentication-methods inventory leaves trusted_device
  // UNVERIFIED even with every other leg proven.
  const excluded = transformAuth0Inventory({ user: auth0User(true),
    sessions: [], refreshTokens: [], grants: [],
    authenticationMethods: null, pagination: complete,
    revokeReceipts: fullReceipts() });
  assert.deepEqual(statusOf(excluded.items, 'trusted_device'),
    ['UNVERIFIED']);
  assert.equal(excluded.items.filter(i => i.status === 'REVOKED').length, 4);
});

test('auth0 client: Bearer auth, encoded user id, checkpoint + grants-total pagination followed', async () => {
  const { calls, fetchImpl } = mockFetch(call => {
    if (call.url.endsWith('/api/v2/users/auth0%7Csynthetic1'))
      return { body: auth0User(false) };
    if (call.url.includes('/sessions?take=100') &&
        !call.url.includes('from='))
      return { body: { sessions: [session()], next: 'cursor2' } };
    if (call.url.includes('/sessions?take=100&from=cursor2'))
      return { body: { sessions: [] } };
    if (call.url.includes('/refresh-tokens'))
      return { body: { tokens: [refreshToken()] } };
    if (call.url.includes('/api/v2/grants?') && call.url.includes('page=0'))
      return { body: { grants: [grant()], total: 2, start: 0, limit: 100 } };
    if (call.url.includes('/api/v2/grants?') && call.url.includes('page=1'))
      return { body: { grants: [{ ...grant(), id: 'grant-2' }],
        total: 2, start: 100, limit: 100 } };
    if (call.url.endsWith('/authentication-methods'))
      return { body: [totp()] };
    throw new Error(`unexpected ${call.method} ${call.url}`);
  });
  const client = createAuth0Client({ domain: 'tenant.us.auth0.com',
    accessToken: 'synthetic-mgmt-token', fetchImpl });
  const inv = await client.inventory('auth0|synthetic1');
  assert.equal(inv.sessions.length, 1);
  assert.equal(inv.refreshTokens.length, 1);
  assert.equal(inv.grants.length, 2);
  assert.equal(inv.authenticationMethods.length, 1);
  assert.equal(inv.pagination.complete, true);
  assert.ok(calls.every(c =>
    c.headers.Authorization === 'Bearer synthetic-mgmt-token'));
  assert.ok(calls.every(c => c.signal instanceof AbortSignal));
});

test('auth0 grants pagination without a trustworthy total refuses completeness', async () => {
  const noTotal = mockFetch(() => ({ body: [grant()] })); // bare array
  const client = createAuth0Client({ domain: 'tenant.us.auth0.com',
    accessToken: 't', fetchImpl: noTotal.fetchImpl });
  await assert.rejects(() => client.listGrants('auth0|x'),
    VendorIncompleteError);
  const shifting = mockFetch(call => call.url.includes('page=0')
    ? { body: { grants: [grant()], total: 2, start: 0, limit: 100 } }
    : { body: { grants: [grant()], total: 3, start: 100, limit: 100 } });
  const client2 = createAuth0Client({ domain: 'tenant.us.auth0.com',
    accessToken: 't', fetchImpl: shifting.fetchImpl });
  await assert.rejects(() => client2.listGrants('auth0|x'),
    VendorIncompleteError);
});

test('auth0 revoke sequence: grants, refresh tokens, sessions, remember-browser, device methods only, block', async () => {
  const { calls, fetchImpl } = mockFetch(call => {
    if (call.method === 'DELETE') return { status: 204 };
    if (call.url.endsWith('/invalidate-remember-browser'))
      return { status: 204 };
    if (call.method === 'PATCH') return { body: auth0User(true) };
    throw new Error(`unexpected ${call.method} ${call.url}`);
  });
  const client = createAuth0Client({ domain: 'tenant.us.auth0.com',
    accessToken: 't', fetchImpl, deleteAuthenticationMethods: true,
    now: () => NOW });
  const receipts = await client.revoke('auth0|synthetic1', {
    grants: [grant()],
    authenticationMethods: [totp(),
      { id: 'password|synthetic', type: 'password', confirmed: true }] });
  assert.deepEqual(Object.keys(receipts), ['grantsDeleted',
    'deleteRefreshTokens', 'deleteSessions',
    'invalidateRememberBrowser', 'authenticationMethodsDeleted', 'block']);
  assert.equal(receipts.authenticationMethodsDeleted.count, 1);
  const seq = calls.map(c => `${c.method} ${new URL(c.url).pathname}`);
  assert.deepEqual(seq, [
    'DELETE /api/v2/grants/grant-synthetic-1',
    'DELETE /api/v2/users/auth0%7Csynthetic1/refresh-tokens',
    'DELETE /api/v2/users/auth0%7Csynthetic1/sessions',
    'POST /api/v2/users/auth0%7Csynthetic1/multifactor/actions/invalidate-remember-browser',
    'DELETE /api/v2/users/auth0%7Csynthetic1/authentication-methods/totp%7Cdev_synthetic',
    'PATCH /api/v2/users/auth0%7Csynthetic1']);
  assert.equal(JSON.parse(calls.at(-1).body).blocked, true);
  assert.ok(!calls.some(c => c.url.includes('password')));
});

function statefulAuth0() {
  const state = { blocked: false, sessions: [session()],
    refreshTokens: [refreshToken()], grants: [grant()], methods: [totp()] };
  return { state, ...mockFetch(call => {
    if (call.method === 'GET' && call.url.endsWith('/users/auth0%7Csynthetic1'))
      return { body: auth0User(state.blocked) };
    if (call.method === 'GET' && call.url.includes('/sessions'))
      return { body: { sessions: state.sessions } };
    if (call.method === 'GET' && call.url.includes('/refresh-tokens'))
      return { body: { tokens: state.refreshTokens } };
    if (call.method === 'GET' && call.url.includes('/api/v2/grants?'))
      return { body: { grants: state.grants, total: state.grants.length,
        start: 0, limit: 100 } };
    if (call.method === 'GET' && call.url.endsWith('/authentication-methods'))
      return { body: state.methods };
    if (call.method === 'DELETE' && call.url.includes('/api/v2/grants/')) {
      state.grants = []; return { status: 204 };
    }
    if (call.method === 'DELETE' && call.url.endsWith('/refresh-tokens')) {
      state.refreshTokens = []; return { status: 202 };
    }
    if (call.method === 'DELETE' && call.url.endsWith('/sessions')) {
      state.sessions = []; return { status: 202 };
    }
    if (call.url.endsWith('/invalidate-remember-browser'))
      return { status: 204 };
    if (call.method === 'DELETE' &&
        call.url.includes('/authentication-methods/')) {
      state.methods = []; return { status: 204 };
    }
    if (call.method === 'PATCH') {
      state.blocked = true; return { body: auth0User(true) };
    }
    throw new Error(`unexpected ${call.method} ${call.url}`);
  }) };
}

test('full auth0 run: signed evidence passes the sessionSurface gate', async () => {
  const { fetchImpl } = statefulAuth0();
  const keys = generateConnectorKeyPair();
  const run = await runAuth0Revocation({
    domain: 'tenant.us.auth0.com', accessToken: 'synthetic-token',
    fetchImpl, deleteAuthenticationMethods: true,
    userId: 'auth0|synthetic1', subjectAccountId: 'subj-1',
    connectorId: 'auth0-connector', privateKey: keys.privateKey,
    publicKey: keys.publicKey, now: () => NOW });
  assert.equal(run.verdict, 'VERIFIED-REVOKED');
  assert.equal(run.gate.status, 'verified');
  assert.equal(run.source, VENDOR_SOURCES.auth0);
  assert.equal(run.before.items.find(
    i => i.type === 'active_session').status, 'ACTIVE');
  const gate = sessionSurface(run.evidence, NOW,
    { trustedConnectors: [vendorTrustedConnector('auth0',
        'auth0-connector', keys.publicKey)],
      subjectAccountId: 'subj-1' });
  assert.equal(gate.status, 'verified');
});

test('auth0 run without device-method deletion: enrolled factor stays OPEN at the gate', async () => {
  const { fetchImpl } = statefulAuth0();
  const keys = generateConnectorKeyPair();
  const run = await runAuth0Revocation({
    domain: 'tenant.us.auth0.com', accessToken: 'synthetic-token',
    fetchImpl, userId: 'auth0|synthetic1', subjectAccountId: 'subj-1',
    connectorId: 'auth0-connector', privateKey: keys.privateKey,
    publicKey: keys.publicKey, now: () => NOW });
  assert.equal(run.verdict, 'OPEN');
  assert.equal(run.after.items.find(
    i => i.type === 'trusted_device').status, 'ACTIVE');
});

test('free tenant without Enterprise entitlement: 403 feature_not_enabled fails closed before any revoke', async () => {
  const { calls, fetchImpl } = mockFetch(call => {
    if (call.url.endsWith('/users/auth0%7Csynthetic1'))
      return { body: auth0User(false) };
    if (call.url.includes('/sessions'))
      return { status: 403, body: { statusCode: 403, error: 'Forbidden',
        message: 'Subscription missing entitlement',
        errorCode: 'feature_not_enabled' } };
    throw new Error(`unexpected ${call.method} ${call.url}`);
  });
  const run = await runAuth0Revocation({
    domain: 'tenant.us.auth0.com', accessToken: 'synthetic-token',
    fetchImpl, userId: 'auth0|synthetic1', subjectAccountId: 'subj-1',
    now: () => NOW });
  assert.equal(run.verdict, 'UNVERIFIED');
  assert.equal(run.evidence, null);
  assert.match(run.error, /403/);
  assert.match(run.error, /feature_not_enabled/);
  assert.ok(calls.every(c => c.method === 'GET'),
    'no revoke call may be made when inventory is not entitled');
});

test('unsigned auth0 evidence matches the sign-evidence shape', () => {
  const inv = transformAuth0Inventory({ user: auth0User(true),
    sessions: [], refreshTokens: [], grants: [],
    authenticationMethods: [], pagination: complete,
    revokeReceipts: fullReceipts() });
  const built = buildVendorEvidence({ vendor: 'auth0',
    connectorId: 'auth0-connector', subjectAccountId: 'subj-1',
    checkedAt: NOW, inventory: inv });
  assert.equal(built.signed, false);
  assert.equal(built.evidence.source, 'auth0-management-api');
  assert.equal(built.evidence.surface, 'sessionsDevices');
  assert.ok(built.evidence.items.every(i => i.status === 'REVOKED'));
});

// --- Free/trial tenant kit -------------------------------------------------
test('auth0 domain classification: canonical/regional accepted, custom and reserved refused', () => {
  assert.equal(classifyAuth0Domain('tenant.us.auth0.com').ok, true);
  assert.equal(classifyAuth0Domain('https://dev-abc123.eu.auth0.com').ok,
    true);
  assert.equal(classifyAuth0Domain('tenant.auth0.com').ok, true);
  const custom = classifyAuth0Domain('login.acme.example');
  assert.equal(custom.ok, false);
  assert.equal(custom.kind, 'custom-domain');
  assert.equal(classifyAuth0Domain('manage.auth0.com').ok, false);
  assert.equal(classifyAuth0Domain('auth0.com').ok, false);
  assert.equal(classifyAuth0Domain('not a domain').ok, false);
});

test('test email must carry the lastdayproof-test marker', () => {
  assert.equal(validateTestEmail('zul+lastdayproof-test@example.com').ok,
    true);
  assert.equal(validateTestEmail('employee@example.com').ok, false);
  assert.equal(validateTestEmail('not-an-email').ok, false);
});

test('env plan requires non-production confirmation, never echoes secrets, names Enterprise boundary', () => {
  const env = { AUTH0_DOMAIN: 'tenant.us.auth0.com',
    AUTH0_M2M_CLIENT_ID: 'client-id-value',
    AUTH0_M2M_CLIENT_SECRET: 'secret-value',
    AUTH0_TEST_USER_EMAIL: 'zul+lastdayproof-test@example.com',
    SUBJECT_ACCOUNT_ID: 'acct-1',
    CONNECTOR_PRIVATE_KEY_PEM: 'private-key-value',
    CONNECTOR_PUBLIC_KEY: 'public-key-value' };
  assert.equal(freeTenantPlan(env).ready, false,
    'confirmation env is mandatory: plan is invisible from the domain');
  const plan = freeTenantPlan(
    { ...env, AUTH0_CONFIRM_NON_PRODUCTION_TENANT: '1' });
  assert.equal(plan.ready, true);
  const text = JSON.stringify(plan);
  assert.ok(!text.includes('secret-value'));
  assert.ok(!text.includes('private-key-value'));
  assert.match(plan.signup.url, /auth0\.com\/signup/);
  assert.match(JSON.stringify(plan.signup), /Enterprise/);
  assert.match(JSON.stringify(plan.signup), /22-day/);
  assert.ok(AUTH0_REQUIRED_SCOPES.includes('read:sessions'));
  assert.ok(AUTH0_REQUIRED_SCOPES.includes('delete:refresh_tokens'));
});

test('management token exchange posts client credentials to the tenant audience, secret never in errors', async () => {
  const ok = mockFetch(call => {
    assert.equal(call.url, 'https://tenant.us.auth0.com/oauth/token');
    const body = JSON.parse(call.body);
    assert.equal(body.grant_type, 'client_credentials');
    assert.equal(body.audience, 'https://tenant.us.auth0.com/api/v2/');
    assert.equal(body.client_secret, 'secret-value');
    return { body: { access_token: 'mgmt-token', token_type: 'Bearer' } };
  });
  assert.equal(await fetchManagementToken({
    baseUrl: 'https://tenant.us.auth0.com', clientId: 'cid',
    clientSecret: 'secret-value', fetchImpl: ok.fetchImpl }), 'mgmt-token');
  const denied = mockFetch(() => ({ status: 403,
    body: { error: 'access_denied',
      error_description: 'Client is not authorized' } }));
  await assert.rejects(() => fetchManagementToken({
    baseUrl: 'https://tenant.us.auth0.com', clientId: 'cid',
    clientSecret: 'secret-value', fetchImpl: denied.fetchImpl }),
    e => /403/.test(e.message) && !e.message.includes('secret-value'));
});

test('ensureTestUser creates a labelled user and refuses unlabelled or duplicate existing users', async () => {
  const created = mockFetch(call => {
    if (call.url.includes('/users-by-email')) return { body: [] };
    assert.match(call.url, /\/api\/v2\/users$/);
    const body = JSON.parse(call.body);
    assert.equal(body.connection, 'Username-Password-Authentication');
    assert.equal(body.app_metadata.lastdayproof_test_leaver, true);
    assert.equal(body.verify_email, false);
    return { status: 201, body: { user_id: 'auth0|test1',
      email: body.email, blocked: false, name: body.name,
      app_metadata: body.app_metadata } };
  });
  const out = await ensureTestUser({
    baseUrl: 'https://tenant.us.auth0.com', accessToken: 'tok',
    email: 'zul+lastdayproof-test@example.com',
    password: 'test-password-123', fetchImpl: created.fetchImpl });
  assert.equal(out.created, true);
  assert.equal(out.user.user_id, 'auth0|test1');

  const unlabelled = mockFetch(() => ({ body: [{ user_id: 'auth0|real',
    email: 'zul+lastdayproof-test@example.com', name: 'Real Person' }] }));
  await assert.rejects(() => ensureTestUser({
    baseUrl: 'https://tenant.us.auth0.com', accessToken: 'tok',
    email: 'zul+lastdayproof-test@example.com',
    password: 'test-password-123', fetchImpl: unlabelled.fetchImpl }),
    /not labelled LastDayProof TestLeaver/);

  const duplicate = mockFetch(() => ({ body: [
    { user_id: 'auth0|a' }, { user_id: 'auth0|b' }] }));
  await assert.rejects(() => ensureTestUser({
    baseUrl: 'https://tenant.us.auth0.com', accessToken: 'tok',
    email: 'zul+lastdayproof-test@example.com',
    password: 'test-password-123', fetchImpl: duplicate.fetchImpl }),
    /multiple Auth0 users/);
});

test('full free-tenant run (mock): token -> create user -> revoke -> signed evidence passes gate, secrets absent', async () => {
  const keys = generateConnectorKeyPair();
  let blocked = false;
  const { calls, fetchImpl } = mockFetch(call => {
    if (call.url.endsWith('/oauth/token'))
      return { body: { access_token: 'mgmt-token' } };
    if (call.url.includes('/users-by-email')) return { body: [] };
    if (call.method === 'POST' && call.url.endsWith('/api/v2/users'))
      return { status: 201, body: { user_id: 'auth0|test1',
        email: 'zul+lastdayproof-test@example.com', blocked: false,
        name: 'LastDayProof TestLeaver',
        app_metadata: { lastdayproof_test_leaver: true } } };
    if (call.method === 'GET' && call.url.endsWith('/users/auth0%7Ctest1'))
      return { body: { user_id: 'auth0|test1', blocked } };
    if (call.method === 'GET' && call.url.includes('/sessions'))
      return { body: { sessions: [] } };
    if (call.method === 'GET' && call.url.includes('/refresh-tokens'))
      return { body: { tokens: [] } };
    if (call.method === 'GET' && call.url.includes('/api/v2/grants?'))
      return { body: { grants: [], total: 0, start: 0, limit: 100 } };
    if (call.method === 'GET' && call.url.endsWith('/authentication-methods'))
      return { body: [] };
    if (call.method === 'DELETE') return { status: 202 };
    if (call.url.endsWith('/invalidate-remember-browser'))
      return { status: 204 };
    if (call.method === 'PATCH') {
      blocked = true;
      return { body: { user_id: 'auth0|test1', blocked: true } };
    }
    throw new Error(`unexpected ${call.method} ${call.url}`);
  });
  const result = await runFreeTenantProof({
    AUTH0_DOMAIN: 'tenant.us.auth0.com',
    AUTH0_CONFIRM_NON_PRODUCTION_TENANT: '1',
    AUTH0_M2M_CLIENT_ID: 'cid', AUTH0_M2M_CLIENT_SECRET: 'secret-value',
    AUTH0_TEST_USER_EMAIL: 'zul+lastdayproof-test@example.com',
    AUTH0_TEST_USER_PASSWORD: 'test-password-123',
    SUBJECT_ACCOUNT_ID: 'acct-test-1',
    CONNECTOR_PRIVATE_KEY_PEM: keys.privateKey,
    CONNECTOR_PUBLIC_KEY: keys.publicKey }, { fetchImpl });
  assert.equal(result.verdict, 'VERIFIED-REVOKED');
  assert.equal(result.gate.status, 'verified');
  assert.equal(result.testUser.created, true);
  assert.ok(result.evidence.payload.items.every(
    i => i.status === 'REVOKED'));
  assert.ok(calls.some(c => c.url.endsWith('/oauth/token')));
  const text = JSON.stringify(result);
  assert.ok(!text.includes('secret-value'));
  assert.ok(!text.includes('test-password-123'));
  assert.ok(!text.includes('mgmt-token'));
});

test('missing env fails closed at env-check without any network call', async () => {
  let called = false;
  const result = await runFreeTenantProof({}, {
    fetchImpl: async () => { called = true; throw new Error('must not call'); } });
  assert.equal(result.verdict, 'UNVERIFIED');
  assert.equal(result.stage, 'env-check');
  assert.equal(called, false);
});

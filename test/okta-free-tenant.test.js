// Okta free-tenant kit: synthetic mock fetch only. No tenant is created,
// no network endpoint is touched, and no live surface is upgraded.
import test from 'node:test';
import assert from 'node:assert/strict';
import { classifyOktaBaseUrl, validateTestLogin, freeTenantPlan,
  ensureTestUser, runFreeTenantProof }
  from '../connector/idp/okta-free-tenant-kit.mjs';
import { transformOktaInventory } from '../connector/idp/vendor-adapters.mjs';
import { generateConnectorKeyPair } from '../src/core/signed-evidence.js';

const NOW = '2026-12-20T00:00:00.000Z';
const respond = ({ status = 200, body = null } = {}) => ({ status,
  headers: { get: () => null },
  text: async () => body === null ? '' : JSON.stringify(body) });
function mockFetch(handler) {
  const calls = [];
  return { calls, fetchImpl: async (url, opts = {}) => {
    const call = { url, method: opts.method || 'GET',
      headers: opts.headers || {}, body: opts.body || null };
    calls.push(call);
    return respond(await handler(call));
  } };
}

test('free tenant URL classification accepts integrator/trial, refuses production by default', () => {
  assert.equal(classifyOktaBaseUrl('https://integrator-1234567.okta.com').kind,
    'integrator-free-plan');
  assert.equal(classifyOktaBaseUrl('https://trial-1234567.okta.com').kind,
    'free-trial');
  const prod = classifyOktaBaseUrl('https://acme.okta.com');
  assert.equal(prod.ok, false);
  assert.match(prod.reason, /refusing by default/);
  assert.equal(classifyOktaBaseUrl('http://integrator-1.okta.com').ok, false);
  assert.equal(classifyOktaBaseUrl('https://evil.example.com').ok, false);
});

test('test login must carry the lastdayproof-test marker', () => {
  assert.equal(validateTestLogin('zul+lastdayproof-test@business.example').ok, true);
  assert.equal(validateTestLogin('employee@business.example').ok, false);
  assert.equal(validateTestLogin('not-an-email').ok, false);
});

test('env plan never echoes secrets and names the browser signup steps', () => {
  const plan = freeTenantPlan({
    OKTA_BASE_URL: 'https://integrator-1234567.okta.com',
    OKTA_API_TOKEN: 'secret-token-value',
    OKTA_TEST_USER_LOGIN: 'zul+lastdayproof-test@business.example',
    SUBJECT_ACCOUNT_ID: 'acct-1',
    CONNECTOR_PRIVATE_KEY_PEM: 'private-key-value',
    CONNECTOR_PUBLIC_KEY: 'public-key-value' });
  assert.equal(plan.ready, true);
  const text = JSON.stringify(plan);
  assert.ok(!text.includes('secret-token-value'));
  assert.ok(!text.includes('private-key-value'));
  assert.match(plan.signup.url, /developer\.okta\.com\/signup/);
  assert.equal(freeTenantPlan({}).ready, false);
});

test('ensureTestUser creates a labelled user and refuses an unlabelled existing one', async () => {
  const created = mockFetch(call => {
    if (call.method === 'GET') return { status: 404, body: { errorSummary: 'not found' } };
    assert.match(call.url, /\/api\/v1\/users\?activate=true$/);
    const body = JSON.parse(call.body);
    assert.equal(body.profile.firstName, 'LastDayProof');
    assert.equal(body.credentials.password.value, 'test-password-123');
    return { status: 201, body: { id: '00uTest1', status: 'ACTIVE',
      profile: body.profile } };
  });
  const out = await ensureTestUser({
    baseUrl: 'https://integrator-1234567.okta.com', apiToken: 'tok',
    login: 'zul+lastdayproof-test@business.example',
    password: 'test-password-123', fetchImpl: created.fetchImpl });
  assert.equal(out.created, true);
  assert.equal(out.user.id, '00uTest1');

  const existing = mockFetch(() => ({ body: { id: '00uReal', status: 'ACTIVE',
    profile: { firstName: 'Real', lastName: 'Person' } } }));
  await assert.rejects(() => ensureTestUser({
    baseUrl: 'https://integrator-1234567.okta.com', apiToken: 'tok',
    login: 'zul+lastdayproof-test@business.example',
    password: 'test-password-123', fetchImpl: existing.fetchImpl }),
    /not labelled LastDayProof TestLeaver/);
});

test('okta device inventory: empty complete read-back proves trusted_device, active device stays ACTIVE', () => {
  const base = { user: { id: '00uTest1', status: 'DEPROVISIONED' },
    grants: [], pagination: { complete: true, pages: 2 },
    revokeReceipts: { clearSessions: { ok: true, at: NOW } } };
  const empty = transformOktaInventory({ ...base, devices: [] });
  assert.ok(empty.items.every(i => i.status === 'REVOKED'));
  const active = transformOktaInventory({ ...base,
    devices: [{ device: { id: 'dev-1', status: 'ACTIVE',
      profile: { platform: 'ANDROID' } } }] });
  assert.equal(active.items.find(i => i.type === 'trusted_device').status,
    'ACTIVE');
  const malformed = transformOktaInventory({ ...base, devices: [{}] });
  assert.equal(malformed.completeness.complete, false);
});

test('full free-tenant run (mock): create user -> revoke -> signed evidence passes gate', async () => {
  const keys = generateConnectorKeyPair();
  let deprovisioned = false;
  const { calls, fetchImpl } = mockFetch(call => {
    if (call.method === 'GET' && call.url.includes('/users/zul%2Blastdayproof-test'))
      return { status: 404, body: { errorSummary: 'not found' } };
    if (call.method === 'POST' && call.url.endsWith('/api/v1/users?activate=true'))
      return { status: 201, body: { id: '00uTest1', status: 'ACTIVE',
        profile: { firstName: 'LastDayProof', lastName: 'TestLeaver',
          login: 'zul+lastdayproof-test@business.example' } } };
    if (call.method === 'GET' && call.url.endsWith('/api/v1/users/00uTest1'))
      return { body: { id: '00uTest1',
        status: deprovisioned ? 'DEPROVISIONED' : 'ACTIVE' } };
    if (call.method === 'GET' && call.url.endsWith('/grants')) return { body: [] };
    if (call.method === 'GET' && call.url.endsWith('/devices')) return { body: [] };
    if (call.method === 'DELETE' && call.url.includes('/sessions?oauthTokens=true'))
      return { status: 204 };
    if (call.method === 'POST' && call.url.endsWith('/lifecycle/deactivate')) {
      deprovisioned = true;
      return { body: { id: '00uTest1', status: 'DEPROVISIONED' } };
    }
    throw new Error(`unexpected ${call.method} ${call.url}`);
  });
  const result = await runFreeTenantProof({
    OKTA_BASE_URL: 'https://integrator-1234567.okta.com',
    OKTA_API_TOKEN: 'synthetic-token',
    OKTA_TEST_USER_LOGIN: 'zul+lastdayproof-test@business.example',
    OKTA_TEST_USER_PASSWORD: 'test-password-123',
    SUBJECT_ACCOUNT_ID: 'acct-test-1',
    CONNECTOR_PRIVATE_KEY_PEM: keys.privateKey,
    CONNECTOR_PUBLIC_KEY: keys.publicKey }, { fetchImpl });
  assert.equal(result.verdict, 'VERIFIED-REVOKED');
  assert.equal(result.gate.status, 'verified');
  assert.equal(result.tenant.kind, 'integrator-free-plan');
  assert.equal(result.testUser.created, true);
  assert.ok(result.evidence.payload.items.every(i => i.status === 'REVOKED'));
  assert.ok(calls.some(c => c.url.endsWith('/devices')));
  assert.ok(!JSON.stringify(result).includes('synthetic-token'));
  assert.ok(!JSON.stringify(result).includes('test-password-123'));
});

test('missing env fails closed at env-check without any network call', async () => {
  let called = false;
  const result = await runFreeTenantProof({}, {
    fetchImpl: async () => { called = true; throw new Error('must not call'); } });
  assert.equal(result.verdict, 'UNVERIFIED');
  assert.equal(result.stage, 'env-check');
  assert.equal(called, false);
});

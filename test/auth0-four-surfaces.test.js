import test from 'node:test';
import assert from 'node:assert/strict';
import { runFourSurfaces } from '../connector/idp/auth0-four-surfaces.mjs';

function mockFetch() {
  const state = { grants: [], actions: [], clients: [], roles: [],
    userRoles: [], orgs: [] };
  const reply = (status, body) => ({ status,
    json: async () => body });
  const list = items => reply(200,
    { total: items.length, start: 0, limit: 100,
      grants: items, actions: items, clients: items, roles: items,
      organizations: items, client_grants: items });
  return async (url, opts = {}) => {
    const path = new URL(url).pathname;
    const method = opts.method || 'GET';
    const json = opts.body ? JSON.parse(opts.body) : {};
    if (path.endsWith('/users-by-email')) return reply(200,
      [{ user_id: 'auth0|test', blocked: true,
        app_metadata: { lastdayproof_test_leaver: true } }]);
    if (path.endsWith('/clients') && method === 'POST') {
      const c = { client_id: 'cred1', name: json.name,
        client_secret: 'must-never-leak' };
      state.clients.push(c); return reply(201, c);
    }
    if (path.endsWith('/clients')) return list(state.clients);
    if (/\/clients\/cred1$/.test(path) && method === 'DELETE') {
      state.clients = []; return reply(204, null);
    }
    if (/\/clients\/cred1$/.test(path)) return reply(404, {});
    if (path.endsWith('/client-grants') && method === 'POST') {
      const g = { id: 'grant1', audience: json.audience };
      state.grants.push(g); return reply(201, g);
    }
    if (path.endsWith('/client-grants')) return list(state.grants);
    if (/\/client-grants\/grant1$/.test(path)) {
      state.grants = []; return reply(204, null);
    }
    if (path.endsWith('/actions/actions') && method === 'POST') {
      const a = { id: 'act1', name: json.name };
      state.actions.push(a); return reply(201, a);
    }
    if (path.endsWith('/actions/actions')) return list(state.actions);
    if (/\/actions\/actions\/act1$/.test(path)) {
      state.actions = []; return reply(204, null);
    }
    if (path === '/api/v2/roles' && method === 'POST') {
      const r = { id: 'role1', name: json.name };
      state.roles.push(r); return reply(201, r);
    }
    if (/\/users\/[^/]+\/roles$/.test(path) && method === 'POST') {
      state.userRoles = [...state.roles]; return reply(204, null);
    }
    if (/\/users\/[^/]+\/roles$/.test(path) &&
        method === 'DELETE') {
      state.userRoles = []; return reply(204, null);
    }
    if (/\/users\/[^/]+\/roles$/.test(path))
      return list(state.userRoles);
    if (/\/organizations$/.test(path)) return list(state.orgs);
    if (/\/roles\/role1$/.test(path)) {
      state.roles = []; return reply(204, null);
    }
    if (path === '/api/v2/roles') return list(state.roles);
    return reply(404, { error: 'unmocked ' + path });
  };
}

test('four Auth0 surfaces verified through production gates, no secret leak',
  async () => {
    const r = await runFourSurfaces({
      baseUrl: 'https://tenant.us.auth0.com', token: 't',
      clientId: 'm2m', email: 'x+lastdayproof-test@example.com',
      subjectAccountId: 'acct-test-9',
      fetchImpl: mockFetch(), suffix: 'test' });
    assert.equal(r.ok, true);
    assert.deepEqual(Object.values(r.gates),
      ['verified', 'verified', 'verified', 'verified']);
    assert.ok(!JSON.stringify(r).includes('must-never-leak'));
  });

test('non-test email refused before any write', async () => {
  await assert.rejects(runFourSurfaces({
    baseUrl: 'https://tenant.us.auth0.com', token: 't', clientId: 'm2m',
    email: 'real@example.com', subjectAccountId: 'acct-test-9',
    fetchImpl: mockFetch() }),
    /lastdayproof-test/);
});

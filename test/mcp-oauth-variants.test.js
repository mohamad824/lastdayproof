// Guard tests for the external-MCP OAuth experiment variants
// (connector/mcp-oauth-flow.mjs). Each variant must stay exactly the
// single-variable experiment its label claims; drift here would waste a
// single-use consent and misattribute an Atlassian-side rejection.
// Authenticated external MCP tools/list is not proven by these tests:
// they pin the request shapes only, no live consent is involved.
import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  VARIANTS, variantConfig, buildAuthorizeParams, buildTokenParams, buildDcrBody,
} from '../connector/mcp-oauth-flow.mjs';

const RESOURCE = 'https://mcp.atlassian.com/forge/f4f9b85e-e38a-4f7b-ab65-26359c5602da';
const REDIRECT = 'https://mohamad824.github.io/backupblindspot-privacy/oauth/callback.html';
const AUTH = {
  clientId: 'client-x', redirectUri: REDIRECT,
  state: 'state-x', challenge: 'challenge-x', resource: RESOURCE,
};
const TOKEN = {
  code: 'code-x', redirectUri: REDIRECT, clientId: 'client-x',
  verifier: 'verifier-x', resource: RESOURCE, clientSecret: 'secret-x',
};
// scopes_supported of the live protected-resource metadata (re-verified
// 20 Dec 2026: PRM HTTP 200, resource match, same set as FreshMandate).
const PRM_SCOPES = new Set([
  'email', 'offline_access', 'read:account', 'read:all:twg',
  'read:comment:confluence', 'read:component:compass',
  'read:confluence-user', 'read:event:compass',
  'read:hierarchical-content:confluence', 'read:jira-work', 'read:me',
  'read:metric:compass', 'read:page:confluence', 'read:scorecard:compass',
  'read:space:confluence', 'search:confluence', 'write:all:twg',
  'write:comment:confluence', 'write:component:compass', 'write:jira-work',
  'write:page:confluence', 'write:scorecard:compass',
]);

test('bb-scopes is exactly the BackupBlindspot-proven request', () => {
  const cfg = variantConfig('bb-scopes');
  assert.deepEqual(cfg.scopes, [
    'read:me', 'read:account', 'offline_access', 'read:jira-work',
    'write:jira-work', 'search:confluence', 'read:page:confluence',
    'read:all:twg', 'read:confluence-user', 'read:space:confluence',
  ]);
  assert.equal(cfg.authMethod, 'none');
  assert.equal(cfg.audience, false);
  assert.equal(buildAuthorizeParams(cfg, AUTH).resource, RESOURCE);
  assert.equal(buildTokenParams(cfg, TOKEN).resource, RESOURCE);
});

test('every variant requests only resource-supported scopes', () => {
  for (const name of Object.keys(VARIANTS)) {
    for (const scope of variantConfig(name).scopes) {
      assert.ok(PRM_SCOPES.has(scope), `${name}: ${scope} not in scopes_supported`);
    }
  }
});

test('unknown variant fails closed instead of silently using base scopes', () => {
  assert.throws(() => variantConfig('bb-scope'), /unknown variant/);
});

test('resource/audience/secret placement matches each label', () => {
  const noTok = variantConfig('no-resource-token');
  assert.equal(buildAuthorizeParams(noTok, AUTH).resource, RESOURCE);
  assert.equal('resource' in buildTokenParams(noTok, TOKEN), false);

  const noAuth = variantConfig('no-resource-authorize');
  assert.equal('resource' in buildAuthorizeParams(noAuth, AUTH), false);
  assert.equal(buildTokenParams(noAuth, TOKEN).resource, RESOURCE);

  for (const name of Object.keys(VARIANTS)) {
    const cfg = variantConfig(name);
    const a = buildAuthorizeParams(cfg, AUTH);
    const t = buildTokenParams(cfg, TOKEN);
    // audience only in the audience variant (proven pattern omits it)
    assert.equal('audience' in a, name === 'audience', name);
    assert.equal('audience' in t, name === 'audience', name);
    // client_secret in body only for secret-post; basic uses the header
    assert.equal('client_secret' in t, name === 'secret-post', name);
    assert.equal('client_id' in t, name !== 'secret-basic', name);
    assert.equal(a.code_challenge_method, 'S256', name);
  }
});

test('minimal and no-offline isolate scope and refresh-grant variables', () => {
  assert.deepEqual(variantConfig('minimal').scopes,
    ['read:me', 'offline_access', 'read:jira-work']);
  const noOffline = variantConfig('no-offline');
  assert.equal(noOffline.scopes.includes('offline_access'), false);
  assert.deepEqual(noOffline.grantTypes, ['authorization_code']);
});

test('DCR body is exactly the proven ai.dcr3p public-client shape', () => {
  assert.deepEqual(buildDcrBody(variantConfig('bb-scopes'), REDIRECT), {
    profile: 'ai.dcr3p',
    client_name: 'LastDayProof external MCP check',
    redirect_uris: [REDIRECT],
    grant_types: ['authorization_code', 'refresh_token'],
    response_types: ['code'],
    token_endpoint_auth_method: 'none',
    scope: 'read:me read:account offline_access read:jira-work write:jira-work '
      + 'search:confluence read:page:confluence read:all:twg '
      + 'read:confluence-user read:space:confluence',
  });
  // Only secret-basic registers confidential; no-offline drops refresh.
  assert.equal(buildDcrBody(variantConfig('secret-basic'), REDIRECT).token_endpoint_auth_method,
    'client_secret_basic');
  assert.equal(buildDcrBody(variantConfig('secret-post'), REDIRECT).token_endpoint_auth_method, 'none');
  assert.deepEqual(buildDcrBody(variantConfig('no-offline'), REDIRECT).grant_types,
    ['authorization_code']);
});

// Synthetic-state CLI checks: no browser, no real code, no network beyond
// a refused loopback port. A refused validation must never consume the
// flow (the real code stays exchangeable); a consumed exchange deletes
// the state file even when the token POST fails.
function syntheticState(overrides = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'ldp-mcp-test-'));
  const path = join(dir, 'state.json');
  writeFileSync(path, JSON.stringify({
    createdAt: new Date().toISOString(), consumed: false, variant: 'bb-scopes',
    resource: RESOURCE, redirectUri: REDIRECT,
    scope: variantConfig('bb-scopes').scopes.join(' '),
    tokenEndpoint: 'http://127.0.0.1:9/token', clientId: 'client-x',
    clientSecret: null, verifier: 'verifier-x', state: 'state-x',
    authorizeUrl: 'https://example.invalid/authorize',
    ...overrides,
  }), { mode: 0o600 });
  return path;
}
function runExchange(statePath, callbackUrl) {
  try {
    const out = execFileSync(process.execPath,
      ['connector/mcp-oauth-flow.mjs', 'exchange', callbackUrl, '--tools-list-only'],
      { cwd: new URL('..', import.meta.url).pathname, encoding: 'utf8',
        env: { ...process.env, LDP_OAUTH_STATE: statePath } });
    return { code: 0, out };
  } catch (err) {
    return { code: err.status, out: `${err.stdout ?? ''}${err.stderr ?? ''}` };
  }
}

test('exchange with mismatched state refuses and does not consume the flow', () => {
  const path = syntheticState();
  const r = runExchange(path, `${REDIRECT}?code=code-x&state=other-flow`);
  assert.notEqual(r.code, 0);
  assert.match(r.out, /state mismatch/);
  assert.equal(existsSync(path), true);
  assert.equal(JSON.parse(readFileSync(path, 'utf8')).consumed, false);
});

test('exchange with drifted scope label refuses before consuming; valid shape consumes once and deletes state', () => {
  const drifted = syntheticState({ scope: 'read:me' });
  const r1 = runExchange(drifted, `${REDIRECT}?code=code-x&state=state-x`);
  assert.notEqual(r1.code, 0);
  assert.match(r1.out, /does not match its variant label/);
  assert.equal(JSON.parse(readFileSync(drifted, 'utf8')).consumed, false);

  const valid = syntheticState();
  const r2 = runExchange(valid, `${REDIRECT}?code=code-x&state=state-x`);
  assert.notEqual(r2.code, 0); // loopback token endpoint refuses: no token, no claim
  assert.match(r2.out, /FLOW_STATE=deleted/);
  assert.equal(existsSync(valid), false);
});

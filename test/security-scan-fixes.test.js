// Regression tests for the 21 Dec 2026 security-scan fixes
// (CodeQL 13 high alerts: insufficient-password-hash,
// incomplete-url-substring-sanitization, clear-text-logging).
// Fixes, not dismissals: scrypt password KDF in the local test IdP,
// exact-host/exact-URL doc claim checks, and operator-output
// redaction (authorize URL to a 0600 file, stdout redacted).
import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { redactForOperator, redactUrl, REDACTED } from '../connector/redact.mjs';
import { hasExactHost, hasExactUrl } from '../connector/check-consistency.mjs';
import { createLocalIdp } from '../connector/idp/local-idp.mjs';

test('redactForOperator masks secret/state/code/challenge/token fields, keeps public payload', () => {
  const out = redactForOperator({
    apiTokens: { digest: 'abc', signature: { alg: 'ed25519', value: 'sig' } },
    credentialExposure: { items: [{ id: 't1', status: 'REVOKED' }] },
    publicKey: 'pub', state: 's3cr3t-state', code: 's3cr3t-code',
    code_challenge: 's3cr3t-challenge', verifier: 's3cr3t-verifier',
    accessToken: 's3cr3t-token', clientSecret: 's3cr3t-client',
    privateKey: 's3cr3t-key', password: 's3cr3t-pw',
    nested: { authorization: 'Bearer s3cr3t', keep: 'visible' },
  });
  const text = JSON.stringify(out);
  assert.ok(!text.includes('s3cr3t'), text);
  assert.equal(out.state, REDACTED);
  assert.equal(out.publicKey, 'pub');
  assert.equal(out.apiTokens.signature.value, 'sig');
  assert.equal(out.credentialExposure.items[0].status, 'REVOKED');
  assert.equal(out.nested.keep, 'visible');
});

test('redactUrl masks state/challenge/code/token params, keeps host and path', () => {
  const redacted = redactUrl(
    'https://auth.example.invalid/authorize?client_id=c1&state=st-1' +
    '&code_challenge=ch-1&code=cd-1&access_token=at-1&scope=read');
  assert.ok(!/st-1|ch-1|cd-1|at-1/.test(redacted), redacted);
  const u = new URL(redacted);
  assert.equal(u.hostname, 'auth.example.invalid');
  assert.equal(u.pathname, '/authorize');
  assert.equal(u.searchParams.get('scope'), 'read');
  assert.equal(redactUrl('not a url'), REDACTED);
});

test('hasExactHost: exact host counts, lookalikes never do', () => {
  const host = 'mzul7734.atlassian.net';
  assert.equal(hasExactHost(`production ${host} — brand-new`, host), true);
  assert.equal(hasExactHost(`on ${host}, exactly 4 tools`, host), true);
  assert.equal(hasExactHost(`https://${host}/wiki`, host), true);
  for (const lookalike of [
    `https://evil-${host}/`,
    `https://${host}.evil.example/`,
    `https://${host}@evil.example/`,
    `https://evil.example/${host}`,
    `https://evil.example/?next=${host}`,
    `evil-${host}`,
    `${host}.evil.example`,
    `${host}@evil.example`,
    `evil.example/${host}`,
    `x${host}`,
  ]) assert.equal(hasExactHost(lookalike, host), false, lookalike);
});

test('hasExactUrl: exact video URL counts, lookalike host/path never do', () => {
  const video = 'https://youtu.be/2-czriFG4Gk';
  assert.equal(hasExactUrl(`Demo: ${video}.`, video), true);
  assert.equal(hasExactUrl(`(${video})`, video), true);
  for (const lookalike of [
    'https://youtu.be.evil.example/2-czriFG4Gk',
    'https://evil-youtu.be/2-czriFG4Gk',
    'https://youtu.be@evil.example/2-czriFG4Gk',
    'https://evil.example/youtu.be/2-czriFG4Gk',
    'https://youtu.be/OTHERVIDEO1',
    'http://youtu.be/2-czriFG4Gk',
  ]) assert.equal(hasExactUrl(lookalike, video), false, lookalike);
});

test('local test IdP stores passwords with scrypt KDF, timing-safe verify', async () => {
  const source = readFileSync(
    new URL('../connector/idp/local-idp.mjs', import.meta.url), 'utf8');
  assert.match(source, /scryptSync/);
  assert.ok(!/passwordHash:\s*(sha256|credentialDigest)/.test(source),
    'password must never be stored as a fast hash');
  const idp = createLocalIdp();
  const baseUrl = await idp.listen();
  try {
    const post = async (path, body, headers = {}) => {
      const res = await fetch(`${baseUrl}${path}`, { method: 'POST',
        headers: { 'Content-Type': 'application/json', ...headers },
        body: JSON.stringify(body) });
      return { status: res.status, body: await res.json() };
    };
    const created = await post('/admin/users',
      { username: 'kdf@example.invalid', password: 'correct-horse-1' },
      { Authorization: `Bearer ${idp.adminKey}` });
    assert.equal(created.status, 201);
    const wrong = await post('/token', { grant_type: 'password',
      username: 'kdf@example.invalid', password: 'wrong-horse-2' });
    assert.equal(wrong.status, 400);
    const right = await post('/token', { grant_type: 'password',
      username: 'kdf@example.invalid', password: 'correct-horse-1' });
    assert.equal(right.status, 200);
    assert.ok(right.body.access_token);
  } finally { await idp.close(); }
});

test('mcp-oauth status never prints state/challenge; authorize URL goes to 0600 file', () => {
  const dir = mkdtempSync(join(tmpdir(), 'ldp-mcp-redact-'));
  const statePath = join(dir, 'state.json');
  const authorizeUrl = 'https://auth.example.invalid/authorize' +
    '?client_id=c1&state=STATE-SECRET-1&code_challenge=CHALLENGE-SECRET-1';
  writeFileSync(statePath, JSON.stringify({
    createdAt: new Date().toISOString(), consumed: false, variant: 'bb-scopes',
    authorizeUrl,
  }), { mode: 0o600 });
  const out = execFileSync(process.execPath,
    ['connector/mcp-oauth-flow.mjs', 'status'],
    { cwd: new URL('..', import.meta.url).pathname, encoding: 'utf8',
      env: { ...process.env, LDP_OAUTH_STATE: statePath } });
  assert.ok(!out.includes('STATE-SECRET-1'), out);
  assert.ok(!out.includes('CHALLENGE-SECRET-1'), out);
  assert.match(out, /AUTHORIZE_URL_REDACTED=https:\/\/auth\.example\.invalid\/authorize/);
  const file = join(dir, 'authorize-url.txt');
  assert.equal(readFileSync(file, 'utf8').trim(), authorizeUrl);
  assert.equal(statSync(file).mode & 0o777, 0o600);
});

test('manager-attestation CLI prints public attestation only, no private key', () => {
  const out = execFileSync(process.execPath,
    ['connector/manager-attestation.mjs'],
    { cwd: new URL('..', import.meta.url).pathname, encoding: 'utf8',
      env: { ...process.env, EXIT_ID: 'EXIT-TEST', LEAVER_ACCOUNT_ID: 'u1',
        LEAVER_EMAIL: 'leaver@example.invalid',
        ATTESTOR_EMAIL: 'manager@example.invalid', LABEL: 'test-manager' } });
  const attestation = JSON.parse(out);
  assert.ok(attestation.publicKey);
  assert.equal(attestation.signature.alg, 'ed25519');
  assert.ok(!/private/i.test(out), out);
});

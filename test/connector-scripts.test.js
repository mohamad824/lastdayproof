import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { writeFileSync, mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os'; import { join } from 'node:path';
import { generateConnectorKeyPair, buildSignedEvidence, completenessFor } from '../src/core/signed-evidence.js';
import { sessionSurface, credentialSurface, delegatedSurface, SESSION_TYPES } from '../src/core/detectors.js';
import { mapAtlassianApiTokens, paginateCursor } from '../connector/lib.mjs';
const now = new Date().toISOString();
test('signed builder round-trips all three detector surfaces verified', () => {
  const k = generateConnectorKeyPair();
  const trusted = [{ connectorId: 'c1', source: 'idp', alg: 'ed25519', publicKey: k.publicKey,
    surfaces: ['sessionsDevices','credentialExposure','delegatedAccess'] }];
  const opts = { subjectAccountId: 'u1', trustedConnectors: trusted };
  const sign = (surface, items) => buildSignedEvidence({ connectorId: 'c1', source: 'idp', surface,
    checkedAt: now, subjectAccountId: 'u1', items, privateKey: k.privateKey,
    completeness: completenessFor(items, 'full export', surface, now, 'c1') });
  assert.equal(sessionSurface(sign('sessionsDevices',
    SESSION_TYPES.map(type => ({ type, status: 'REVOKED', revokedAt: now }))), now, opts).status, 'verified');
  assert.equal(credentialSurface(sign('credentialExposure', []), now, opts).status, 'verified');
  assert.equal(delegatedSurface(sign('delegatedAccess', []), now, opts).status, 'verified');
  // tampered signed evidence fails
  const ev = sign('credentialExposure', []); ev.payload.items.push({ id: 'x', status: 'active', attribution: 'reliable' });
  assert.equal(credentialSurface(ev, now, opts).status, 'unavailable');
});
test('sign-evidence CLI produces verifiable evidence', () => {
  const k = generateConnectorKeyPair();
  const dir = mkdtempSync(join(tmpdir(), 'ldp-'));
  const inv = join(dir, 'inv.json');
  writeFileSync(inv, JSON.stringify({ connectorId: 'cli', source: 'okta-export',
    surface: 'sessionsDevices', subjectAccountId: 'u1',
    items: SESSION_TYPES.map(type => ({ type, status: 'REVOKED', revokedAt: now })),
    completeness: { method: 'okta full export', inventoryScope: 'all sessions' } }));
  const out = JSON.parse(execFileSync('node', ['connector/sign-evidence.mjs', inv],
    { env: { ...process.env, CONNECTOR_PRIVATE_KEY_PEM: k.privateKey }, encoding: 'utf8' }));
  const r = sessionSurface(out.sessionsDevices, new Date(Date.now()+60000).toISOString(), { subjectAccountId: 'u1',
    trustedConnectors: [{ connectorId: 'cli', source: 'okta-export', alg: 'ed25519', publicKey: k.publicKey }] });
  assert.equal(r.status, 'verified');
});
test('atlassian admin token mapping filters subject, metadata only', () => {
  const items = mapAtlassianApiTokens([
    { id: '1', name: 'ci', accountId: 'u1', status: 'active' },
    { id: '2', name: 'other', accountId: 'u2', status: 'active' }],
    { accountId: 'u1' });
  assert.equal(items.length, 1); assert.equal(items[0].name, 'ci');
});
test('real Admin API shape: data/user.id/label/ALLOWED maps live, never dropped', () => {
  // Regression: the documented shape nests owner under user{}. The old
  // mapper filtered on top-level accountId/email, dropped every real
  // token, and would have signed an empty inventory as complete.
  const items = mapAtlassianApiTokens([
    { id: 't1', label: 'ci-token', status: 'ALLOWED', expiresAt: '2099-01-01T00:00:00Z',
      lastActiveAt: now, user: { id: 'u1', email: 'leaver@example.com' }, scopes: ['read:jira-work'] },
    { id: 't2', label: 'blocked', status: 'BLOCKED', user: { id: 'u1', email: 'leaver@example.com' } },
    { id: 't3', label: 'stale', status: 'ALLOWED', expiresAt: '2020-01-01T00:00:00Z',
      user: { id: 'u1', email: 'leaver@example.com' } },
    { id: 't4', label: 'other-person', status: 'ALLOWED', user: { id: 'u2', email: 'x@example.com' } }],
    { accountId: 'u1', email: 'leaver@example.com' }, now);
  assert.equal(items.length, 3);
  assert.deepEqual(items.map(i => [i.name, i.status]),
    [['ci-token', 'active'], ['blocked', 'disabled'], ['stale', 'expired']]);
  assert.equal(items[0].owner, 'u1');
  assert.match(items[1].revocationProof, /BLOCKED/);
  assert.match(items[2].revocationProof, /expiresAt=/);
});
test('pagination completeness flag', async () => {
  const pages = [{ items: [1], nextCursor: 'a' }, { items: [2] }];
  let i = 0; const r = await paginateCursor(async () => pages[i++]);
  assert.deepEqual(r, { items: [1, 2], complete: true, pages: 2 });
  let c = 0;
  const capped = await paginateCursor(async () => ({ items: [1], nextCursor: `x${++c}` }), 2);
  assert.equal(capped.complete, false);
});
test('pagination follows Admin API data + links.next; malformed page throws', async () => {
  const pages = [
    { data: [{ id: 'a' }], links: { next: 'https://api.atlassian.com/admin/api-access/v1/orgs/o/api-tokens?cursor=2' } },
    { data: [{ id: 'b' }], links: { self: 'x' } }];
  let i = 0; const seen = [];
  const r = await paginateCursor(async next => { seen.push(next); return pages[i++]; });
  assert.deepEqual(r.items.map(t => t.id), ['a', 'b']);
  assert.match(seen[1], /cursor=2/);
  await assert.rejects(() => paginateCursor(async () => ({ unexpected: true })),
    /malformed Admin API page/);
  await assert.rejects(() => paginateCursor(async () =>
    ({ data: [], links: { next: 'https://api.atlassian.com/x?cursor=same' } })),
    /repeats a next link/);
});
test('atlassian-admin --check reports absent env without values, exit 2', () => {
  let out = ''; let code = 0;
  try {
    out = execFileSync('node', ['connector/atlassian-admin.mjs', '--check'],
      { env: { PATH: process.env.PATH }, encoding: 'utf8' });
  } catch (e) { code = e.status; out = e.stdout; }
  assert.equal(code, 2);
  const report = JSON.parse(out);
  assert.equal(report.ready, false);
  assert.equal(report.env.ATLASSIAN_ADMIN_API_KEY, 'absent');
  assert.match(report.requiredScope, /read:tokens:admin/);
});

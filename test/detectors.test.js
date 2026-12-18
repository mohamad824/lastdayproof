import { test } from 'node:test';
import assert from 'node:assert';
import { correlateShadowIdentities, sessionSurface, credentialSurface,
  delegatedSurface, stripSecrets, SESSION_TYPES } from '../src/core/detectors.js';
const T = '2026-12-18T12:00:00.000Z';
const digest = 'a'.repeat(64);
const emp = { name: 'Rina Prameswari', email: 'rina.prameswari@example.com', accountId: '712020:abc' };
const corr = cands => correlateShadowIdentities(emp, cands, { source: 'atlassian-api', checkedAt: T, searched: ['rina'] });

test('shadow: exact email diff account = high confidence candidate, not same-person conclusion', () => {
  const s = corr([{ accountId: '712020:x', displayName: 'R P', emailAddress: 'rina.prameswari@example.com', active: true }]);
  assert.equal(s.status, 'open');
  const i = s.evidence.identities[0];
  assert.equal(i.confidence, 'high');
  assert.match(i.conclusion, /does not prove same person/);
  assert.ok(i.relationshipEvidence.length && i.source && i.verificationStatus);
});
test('shadow: exact name only = medium; partial token = low -> unavailable review', () => {
  const med = corr([{ accountId: '712020:x', displayName: 'Rina Prameswari', emailAddress: 'other@elsewhere.test', active: true }]);
  assert.equal(med.evidence.identities[0].confidence, 'medium');
  assert.equal(med.status, 'open');
  const low = corr([{ accountId: '712020:y', displayName: 'Rina Other', emailAddress: 'rina@elsewhere.test', active: true }]);
  assert.equal(low.evidence.identities[0].confidence, 'low');
  assert.equal(low.status, 'unavailable'); // similarity alone never concludes
});
test('shadow: inactive candidate and self excluded -> verified', () => {
  const s = corr([{ accountId: '712020:abc', displayName: 'Rina Prameswari', active: true },
    { accountId: '712020:z', displayName: 'Rina Prameswari', emailAddress: 'rina.p2@example.com', active: false }]);
  assert.equal(s.status, 'verified');
  assert.equal(s.evidence.identities[0].verificationStatus, 'inactive-candidate');
});
test('session: ACTIVE item open; all REVOKED verified; missing type UNVERIFIED', () => {
  const mk = items => sessionSurface({ source: 'idp', checkedAt: T, digest, items }, T);
  const all = SESSION_TYPES.map(type => ({ type, status: 'REVOKED', revokedAt: T }));
  assert.equal(mk(all).status, 'verified');
  assert.equal(mk([...all.slice(1), { type: 'active_session', status: 'ACTIVE' }]).status, 'open');
  assert.equal(mk(all.slice(1)).status, 'unavailable');
  assert.equal(sessionSurface(null, T).status, 'unavailable');
  assert.match(sessionSurface(null, T).detail, /account disabled alone never proves/);
});
test('credential: metadata only, secret stripped, uncertain attribution unavailable', () => {
  const ev = { source: 'secret-manager', checkedAt: T, digest, items: [
    { id: 'k1', name: 'deploy-key', type: 'ssh_key', owner: 'rina', status: 'active',
      permission: 'read', location: 'vault/prod', attribution: 'reliable', secretValue: 'TOPSECRET' }] };
  const s = credentialSurface(ev, T);
  assert.equal(s.status, 'open');
  assert.ok(!JSON.stringify(s).includes('TOPSECRET'));
  assert.match(s.detail, /owner=rina/);
  const unc = credentialSurface({ ...ev, items: [{ ...ev.items[0], attribution: 'uncertain' }] }, T);
  assert.equal(unc.status, 'unavailable');
  const rotated = credentialSurface({ ...ev, items: [{ ...ev.items[0], status: 'rotated', rotationProof: 'rotation-42' }] }, T);
  assert.equal(rotated.status, 'verified');
});
test('delegated: grantor/grantee/asset/permission/expiry, direct vs indirect', () => {
  const ev = { source: 'mail-admin', checkedAt: T, digest, items: [
    { type: 'shared_mailbox', grantor: 'finance@example.com', grantee: 'rina.prameswari@example.com',
      asset: 'mailbox:finance', permission: 'send-as', expiresAt: null, accessPath: 'indirect', status: 'active' }] };
  const s = delegatedSurface(ev, T);
  assert.equal(s.status, 'open');
  assert.match(s.detail, /\[indirect\] grantor=finance@example\.com/);
  assert.equal(s.evidence.indirect, 1);
  const dead = delegatedSurface({ ...ev, items: [{ ...ev.items[0], status: 'revoked', revocationProof: 'ticket-7' }] }, T);
  assert.equal(dead.status, 'verified');
});
test('stripSecrets removes secret-ish fields recursively', () => {
  assert.deepEqual(stripSecrets({ a: 1, password: 'x', nested: { apiKeyValue: 'y', owner: 'r' } }),
    { a: 1, nested: { owner: 'r' } });
});
test('stripSecrets removes apiKey/token/accessToken/key fields', () => {
  assert.deepEqual(stripSecrets({ apiKey: 'y', token: 'z', accessToken: 'a', refreshToken: 'r', key: 'k', name: 'n', owner: 'o' }),
    { name: 'n', owner: 'o' }); });

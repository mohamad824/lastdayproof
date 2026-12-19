// Independent adversarial audit suite: 44 attack scenarios, automated.
// Every scenario starts from the SEALED demo record and applies one attack;
// the engine must never return SEALED unless the attack is genuinely harmless.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { evaluateExit, chainReceipt, verifyChain, receiptHashValid,
  replayDecision, ALL_SURFACES, CRITICAL_SURFACES } from '../src/core/engine.js';
import { demoRecord } from '../src/core/seed.js';
import { authorizeRecord, authorizeRegistration } from '../src/core/auth.js';
import { verifyExternalEvidence, stripSecrets } from '../src/core/detectors.js';
import { generateConnectorKeyPair, buildSignedEvidence, completenessFor }
  from '../src/core/signed-evidence.js';

const T = '2026-12-18T12:00:00.000Z';
const sealed = () => demoRecord('all-revoked', T);
const verdict = (r, t = T, un = []) => evaluateExit(r, t, un).verdict;

// 1-14: flip each surface open -> OPEN
for (const f of ALL_SURFACES)
  test(`adv: surface ${f} reopens -> OPEN`, () => {
    const r = sealed(); r.surfaces[f] = { ...r.surfaces[f], status: 'open', access: 'active' };
    assert.equal(verdict(r), 'OPEN'); });
// 15-23: exclude each critical surface -> never SEALED
for (const f of CRITICAL_SURFACES)
  test(`adv: exclude critical ${f} -> not SEALED`, () => {
    const r = sealed(); r.scope = { included: ALL_SURFACES.filter(x => x !== f) };
    assert.notEqual(verdict(r), 'SEALED'); });

const cases = [
  ['missing check time', r => verdict(r, null), 'UNVERIFIED'],
  ['invalid check time', r => verdict(r, 'not-a-date'), 'UNVERIFIED'],
  ['future evidence', r => { r.evidenceAt = '2027-01-01T00:00:00.000Z'; return verdict(r); }, 'UNVERIFIED'],
  ['stale evidence 30d', r => { r.evidenceAt = '2026-11-18T12:00:00.000Z'; return verdict(r); }, 'UNVERIFIED'],
  ['employment not ended', r => { r.employmentStatus = 'active'; return verdict(r); }, 'OPEN'],
  ['identity unbound', r => { r.employee = {}; return verdict(r); }, 'OPEN'],
  ['no manager attestation', r => { r.attestation = null; return verdict(r); }, 'OPEN'],
  ['self-attestation SoD breach', r => { r.attestation.by = r.revokedBy; return verdict(r); }, 'OPEN'],
  ['unavailable source listed', r => verdict(r, T, ['jira']), 'UNVERIFIED'],
  ['surface deleted', r => { delete r.surfaces.jira; return verdict(r); }, 'UNVERIFIED'],
  ['surface status forged verified but access active', r => {
    r.surfaces.jira = { status: 'verified', access: 'active', source: 'demo-scenario' }; return verdict(r); }, 'OPEN'],
  ['external claim without signature audit', r => {
    r.surfaces.apiTokens = { status: 'verified', access: 'revoked', source: 'idp-export',
      evidence: { items: [], completeness: completenessFor([], 'x', 'y', T, 'z') } }; return verdict(r); }, 'UNVERIFIED'],
  ['empty credential inventory no completeness', r => {
    delete r.surfaces.credentialExposure.evidence.completeness; return verdict(r); }, 'UNVERIFIED'],
  ['bogus scope fails closed to full scope', r => { r.scope = { included: ['nonsense'] }; r.surfaces.jira={status:'open',access:'active'}; return verdict(r); }, 'OPEN'],
  ['empty scope fails closed to full scope', r => { r.scope = { included: [] }; r.surfaces.jira={status:'open',access:'active'}; return verdict(r); }, 'OPEN'],
];
for (const [name, fn, want] of cases)
  test(`adv: ${name} -> ${want}`, () => assert.equal(fn(sealed()), want));

test('adv: receipt tamper breaks chain', () => {
  const { receipt } = evaluateExit(sealed(), T);
  const c = chainReceipt(receipt, null);
  assert.equal(verifyChain([c]).ok, true);
  for (const mut of [{ verdict: 'OPEN' }, { exitId: 'EXIT-OTHER' }, { checkedAt: T }])
    assert.equal(verifyChain([{ ...c, ...mut }]).ok, false);
  assert.equal(receiptHashValid({ ...c, receiptHash: 'f'.repeat(64) }), false);
});
test('adv: replay with forged receipt rejected', () => {
  const r = sealed(); const { receipt } = evaluateExit(r, T);
  const c = chainReceipt(receipt, null);
  assert.equal(replayDecision({ record: r, checkTime: T }, { ...c, verdict: 'OPEN' }).match, false);
});
test('adv: cross-user authorization matrix', () => {
  const rec = { id: 'EXIT-1', ownerAccountId: 'u:owner', authorizedAccountIds: ['u:hr'] };
  for (const p of ['u:stranger', null, undefined, '', 'u:owner2'])
    assert.equal(authorizeRecord(rec, p).ok, false, String(p));
  assert.equal(authorizeRegistration(rec, 'u:stranger', 'EXIT-1').ok, false);
  assert.equal(authorizeRegistration(null, null, 'EXIT-9').ok, false);
});
test('adv: signed evidence forgery matrix', () => {
  const kp = generateConnectorKeyPair();
  const ev = buildSignedEvidence({ connectorId: 'c1', source: 'idp', surface: 'apiTokens',
    checkedAt: T, subjectAccountId: 'user:rina-p', items: [], privateKey: kp.privateKey,
    completeness: completenessFor([], 'm', 's', T, 'a') });
  const opts = { trustedConnectors: [{ connectorId: 'c1', source: 'idp', alg: 'ed25519', publicKey: kp.publicKey, surfaces: ['apiTokens'] }],
    subjectAccountId: 'user:rina-p' };
  assert.equal(verifyExternalEvidence(ev, T, 'apiTokens', opts).ok, true);
  const attacks = [
    { ...ev, payload: { items: [{ id: 'x' }] } },                    // payload tamper
    { ...ev, digest: 'a'.repeat(64) },                               // digest swap
    { ...ev, connectorId: 'evil' },                                  // unknown connector
    { ...ev, checkedAt: '2026-12-01T00:00:00.000Z' },               // stale replay
  ];
  for (const a of attacks) assert.equal(verifyExternalEvidence(a, T, 'apiTokens', opts).ok, false);
  // wrong subject / wrong surface replay
  assert.equal(verifyExternalEvidence(ev, T, 'apiTokens',
    { ...opts, subjectAccountId: 'user:other' }).ok, false);
  assert.equal(verifyExternalEvidence(ev, T, 'automation', opts).ok, false);
});
test('adv: secret fields stripped recursively', () => {
  const out = stripSecrets({ a: { apiKey: 'x', token: 'y', key: 'z', keep: 1 },
    list: [{ password: 'p', ok: 2 }] });
  assert.deepEqual(out, { a: { keep: 1 }, list: [{ ok: 2 }] });
});
test('adv: resurrection after sealed', async () => {
  const { resurrectionWatch } = await import('../src/core/engine.js');
  const { receipt } = evaluateExit(sealed(), T);
  const back = sealed();
  back.surfaces.jira = { status: 'open', access: 'active', source: 'demo-scenario' };
  assert.equal(resurrectionWatch(chainReceipt(receipt, null), back, T).verdict, 'RESURRECTED');
});

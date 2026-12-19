// Independent adversarial audit suite: 51 attack scenarios, automated.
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

// --- Alternate-path sequence: main account revoked is not enough ---
test('adv: main revoked but shadow+delegated alternate path alive -> OPEN 19/21, request is not proof', () => {
  const r = demoRecord('alternate-path-open', T);
  assert.equal(r.source, 'demo-scenario');
  assert.equal(r.revocationRequest.status, 'requested');
  for (const f of ['jira', 'confluence', 'groups', 'apiTokens'])
    assert.equal(r.surfaces[f].status, 'verified', f);
  const out = evaluateExit(r, T);
  assert.equal(out.verdict, 'OPEN');
  assert.equal(out.rules.length, 21);
  assert.equal(out.rules.filter(x => x.pass).length, 19);
  assert.deepEqual([...out.failedRules].sort(),
    ['delegated_access_removed', 'shadow_identities_cleared']);
  // Manager attestation + revocation request already on the record seal nothing.
  assert.ok(r.attestation.by && r.revocationRequest.note.includes('not proof'));
});
test('adv: alternate path back after SEALED -> RESURRECTED, watch alarms', async () => {
  const { resurrectionWatch } = await import('../src/core/engine.js');
  const sealedReceipt = evaluateExit(sealed(), T).receipt;
  const back = demoRecord('alternate-path-resurrected', T);
  assert.equal(evaluateExit(back, T).verdict, 'RESURRECTED');
  const w = resurrectionWatch(chainReceipt(sealedReceipt, null), back, T);
  assert.equal(w.verdict, 'RESURRECTED');
  assert.deepEqual(w.riskRanked.map(x => x.surface).sort(),
    ['delegatedAccess', 'shadowIdentities']);
});
test('adv: alternate path revoked + re-check -> SEALED 21/21, receipt chain OPEN->SEALED verifies', () => {
  const before = evaluateExit(demoRecord('alternate-path-open', T), T);
  const afterRec = demoRecord('alternate-path-revoked', T);
  const after = evaluateExit(afterRec, T);
  assert.equal(before.verdict, 'OPEN');
  assert.equal(after.verdict, 'SEALED');
  assert.equal(after.rules.filter(x => x.pass).length, 21);
  assert.deepEqual(after.failedRules, []);
  for (const item of afterRec.surfaces.delegatedAccess.evidence.items)
    assert.ok(item.revocationProof, 'revoked grant carries revocation proof');
  const c1 = chainReceipt(before.receipt, null);
  const c2 = chainReceipt(after.receipt, c1.hash);
  assert.equal(c2.prevHash, c1.hash);
  assert.equal(verifyChain([c1, c2]).ok, true);
});
test('adv: alternate revoked but sessionsDevices unproven -> UNVERIFIED 20/21, never SEALED', () => {
  const r = demoRecord('alternate-path-revoked-unverified', T);
  const out = evaluateExit(r, T, r.unavailable || []);
  assert.equal(out.verdict, 'UNVERIFIED');
  assert.equal(out.rules.filter(x => x.pass).length, 20);
  assert.deepEqual(out.failedRules, ['sessions_devices_revoked']);
});
test('adv: closing only one alternate path still OPEN (both must die)', () => {
  const shadowOnly = demoRecord('alternate-path-revoked', T);
  shadowOnly.surfaces.delegatedAccess =
    demoRecord('alternate-path-open', T).surfaces.delegatedAccess;
  assert.equal(verdict(shadowOnly), 'OPEN');
  const delegatedOnly = demoRecord('alternate-path-revoked', T);
  delegatedOnly.surfaces.shadowIdentities =
    demoRecord('alternate-path-open', T).surfaces.shadowIdentities;
  assert.equal(verdict(delegatedOnly), 'OPEN');
});
test('adv: alternate-revoked claim without completeness proof -> UNVERIFIED', () => {
  const r = demoRecord('alternate-path-revoked', T);
  delete r.surfaces.delegatedAccess.evidence.completeness;
  assert.equal(verdict(r), 'UNVERIFIED');
});
test('adv: scoping out shadow+delegated cannot seal the alternate path', () => {
  const r = demoRecord('alternate-path-open', T);
  r.scope = { included: ALL_SURFACES.filter(f => !['shadowIdentities', 'delegatedAccess'].includes(f)) };
  const out = evaluateExit(r, T);
  assert.notEqual(out.verdict, 'SEALED');
  assert.deepEqual([...out.receipt.scope.criticalExcluded].sort(),
    ['delegatedAccess', 'shadowIdentities']);
});

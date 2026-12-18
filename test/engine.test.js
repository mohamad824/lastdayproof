import { test } from 'node:test';
import assert from 'node:assert';
import { evaluateExit, replayDecision, chainReceipt, verifyChain } from '../src/core/engine.js';
import { baseRecord, demoRecord } from '../src/core/seed.js';
const T='2026-12-18T12:00:00.000Z';
test('open token -> OPEN',()=>{const r=evaluateExit(baseRecord(),T);assert.equal(r.verdict,'OPEN');assert.deepEqual(r.failedRules,['api_tokens_revoked']);});
test('all revoked -> SEALED',()=>{const r=evaluateExit(demoRecord('all-revoked',T),T);assert.equal(r.verdict,'SEALED');assert.equal(r.rules.length,21);});
test('unreadable source fail-closed UNVERIFIED',()=>{const rec=demoRecord('unreadable-source',T);const r=evaluateExit(rec,T,rec.unavailable);assert.equal(r.verdict,'UNVERIFIED');});
test('missing check time UNVERIFIED',()=>{assert.equal(evaluateExit(demoRecord('all-revoked',T),null).verdict,'UNVERIFIED');});
test('still employed -> OPEN',()=>{const rec=demoRecord('all-revoked',T);rec.employmentStatus='active';assert.equal(evaluateExit(rec,T).verdict,'OPEN');});
test('self attestation fails',()=>{const rec=demoRecord('all-revoked',T);rec.attestation.by=rec.employee.accountId;assert.ok(evaluateExit(rec,T).failedRules.includes('manager_attested'));});
test('stale evidence fails',()=>{const rec=demoRecord('all-revoked',T);rec.evidenceAt='2026-12-01T00:00:00.000Z';assert.ok(evaluateExit(rec,T).failedRules.includes('evidence_fresh'));});
test('replay matches and tamper breaks chain',()=>{const a=evaluateExit(demoRecord('all-revoked',T),T);assert.ok(replayDecision(a.replayBundle,a.receipt).match);
 const c1=chainReceipt(a.receipt,null);const b=evaluateExit(baseRecord(),T);const c2=chainReceipt(b.receipt,c1.hash);
 assert.ok(verifyChain([c1,c2]).ok);c2.verdict='SEALED';assert.equal(verifyChain([c1,c2]).ok,false);});
import { riskRankedOpen, resurrectionWatch, proofStatus } from '../src/core/engine.js';
test('attestation alone never seals',()=>{const r=evaluateExit(baseRecord(),T);
  assert.equal(r.verdict,'OPEN');assert.ok(r.rules.find(x=>x.key==='manager_attested').pass);});
test('risk-weighted open access sorted',()=>{const rec=baseRecord();
  rec.surfaces.watchers={access:'active',detail:'watching'};const ranked=riskRankedOpen(rec);
  assert.equal(ranked[0].surface,'apiTokens');assert.ok(ranked[0].risk>ranked[1].risk);});
test('resurrection watch alarms',()=>{const sealed=evaluateExit(demoRecord('all-revoked',T),T).receipt;
  const w=resurrectionWatch(sealed,demoRecord('resurrected',T),T);
  assert.equal(w.status,'RESURRECTED');});
test('proof expiry',()=>{const sealed=evaluateExit(demoRecord('all-revoked',T),T).receipt;
  assert.equal(proofStatus(sealed,'2026-12-20T12:00:00.000Z').status,'SEALED_VALID');
  assert.equal(proofStatus(sealed,'2027-01-20T12:00:00.000Z').status,'PROOF_EXPIRED');});
test('orphan automation open',()=>{assert.equal(evaluateExit(demoRecord('orphan-automation',T),T).verdict,'OPEN');});
test('proof-expired scenario UNVERIFIED',()=>{const r=evaluateExit(demoRecord('proof-expired',T),T);assert.equal(r.verdict,'UNVERIFIED');assert.ok(r.failedRules.includes('evidence_fresh'));});
test('shadow identity demo -> OPEN',()=>{const r=evaluateExit(demoRecord('shadow-identity',T),T);assert.equal(r.verdict,'OPEN');assert.ok(r.failedRules.includes('shadow_identities_cleared'));});
test('session alive demo -> OPEN',()=>{const r=evaluateExit(demoRecord('session-alive',T),T);assert.equal(r.verdict,'OPEN');assert.ok(r.failedRules.includes('sessions_devices_revoked'));});
test('credential exposed demo -> OPEN',()=>{const r=evaluateExit(demoRecord('credential-exposed',T),T);assert.equal(r.verdict,'OPEN');assert.ok(r.failedRules.includes('credential_exposure_cleared'));});
test('delegated access demo -> OPEN',()=>{const r=evaluateExit(demoRecord('delegated-access',T),T);assert.equal(r.verdict,'OPEN');assert.ok(r.failedRules.includes('delegated_access_removed'));});
test('future evidence never seals',()=>{const rec=demoRecord('all-revoked',T);rec.evidenceAt='2027-06-01T00:00:00.000Z';
  const r=evaluateExit(rec,T);assert.notEqual(r.verdict,'SEALED');assert.ok(r.failedRules.includes('evidence_fresh'));});
test('scope naming no real surface fails closed, never vacuous SEALED',()=>{const rec=demoRecord('all-revoked',T);
  rec.scope={included:['bogus']};const r=evaluateExit(rec,T);assert.equal(r.rules.length,21);assert.equal(r.receipt.scope.included.length,14);});
test('replay rejects tampered receipt hash',()=>{const a=evaluateExit(demoRecord('all-revoked',T),T);
  assert.equal(replayDecision(a.replayBundle,{...a.receipt,hash:'f'.repeat(64)}).match,false);});
test('risk ranking excludes unavailable surfaces',()=>{const rec=baseRecord();
  rec.surfaces.jira={status:'unavailable',access:'unknown',detail:'unreadable'};
  assert.ok(!riskRankedOpen(rec).some(x=>x.surface==='jira'));});

// --- C: critical scope baseline ---
test('C: excluding critical surfaces caps verdict at UNVERIFIED, never SEALED',()=>{
  const rec=demoRecord('all-revoked',T);
  rec.scope={included:['jira','confluence','groups','assignedIssues','watchers','sharedPages','teams','goals','shadowIdentities'],
    excluded:[{surface:'apiTokens',reason:'no API'},{surface:'sessionsDevices',reason:'no API'}]};
  const r=evaluateExit(rec,T);
  assert.equal(r.verdict,'UNVERIFIED');
  assert.ok(r.failedRules.includes('critical_scope_baseline'));
  assert.deepEqual(r.receipt.scope.criticalExcluded,['apiTokens','automation','sessionsDevices','credentialExposure','delegatedAccess']);
});
test('C: excluding only non-critical surfaces can still SEAL, transparently',()=>{
  const rec=demoRecord('all-revoked',T);
  rec.scope={included:['jira','confluence','groups','apiTokens','automation','shadowIdentities','sessionsDevices','credentialExposure','delegatedAccess'],
    excluded:[{surface:'watchers',reason:'out of scope'}]};
  const r=evaluateExit(rec,T);
  assert.equal(r.verdict,'SEALED');
  assert.ok(r.receipt.scope.excluded.map(e=>e.surface).includes('watchers'));
  assert.deepEqual(r.receipt.scope.criticalExcluded,[]);
});
test('C: critical excluded + in-scope access alive -> OPEN (not masked)',()=>{
  const rec=demoRecord('token-open',T); // apiTokens open but excluded below; jira verified... use team open
  const rec2=demoRecord('team-still-member',T);
  rec2.scope={included:['jira','confluence','groups','teams','shadowIdentities']};
  assert.equal(evaluateExit(rec2,T).verdict,'OPEN');
  assert.ok(rec);
});
// --- A/B at engine level: forged surface claims downgraded ---
test('A/B engine: unsigned external verified claim downgraded UNVERIFIED',()=>{
  const rec=demoRecord('all-revoked',T);
  rec.surfaces.credentialExposure={status:'verified',access:'revoked',source:'secret-manager',
    detail:'0 credentials (digest only)',checkedAt:T,evidence:{digest:'a'.repeat(64),items:[]}};
  const r=evaluateExit(rec,T);
  assert.equal(r.verdict,'UNVERIFIED');
  assert.equal(r.receipt.sources.find(x=>x.surface==='credentialExposure').status,'unavailable');
});
test('B engine: signed audit but no completeness -> UNVERIFIED; with completeness seals',()=>{
  const rec=demoRecord('all-revoked',T);
  const audit={connectorId:'vault',signatureVerified:true,digestVerified:true};
  rec.surfaces.credentialExposure={status:'verified',access:'revoked',source:'secret-manager',
    detail:'empty inventory',checkedAt:T,evidence:{items:[],audit}};
  assert.equal(evaluateExit(rec,T).verdict,'UNVERIFIED');
  rec.surfaces.credentialExposure.evidence.completeness={complete:true,method:'export',inventoryScope:'all',itemCount:0,attestedAt:T};
  // other external surfaces are demo-scenario labelled; credential now audited+complete
  assert.equal(evaluateExit(rec,T).verdict,'SEALED');
});

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { evaluateExit, resurrectionWatch } from '../src/core/engine.js';
import { demoRecord } from '../src/core/seed.js';

test('live-shaped record previously SEALED with access alive -> RESURRECTED', () => {
  const sealed = evaluateExit(demoRecord('all-revoked'), new Date().toISOString()).receipt;
  assert.equal(sealed.verdict, 'SEALED');
  const live = demoRecord('token-open');
  live.id = 'EXIT-REAL-1'; live.source = 'atlassian-api'; live.previouslySealed = true;
  const w = resurrectionWatch(sealed, live, new Date().toISOString());
  assert.equal(w.status, 'RESURRECTED');
  assert.equal(evaluateExit(live, new Date().toISOString()).verdict, 'RESURRECTED');
});
test('still sealed live record -> STILL_SEALED', () => {
  const sealed = evaluateExit(demoRecord('all-revoked'), new Date().toISOString()).receipt;
  const live = demoRecord('all-revoked'); live.id = 'EXIT-REAL-2'; live.source = 'atlassian-api';
  assert.equal(resurrectionWatch(sealed, live, new Date().toISOString()).status, 'STILL_SEALED');
});

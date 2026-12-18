import { test } from 'node:test';
import assert from 'node:assert';
test('index exports handlers', async () => {
  const m = await import('../src/index.js');
  for (const k of ['handler','checkLastDayProof','explainOpenAccess','getExitLineage','requestRevocation'])
    assert.equal(typeof m[k], 'function', k);
});

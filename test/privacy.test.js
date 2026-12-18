import { test } from 'node:test';
import assert from 'node:assert';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';

// Public repo guard: no personal identity hardcoded in shipped source/docs.
// Live/demo identity must come from the trusted Forge principal + /myself.
function files(dir) {
  return readdirSync(dir).flatMap(name => {
    const p = join(dir, name);
    return statSync(p).isDirectory() ? files(p) : [p];
  });
}
test('no hardcoded personal identity in src/docs/manifest/README', () => {
  const targets = [...files('src'), ...files('docs'), ...files('skills'),
    ...files('connector'), 'manifest.yml', 'README.md'];
  const banned = [/@gmail\.com/i, /712020:[0-9a-f]{8}-[0-9a-f-]{20,}/i,
    /accountId:\s*['"]712020:/, /email:\s*['"][^'"]+@(?!example\.com)/];
  for (const f of targets) {
    const text = readFileSync(f, 'utf8');
    for (const re of banned)
      assert.ok(!re.test(text), `${f} matches banned personal-identity pattern ${re}`);
  }
});
test('live check resolves identity server-side, frontend sends none', () => {
  const ui = readFileSync('src/frontend/index.jsx', 'utf8');
  assert.ok(!/registerExit/.test(ui), 'frontend must not register a hardcoded identity');
  assert.match(ui, /runLiveCheck/);
  const backend = readFileSync('src/index.js', 'utf8');
  assert.match(backend, /rest\/api\/3\/myself/);
  assert.match(backend, /principalOf\(context\)/);
});

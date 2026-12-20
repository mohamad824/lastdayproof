#!/usr/bin/env node
// Okta Integrator Free Plan tenant kit for LastDayProof.
//
// What this can and cannot do, honestly:
// - It CANNOT register the Okta tenant for you. Okta signup needs a human
//   in a browser: a unique business/corporate email, acceptance of the
//   Integrator Free Plan agreement, email activation, password creation,
//   and MFA (Okta Verify). No API creates a tenant or an SSWS API token.
// - After that one browser signup, this kit does the rest by API:
//   verify the tenant URL is a free/non-production Okta org, create (or
//   reuse) a clearly-labelled test leaver user, inventory grants +
//   enrolled devices, revoke sessions/OAuth tokens, deactivate the test
//   user, read everything back, and emit signed sessionsDevices evidence
//   through the production gate.
//
// Safety rails:
// - Only https://integrator-<id>.okta.com / https://trial-<id>.okta.com
//   are accepted by default (free / non-production orgs). Any other Okta
//   host is refused unless OKTA_ALLOW_NON_FREE_TENANT=1 is set explicitly,
//   and the run is then labelled accordingly.
// - The test user login must contain "lastdayproof-test" so this kit can
//   never deactivate a real employee by accident. An existing user is
//   reused only if its profile matches the test-leaver label.
// - Secrets come from env only and are never printed: OKTA_API_TOKEN,
//   OKTA_TEST_USER_PASSWORD, CONNECTOR_PRIVATE_KEY_PEM.
// - Device deactivation is destructive (device factors/certificates), so
//   it stays OFF unless OKTA_DEACTIVATE_TEST_DEVICES=1. With it off, an
//   enrolled device correctly keeps the verdict from VERIFIED-REVOKED.
//
// Usage:
//   node connector/idp/okta-free-tenant-kit.mjs --check
//   node connector/idp/okta-free-tenant-kit.mjs --create-test-user
//   node connector/idp/okta-free-tenant-kit.mjs --run
//
// Env for --run:
//   OKTA_BASE_URL=https://integrator-1234567.okta.com
//   OKTA_API_TOKEN=<SSWS token from Security > API > Tokens>
//   OKTA_TEST_USER_LOGIN=you+lastdayproof-test@your-business-domain.example
//   OKTA_TEST_USER_PASSWORD=<only needed when creating the user>
//   SUBJECT_ACCOUNT_ID=<Atlassian accountId the evidence binds to>
//   CONNECTOR_PRIVATE_KEY_PEM / CONNECTOR_PUBLIC_KEY (node connector/keygen.mjs)
// Output: JSON on stdout. Exit 0 only on VERIFIED-REVOKED (or --check
// ready / test user present); 1 on OPEN/UNVERIFIED; 2 on usage/env errors.
import { runOktaRevocation, vendorTrustedConnector }
  from './vendor-adapters.mjs';
import { generateConnectorKeyPair } from '../../src/core/signed-evidence.js';

export const SIGNUP_URL = 'https://developer.okta.com/signup/';
export const TEST_LOGIN_MARKER = 'lastdayproof-test';

export function classifyOktaBaseUrl(raw) {
  let url;
  try { url = new URL(String(raw || '')); } catch {
    return { ok: false, kind: 'invalid', reason: 'OKTA_BASE_URL is not a URL' };
  }
  if (url.protocol !== 'https:')
    return { ok: false, kind: 'invalid', reason: 'OKTA_BASE_URL must be https' };
  const host = url.hostname.toLowerCase();
  if (/^integrator-[a-z0-9-]+\.okta\.com$/.test(host))
    return { ok: true, kind: 'integrator-free-plan', baseUrl: `https://${host}`,
      label: 'Okta Integrator Free Plan (non-production, up to 10 active users)' };
  if (/^trial-[a-z0-9-]+\.okta\.com$/.test(host))
    return { ok: true, kind: 'free-trial', baseUrl: `https://${host}`,
      label: 'Okta free trial org (30 days, non-production test use)' };
  if (/^[a-z0-9-]+\.okta\.com$/.test(host) ||
      /^[a-z0-9-]+\.oktapreview\.com$/.test(host))
    return { ok: false, kind: 'other-okta-org', baseUrl: `https://${host}`,
      reason: 'host is an Okta org but not an Integrator Free Plan / trial ' +
        'org; refusing by default so a production tenant is never touched ' +
        '(set OKTA_ALLOW_NON_FREE_TENANT=1 only for a tenant you own)' };
  return { ok: false, kind: 'invalid',
    reason: 'OKTA_BASE_URL host must be <org>.okta.com' };
}

export function validateTestLogin(login) {
  const value = String(login || '').trim().toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value))
    return { ok: false, reason: 'OKTA_TEST_USER_LOGIN must be an email-format login' };
  if (!value.includes(TEST_LOGIN_MARKER))
    return { ok: false, reason: `OKTA_TEST_USER_LOGIN must contain ` +
      `"${TEST_LOGIN_MARKER}" (e.g. you+${TEST_LOGIN_MARKER}@business.example) ` +
      'so this kit can never deactivate a real employee' };
  return { ok: true, login: value };
}

export function freeTenantPlan(env = process.env) {
  const tenant = classifyOktaBaseUrl(env.OKTA_BASE_URL);
  const login = validateTestLogin(env.OKTA_TEST_USER_LOGIN);
  const present = name => typeof env[name] === 'string' && env[name].length > 0;
  const checks = [
    { name: 'OKTA_BASE_URL (integrator-*/trial-* free org)',
      ok: tenant.ok || (tenant.kind === 'other-okta-org' &&
        env.OKTA_ALLOW_NON_FREE_TENANT === '1'),
      detail: tenant.ok ? tenant.label : tenant.reason },
    { name: 'OKTA_API_TOKEN (SSWS, Security > API > Tokens)',
      ok: present('OKTA_API_TOKEN'),
      detail: present('OKTA_API_TOKEN') ? 'present (not shown)'
        : 'absent — create it in the Admin Console; the API cannot mint one' },
    { name: 'OKTA_TEST_USER_LOGIN (labelled test leaver)',
      ok: login.ok, detail: login.ok ? login.login : login.reason },
    { name: 'SUBJECT_ACCOUNT_ID (Atlassian accountId)',
      ok: present('SUBJECT_ACCOUNT_ID'),
      detail: present('SUBJECT_ACCOUNT_ID') ? 'present' : 'absent' },
    { name: 'CONNECTOR_PRIVATE_KEY_PEM + CONNECTOR_PUBLIC_KEY',
      ok: present('CONNECTOR_PRIVATE_KEY_PEM') && present('CONNECTOR_PUBLIC_KEY'),
      detail: present('CONNECTOR_PRIVATE_KEY_PEM') &&
          present('CONNECTOR_PUBLIC_KEY')
        ? 'present (private key not shown)'
        : 'absent — run: node connector/keygen.mjs' },
  ];
  return { tenant, login, checks, ready: checks.every(c => c.ok),
    signup: { url: SIGNUP_URL,
      needs: ['unique business/corporate email (consumer Gmail is refused)',
        'accept the Integrator Free Plan agreement',
        'activate from the email link, set a password, enrol Okta Verify MFA',
        'then Security > API > Tokens > Create token (shown once)'] } };
}

function oktaHttp({ baseUrl, apiToken, fetchImpl = fetch, timeoutMs = 10000 }) {
  return async (path, { method = 'GET', json = null, okStatuses = [200] } = {}) => {
    let res;
    try {
      res = await fetchImpl(`${baseUrl}${path}`, { method,
        signal: AbortSignal.timeout(timeoutMs),
        headers: { Accept: 'application/json',
          Authorization: `SSWS ${apiToken}`,
          ...(json ? { 'Content-Type': 'application/json' } : {}) },
        ...(json ? { body: JSON.stringify(json) } : {}) });
    } catch (e) {
      throw new Error(`Okta unreachable at ${method} ${path}: ` +
        `${e.cause?.code || e.name || e.message}`);
    }
    const raw = typeof res.text === 'function' ? await res.text() : '';
    let body = null;
    if (raw) { try { body = JSON.parse(raw); } catch { /* handled below */ } }
    if (!okStatuses.includes(res.status)) {
      const detail = body?.errorSummary || body?.errorCauses?.[0]?.errorSummary;
      const err = new Error(`Okta ${method} ${path}: HTTP ${res.status}` +
        (detail ? ` (${String(detail).slice(0, 200)})` : ''));
      err.status = res.status;
      throw err;
    }
    return body;
  };
}

const isTestProfile = user =>
  user?.profile?.firstName === 'LastDayProof' &&
  user?.profile?.lastName === 'TestLeaver';

export async function ensureTestUser({ baseUrl, apiToken, login, password,
  fetchImpl } = {}) {
  const check = validateTestLogin(login);
  if (!check.ok) throw new Error(check.reason);
  const call = oktaHttp({ baseUrl, apiToken, fetchImpl });
  try {
    const existing = await call(
      `/api/v1/users/${encodeURIComponent(check.login)}`);
    if (!isTestProfile(existing))
      throw new Error('a user with the test login already exists but is ' +
        'not labelled LastDayProof TestLeaver; refusing to touch it');
    return { user: existing, created: false };
  } catch (e) {
    if (e.status !== 404) throw e;
  }
  if (!password || String(password).length < 12)
    throw new Error('OKTA_TEST_USER_PASSWORD (min 12 chars) is required ' +
      'to create the test user; it is sent only to Okta and never printed');
  const user = await call('/api/v1/users?activate=true', { method: 'POST',
    okStatuses: [200, 201],
    json: { profile: { firstName: 'LastDayProof', lastName: 'TestLeaver',
        email: check.login, login: check.login },
      credentials: { password: { value: String(password) } } } });
  if (!user?.id) throw new Error('Okta create-user response missing id');
  return { user, created: true };
}

export async function runFreeTenantProof(env = process.env,
  { fetchImpl } = {}) {
  const plan = freeTenantPlan(env);
  if (!plan.ready)
    return { ok: false, verdict: 'UNVERIFIED', stage: 'env-check',
      checks: plan.checks, signup: plan.signup,
      note: 'Tenant not usable yet. Signup is a browser step (business ' +
        'email + agreement + activation + MFA); no tenant was created ' +
        'and no live surface was upgraded.' };
  const { user, created } = await ensureTestUser({
    baseUrl: plan.tenant.baseUrl, apiToken: env.OKTA_API_TOKEN,
    login: plan.login.login, password: env.OKTA_TEST_USER_PASSWORD,
    fetchImpl });
  const run = await runOktaRevocation({
    baseUrl: plan.tenant.baseUrl, apiToken: env.OKTA_API_TOKEN,
    fetchImpl, includeDevices: true,
    deactivateDevices: env.OKTA_DEACTIVATE_TEST_DEVICES === '1',
    userId: user.id, subjectAccountId: env.SUBJECT_ACCOUNT_ID,
    connectorId: env.CONNECTOR_ID || 'okta-free-tenant-connector',
    privateKey: env.CONNECTOR_PRIVATE_KEY_PEM,
    publicKey: env.CONNECTOR_PUBLIC_KEY });
  return { ok: run.ok, verdict: run.verdict, stage: 'revocation-run',
    tenant: { baseUrl: plan.tenant.baseUrl, kind: plan.tenant.kind,
      label: plan.tenant.label || 'operator-owned Okta org (explicit override)' },
    testUser: { id: user.id, login: plan.login.login, created,
      statusBeforeRun: user.status || null },
    gate: run.gate, before: run.before, after: run.after,
    receipts: run.receipts, signed: run.signed, evidence: run.evidence,
    trustedConnector: vendorTrustedConnector('okta',
      env.CONNECTOR_ID || 'okta-free-tenant-connector',
      env.CONNECTOR_PUBLIC_KEY),
    error: run.error,
    note: 'Free/non-production Okta tenant proof for a labelled test ' +
      'leaver. It proves the vendor path end-to-end; it is not evidence ' +
      'about a real employee or a customer production tenant. Submit ' +
      'evidence as externalEvidence.sessionsDevices and register ' +
      'trustedConnector on the exit record to move the live surface.' };
}

if (process.argv[1] &&
    import.meta.url === new URL(`file://${process.argv[1]}`).href) {
  const mode = process.argv[2] || '--check';
  try {
    if (mode === '--check') {
      const plan = freeTenantPlan(process.env);
      console.log(JSON.stringify({ ready: plan.ready, checks: plan.checks,
        signup: plan.signup,
        keygenHint: 'node connector/keygen.mjs' }, null, 2));
      process.exit(plan.ready ? 0 : 1);
    } else if (mode === '--keygen') {
      console.log(JSON.stringify(generateConnectorKeyPair(), null, 2));
    } else if (mode === '--create-test-user') {
      const plan = freeTenantPlan(process.env);
      if (!plan.tenant.ok && process.env.OKTA_ALLOW_NON_FREE_TENANT !== '1')
        throw new Error(plan.tenant.reason);
      const { user, created } = await ensureTestUser({
        baseUrl: plan.tenant.baseUrl, apiToken: process.env.OKTA_API_TOKEN,
        login: process.env.OKTA_TEST_USER_LOGIN,
        password: process.env.OKTA_TEST_USER_PASSWORD });
      console.log(JSON.stringify({ created, id: user.id,
        login: user.profile?.login, status: user.status }, null, 2));
    } else if (mode === '--run') {
      const result = await runFreeTenantProof(process.env);
      console.log(JSON.stringify(result, null, 2));
      process.exit(result.ok ? 0 : 1);
    } else {
      console.error('usage: okta-free-tenant-kit.mjs ' +
        '[--check|--keygen|--create-test-user|--run]');
      process.exit(2);
    }
  } catch (e) {
    console.error(JSON.stringify({ ok: false, error: e.message }, null, 2));
    process.exit(2);
  }
}

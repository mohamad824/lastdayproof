#!/usr/bin/env node
// Auth0 free/trial tenant kit for LastDayProof.
//
// What this can and cannot do, honestly (checked 21 Dec 2026 against
// Auth0 docs/pricing):
// - It CANNOT register the Auth0 tenant for you. Signup at
//   https://auth0.com/signup needs a human in a browser (email or social
//   sign-in, tenant creation). No credit card is needed for the Free
//   plan (up to 25,000 MAU, 1 tenant). A new tenant also gets a 22-day
//   trial of paid features, after which the Free plan activates
//   automatically.
// - CRITICAL plan boundary: the Management API session endpoints
//   (GET/DELETE /api/v2/users/{id}/sessions) are documented as
//   Enterprise-plan only, and refresh-token management is likewise an
//   Enterprise entitlement. Whether the 22-day new-tenant trial
//   entitles those endpoints is NOT proven here — run the kit promptly
//   after signup, inside the trial window, and let the API answer. On a
//   Free tenant without the entitlement the inventory call is expected
//   to fail 403 feature_not_enabled ("Subscription missing
//   entitlement"); this kit then fails closed UNVERIFIED with no
//   evidence and no revoke call. It never upgrades a surface from a
//   plan name, a blocked user, or an empty list alone.
// - After the browser signup, a human must also create a Machine to
//   Machine application, authorize it for the Auth0 Management API, and
//   grant the scopes in AUTH0_REQUIRED_SCOPES below (Dashboard >
//   Applications > APIs > Auth0 Management API). The kit then does the
//   rest by API: fetch a Management API token (client credentials) or
//   use a supplied one, create/reuse a labelled test leaver, inventory
//   sessions/refresh tokens/grants/authentication methods, revoke,
//   block, read back, and emit signed sessionsDevices evidence through
//   the production gate.
//
// Safety rails:
// - An Auth0 domain does NOT reveal its plan, so unlike the Okta kit
//   this kit cannot refuse a production tenant by hostname. It accepts
//   only canonical *.auth0.com tenant domains by default (custom
//   domains refused unless AUTH0_ALLOW_CUSTOM_DOMAIN=1) AND requires
//   AUTH0_CONFIRM_NON_PRODUCTION_TENANT=1 before any write, attesting
//   the tenant is the free/trial tenant created for this proof.
// - The test user email must contain "lastdayproof-test" and an
//   existing user is reused only if labelled in app_metadata, so this
//   kit can never block a real employee by accident.
// - Secrets come from env only and are never printed:
//   AUTH0_M2M_CLIENT_SECRET, AUTH0_MANAGEMENT_API_TOKEN,
//   AUTH0_TEST_USER_PASSWORD, CONNECTOR_PRIVATE_KEY_PEM.
// - Deleting enrolled device-bound authentication methods is
//   destructive, so it stays OFF unless
//   AUTH0_DELETE_TEST_AUTH_METHODS=1. With it off, an enrolled factor
//   correctly keeps the verdict from VERIFIED-REVOKED. Password/email
//   methods are never deleted.
//
// Usage:
//   node connector/idp/auth0-free-tenant-kit.mjs --check
//   node connector/idp/auth0-free-tenant-kit.mjs --create-test-user
//   node connector/idp/auth0-free-tenant-kit.mjs --run
//
// Env for --run:
//   AUTH0_DOMAIN=<tenant>.us.auth0.com (or AUTH0_BASE_URL=https://...)
//   AUTH0_CONFIRM_NON_PRODUCTION_TENANT=1
//   AUTH0_M2M_CLIENT_ID + AUTH0_M2M_CLIENT_SECRET (M2M app authorized
//     for the Management API scopes below), OR
//   AUTH0_MANAGEMENT_API_TOKEN=<short-lived token, same scopes>
//   AUTH0_TEST_USER_EMAIL=you+lastdayproof-test@example.com
//   AUTH0_TEST_USER_PASSWORD=<only needed when creating the user>
//   AUTH0_CONNECTION=Username-Password-Authentication (default)
//   SUBJECT_ACCOUNT_ID=<Atlassian accountId the evidence binds to>
//   CONNECTOR_PRIVATE_KEY_PEM / CONNECTOR_PUBLIC_KEY (node connector/keygen.mjs)
// Output: JSON on stdout. Exit 0 only on VERIFIED-REVOKED (or --check
// ready / test user present); 1 on OPEN/UNVERIFIED; 2 on usage/env errors.
import { runAuth0Revocation, vendorTrustedConnector }
  from './vendor-adapters.mjs';
import { generateConnectorKeyPair } from '../../src/core/signed-evidence.js';

export const SIGNUP_URL = 'https://auth0.com/signup';
export const TEST_EMAIL_MARKER = 'lastdayproof-test';
export const AUTH0_REQUIRED_SCOPES = ['read:users', 'create:users',
  'update:users', 'read:sessions', 'delete:sessions',
  'read:refresh_tokens', 'delete:refresh_tokens', 'read:grants',
  'delete:grants', 'read:authentication_methods',
  'delete:authentication_methods'];
const RESERVED_SUBDOMAINS = new Set(['manage', 'login', 'cdn', 'auth',
  'www', 'api', 'support', 'community']);

export function classifyAuth0Domain(raw) {
  let host = String(raw || '').trim().toLowerCase()
    .replace(/^https?:\/\//, '').replace(/\/.*$/, '');
  if (!host || /\s/.test(host) || host.includes('@'))
    return { ok: false, kind: 'invalid',
      reason: 'AUTH0_DOMAIN must be a tenant domain like <tenant>.us.auth0.com' };
  const regional = /^([a-z0-9][a-z0-9-]*)\.(us|eu|au|jp|ca|uk)\.auth0\.com$/
    .exec(host);
  const plain = /^([a-z0-9][a-z0-9-]*)\.auth0\.com$/.exec(host);
  const tenant = (regional || plain)?.[1];
  if (tenant && !RESERVED_SUBDOMAINS.has(tenant))
    return { ok: true, kind: 'auth0-canonical-domain', domain: host,
      baseUrl: `https://${host}`,
      label: 'canonical Auth0 tenant domain (plan is NOT visible from ' +
        'the domain; free/trial status must be operator-confirmed)' };
  if (/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(host))
    return { ok: false, kind: 'custom-domain', domain: host,
      baseUrl: `https://${host}`,
      reason: 'host is not a canonical *.auth0.com tenant domain; a ' +
        'custom domain may front a production tenant, so it is refused ' +
        'by default (set AUTH0_ALLOW_CUSTOM_DOMAIN=1 only for a ' +
        'non-production tenant you own)' };
  return { ok: false, kind: 'invalid',
    reason: 'AUTH0_DOMAIN must be <tenant>.auth0.com or ' +
      '<tenant>.<region>.auth0.com' };
}

export function validateTestEmail(email) {
  const value = String(email || '').trim().toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value))
    return { ok: false, reason: 'AUTH0_TEST_USER_EMAIL must be an email address' };
  if (!value.includes(TEST_EMAIL_MARKER))
    return { ok: false, reason: `AUTH0_TEST_USER_EMAIL must contain ` +
      `"${TEST_EMAIL_MARKER}" (e.g. you+${TEST_EMAIL_MARKER}@example.com) ` +
      'so this kit can never block a real employee' };
  return { ok: true, email: value };
}

export function freeTenantPlan(env = process.env) {
  const tenant = classifyAuth0Domain(env.AUTH0_DOMAIN || env.AUTH0_BASE_URL);
  const email = validateTestEmail(env.AUTH0_TEST_USER_EMAIL);
  const present = name => typeof env[name] === 'string' && env[name].length > 0;
  const hasToken = present('AUTH0_MANAGEMENT_API_TOKEN');
  const hasM2m = present('AUTH0_M2M_CLIENT_ID') &&
    present('AUTH0_M2M_CLIENT_SECRET');
  const checks = [
    { name: 'AUTH0_DOMAIN (canonical *.auth0.com tenant domain)',
      ok: tenant.ok || (tenant.kind === 'custom-domain' &&
        env.AUTH0_ALLOW_CUSTOM_DOMAIN === '1'),
      detail: tenant.ok ? tenant.label : tenant.reason },
    { name: 'AUTH0_CONFIRM_NON_PRODUCTION_TENANT=1 (plan is not ' +
        'visible from the domain)',
      ok: env.AUTH0_CONFIRM_NON_PRODUCTION_TENANT === '1',
      detail: env.AUTH0_CONFIRM_NON_PRODUCTION_TENANT === '1'
        ? 'operator confirms this is the free/trial tenant created ' +
          'for this proof, not a production tenant'
        : 'absent — set to 1 only for the free/trial tenant created ' +
          'for this proof; the kit refuses writes without it' },
    { name: 'Management API credential (M2M client id+secret, or token)',
      ok: hasToken || hasM2m,
      detail: hasToken ? 'AUTH0_MANAGEMENT_API_TOKEN present (not shown)'
        : hasM2m ? 'AUTH0_M2M_CLIENT_ID/SECRET present (secret not shown)'
        : 'absent — create a Machine to Machine app, authorize the ' +
          'Auth0 Management API, grant scopes: ' +
          AUTH0_REQUIRED_SCOPES.join(' ') },
    { name: 'AUTH0_TEST_USER_EMAIL (labelled test leaver)',
      ok: email.ok, detail: email.ok ? email.email : email.reason },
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
  return { tenant, email, checks, ready: checks.every(c => c.ok),
    requiredScopes: AUTH0_REQUIRED_SCOPES,
    signup: { url: SIGNUP_URL,
      needs: ['human browser signup (email or social sign-in); Free ' +
          'plan needs no credit card (25,000 MAU, 1 tenant)',
        'create the tenant, then a Machine to Machine application; ' +
          'authorize it for the Auth0 Management API with scopes: ' +
          AUTH0_REQUIRED_SCOPES.join(' '),
        'run promptly: a new tenant gets a 22-day trial of paid ' +
          'features, then Free activates automatically',
        'session/refresh-token Management API endpoints are ' +
          'Enterprise-plan entitlements per Auth0 docs; trial ' +
          'entitlement is unproven until the run — a 403 ' +
          'feature_not_enabled fails closed UNVERIFIED, no evidence'] } };
}

function auth0Http({ baseUrl, accessToken, fetchImpl = fetch,
  timeoutMs = 10000 }) {
  return async (path, { method = 'GET', json = null,
    okStatuses = [200] } = {}) => {
    let res;
    try {
      res = await fetchImpl(`${baseUrl}${path}`, { method,
        signal: AbortSignal.timeout(timeoutMs),
        headers: { Accept: 'application/json',
          Authorization: `Bearer ${accessToken}`,
          ...(json ? { 'Content-Type': 'application/json' } : {}) },
        ...(json ? { body: JSON.stringify(json) } : {}) });
    } catch (e) {
      throw new Error(`Auth0 unreachable at ${method} ${path}: ` +
        `${e.cause?.code || e.name || e.message}`);
    }
    const raw = typeof res.text === 'function' ? await res.text() : '';
    let body = null;
    if (raw) { try { body = JSON.parse(raw); } catch { /* handled below */ } }
    if (!okStatuses.includes(res.status)) {
      const detail = body?.message || body?.error_description ||
        (typeof body?.error === 'string' ? body.error : null);
      const err = new Error(`Auth0 ${method} ${path}: HTTP ${res.status}` +
        (detail ? ` (${String(detail).slice(0, 200)}` +
          `${body?.errorCode ? `, ${body.errorCode}` : ''})` : ''));
      err.status = res.status;
      throw err;
    }
    return body;
  };
}

// Client-credentials exchange for a Management API token. The secret is
// sent only to the tenant's /oauth/token and never printed or returned.
export async function fetchManagementToken({ baseUrl, clientId,
  clientSecret, fetchImpl = fetch, timeoutMs = 10000 } = {}) {
  if (!baseUrl || !clientId || !clientSecret)
    throw new Error('baseUrl, AUTH0_M2M_CLIENT_ID and ' +
      'AUTH0_M2M_CLIENT_SECRET are required for the token exchange');
  let res;
  try {
    res = await fetchImpl(`${baseUrl}/oauth/token`, { method: 'POST',
      signal: AbortSignal.timeout(timeoutMs),
      headers: { Accept: 'application/json',
        'Content-Type': 'application/json' },
      body: JSON.stringify({ client_id: clientId,
        client_secret: clientSecret, audience: `${baseUrl}/api/v2/`,
        grant_type: 'client_credentials' }) });
  } catch (e) {
    throw new Error(`Auth0 token endpoint unreachable: ` +
      `${e.cause?.code || e.name || e.message}`);
  }
  const raw = typeof res.text === 'function' ? await res.text() : '';
  let body = null;
  if (raw) { try { body = JSON.parse(raw); } catch { /* handled below */ } }
  if (res.status !== 200 || typeof body?.access_token !== 'string' ||
      !body.access_token) {
    const detail = body?.error_description || body?.error || body?.message;
    throw new Error(`Auth0 token exchange failed: HTTP ${res.status}` +
      (detail ? ` (${String(detail).slice(0, 200)})` : '') +
      '; check the M2M app is authorized for the Management API');
  }
  return body.access_token;
}

const isTestProfile = user =>
  user?.app_metadata?.lastdayproof_test_leaver === true &&
  user?.name === 'LastDayProof TestLeaver';

export async function ensureTestUser({ baseUrl, accessToken, email,
  password, connection = 'Username-Password-Authentication',
  fetchImpl } = {}) {
  const check = validateTestEmail(email);
  if (!check.ok) throw new Error(check.reason);
  const call = auth0Http({ baseUrl, accessToken, fetchImpl });
  const existing = await call(
    `/api/v2/users-by-email?email=${encodeURIComponent(check.email)}`);
  if (!Array.isArray(existing))
    throw new Error('Auth0 users-by-email response malformed; refusing');
  if (existing.length > 1)
    throw new Error('multiple Auth0 users share the test email; ' +
      'refusing to guess which one to touch');
  if (existing.length === 1) {
    if (!isTestProfile(existing[0]))
      throw new Error('a user with the test email already exists but is ' +
        'not labelled LastDayProof TestLeaver; refusing to touch it');
    return { user: existing[0], created: false };
  }
  if (!password || String(password).length < 12)
    throw new Error('AUTH0_TEST_USER_PASSWORD (min 12 chars) is required ' +
      'to create the test user; it is sent only to Auth0 and never printed');
  const user = await call('/api/v2/users', { method: 'POST',
    okStatuses: [200, 201],
    json: { connection, email: check.email,
      password: String(password), name: 'LastDayProof TestLeaver',
      email_verified: true, verify_email: false, blocked: false,
      app_metadata: { lastdayproof_test_leaver: true } } });
  if (!user?.user_id) throw new Error('Auth0 create-user response missing user_id');
  return { user, created: true };
}

export async function runFreeTenantProof(env = process.env,
  { fetchImpl } = {}) {
  const plan = freeTenantPlan(env);
  if (!plan.ready)
    return { ok: false, verdict: 'UNVERIFIED', stage: 'env-check',
      checks: plan.checks, signup: plan.signup,
      requiredScopes: plan.requiredScopes,
      note: 'Tenant not usable yet. Signup + M2M authorization are ' +
        'browser steps; no tenant was created and no live surface ' +
        'was upgraded.' };
  const accessToken = env.AUTH0_MANAGEMENT_API_TOKEN ||
    await fetchManagementToken({ baseUrl: plan.tenant.baseUrl,
      clientId: env.AUTH0_M2M_CLIENT_ID,
      clientSecret: env.AUTH0_M2M_CLIENT_SECRET, fetchImpl });
  const { user, created } = await ensureTestUser({
    baseUrl: plan.tenant.baseUrl, accessToken,
    email: plan.email.email, password: env.AUTH0_TEST_USER_PASSWORD,
    connection: env.AUTH0_CONNECTION ||
      'Username-Password-Authentication', fetchImpl });
  const run = await runAuth0Revocation({
    baseUrl: plan.tenant.baseUrl, accessToken, fetchImpl,
    deleteAuthenticationMethods:
      env.AUTH0_DELETE_TEST_AUTH_METHODS === '1',
    userId: user.user_id, subjectAccountId: env.SUBJECT_ACCOUNT_ID,
    connectorId: env.CONNECTOR_ID || 'auth0-free-tenant-connector',
    privateKey: env.CONNECTOR_PRIVATE_KEY_PEM,
    publicKey: env.CONNECTOR_PUBLIC_KEY });
  return { ok: run.ok, verdict: run.verdict, stage: 'revocation-run',
    tenant: { domain: plan.tenant.domain, kind: plan.tenant.kind,
      label: plan.tenant.label,
      plan: 'operator-confirmed non-production (free/trial); plan is ' +
        'not visible from the domain and session-endpoint entitlement ' +
        'is proven only by a successful inventory, never assumed' },
    testUser: { id: user.user_id, email: plan.email.email, created,
      blockedBeforeRun: user.blocked ?? null },
    gate: run.gate, before: run.before, after: run.after,
    receipts: run.receipts, signed: run.signed, evidence: run.evidence,
    trustedConnector: vendorTrustedConnector('auth0',
      env.CONNECTOR_ID || 'auth0-free-tenant-connector',
      env.CONNECTOR_PUBLIC_KEY),
    error: run.error,
    note: 'Free/trial Auth0 tenant proof for a labelled test leaver. ' +
      'It proves the vendor path end-to-end on a non-production ' +
      'tenant; it is not evidence about a real employee or a customer ' +
      'production tenant, and a test user with zero sessions/tokens ' +
      'proves the revoke+read-back path, not that a live session ' +
      'died (see before inventory). A 403 feature_not_enabled means ' +
      'the tenant lacks the Enterprise session entitlement and the ' +
      'verdict correctly stays UNVERIFIED. Submit evidence as ' +
      'externalEvidence.sessionsDevices and register ' +
      'trustedConnector on the exit record to move the live surface.' };
}

if (process.argv[1] &&
    import.meta.url === new URL(`file://${process.argv[1]}`).href) {
  const mode = process.argv[2] || '--check';
  try {
    if (mode === '--check') {
      const plan = freeTenantPlan(process.env);
      console.log(JSON.stringify({ ready: plan.ready, checks: plan.checks,
        signup: plan.signup, requiredScopes: plan.requiredScopes,
        keygenHint: 'node connector/keygen.mjs' }, null, 2));
      process.exit(plan.ready ? 0 : 1);
    } else if (mode === '--keygen') {
      console.log(JSON.stringify(generateConnectorKeyPair(), null, 2));
    } else if (mode === '--create-test-user') {
      const plan = freeTenantPlan(process.env);
      if (!plan.tenant.ok && process.env.AUTH0_ALLOW_CUSTOM_DOMAIN !== '1')
        throw new Error(plan.tenant.reason);
      if (process.env.AUTH0_CONFIRM_NON_PRODUCTION_TENANT !== '1')
        throw new Error('AUTH0_CONFIRM_NON_PRODUCTION_TENANT=1 required ' +
          'before any write (plan is not visible from the domain)');
      const accessToken = process.env.AUTH0_MANAGEMENT_API_TOKEN ||
        await fetchManagementToken({ baseUrl: plan.tenant.baseUrl,
          clientId: process.env.AUTH0_M2M_CLIENT_ID,
          clientSecret: process.env.AUTH0_M2M_CLIENT_SECRET });
      const { user, created } = await ensureTestUser({
        baseUrl: plan.tenant.baseUrl, accessToken,
        email: process.env.AUTH0_TEST_USER_EMAIL,
        password: process.env.AUTH0_TEST_USER_PASSWORD,
        connection: process.env.AUTH0_CONNECTION ||
          'Username-Password-Authentication' });
      console.log(JSON.stringify({ created, id: user.user_id,
        email: user.email, blocked: user.blocked ?? null }, null, 2));
    } else if (mode === '--run') {
      const result = await runFreeTenantProof(process.env);
      console.log(JSON.stringify(result, null, 2));
      process.exit(result.ok ? 0 : 1);
    } else {
      console.error('usage: auth0-free-tenant-kit.mjs ' +
        '[--check|--keygen|--create-test-user|--run]');
      process.exit(2);
    }
  } catch (e) {
    console.error(JSON.stringify({ ok: false, error: e.message }, null, 2));
    process.exit(2);
  }
}

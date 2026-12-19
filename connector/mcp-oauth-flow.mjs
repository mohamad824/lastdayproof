#!/usr/bin/env node
// LastDayProof external MCP OAuth — one clean prepare/exchange flow.
//
// The consent step needs a live browser; DCR + PKCE + exchange run here.
// Exactly one flow is bound into a 0600 state file OUTSIDE the repo:
// prepare refuses a second pending flow, exchange verifies callback state,
// marks the flow consumed BEFORE the token POST, and deletes it after.
// A code can therefore only be exchanged once, with its own
// verifier/client/redirect/resource — never mixed across attempts (the
// FreshMandate exchanges were rejected after such mixing).
//
// Variants isolate one variable each. Default `bb-scopes` replicates the
// BackupBlindspot-proven consent request (confluence user+space scopes
// included), RFC 8707 resource= byte-identical on authorize and token
// exchange, and NO audience parameter. Others: no-resource-token,
// secret-post, no-resource-authorize.
//
// Usage:
//   node connector/mcp-oauth-flow.mjs prepare [--variant=bb-scopes]
//     -> discovery + ONE DCR client (profile ai.dcr3p), prints
//        AUTHORIZE_URL=... Open in a browser signed in to Atlassian,
//        pick a site where LastDayProof is installed and "Expose tools
//        to MCP-compatible apps" is Enabled, approve consent. Browser
//        lands on the Pages callback showing the full callback URL.
//   node connector/mcp-oauth-flow.mjs status
//     -> re-prints the SAME pending AUTHORIZE_URL (never a new flow).
//   node connector/mcp-oauth-flow.mjs exchange '<callback_url>'
//     -> verifies state, exchanges once, MCP initialize + tools/list,
//        then calls the three read tools. request_revocation is skipped
//        unless --include-revocation-request (it posts a Jira comment).
//   node connector/mcp-oauth-flow.mjs prepare --force-new
//     -> abandon a pending/expired flow and register a fresh one.
//
// Never prints code, verifier, client secret, or any token.
import { createHash, randomBytes } from 'node:crypto';
import { chmodSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';

const APP_ID = 'f4f9b85e-e38a-4f7b-ab65-26359c5602da';
const RESOURCE = `https://mcp.atlassian.com/forge/${APP_ID}`;
const PRM_URL = `https://mcp.atlassian.com/.well-known/oauth-protected-resource/forge/${APP_ID}`;
const REDIRECT_URI = 'https://mohamad824.github.io/backupblindspot-privacy/oauth/callback.html';
const BASE_SCOPES = [
  'read:me', 'read:account', 'offline_access',
  'read:jira-work', 'write:jira-work',
  'search:confluence', 'read:page:confluence', 'read:all:twg',
];
const VARIANTS = {
  'bb-scopes': [...BASE_SCOPES, 'read:confluence-user', 'read:space:confluence'],
  'no-resource-token': BASE_SCOPES,
  'secret-post': BASE_SCOPES,
  'no-resource-authorize': BASE_SCOPES,
};
const STATE_PATH = process.env.LDP_OAUTH_STATE
  ?? join(homedir(), '.cache', 'lastdayproof-mcp-oauth', 'state.json');
const READ_TOOLS = [
  ['check_last_day_proof', {}],
  ['explain_open_access', {}],
  ['get_exit_lineage', {}],
];

function saveState(state) {
  mkdirSync(dirname(STATE_PATH), { recursive: true, mode: 0o700 });
  writeFileSync(STATE_PATH, JSON.stringify(state, null, 2), { mode: 0o600 });
  chmodSync(STATE_PATH, 0o600);
}
function loadState() {
  return existsSync(STATE_PATH) ? JSON.parse(readFileSync(STATE_PATH, 'utf8')) : null;
}
async function fetchJson(url, init = {}) {
  const res = await fetch(url, { ...init, signal: AbortSignal.timeout(60_000) });
  return { res, body: await res.json().catch(() => ({})) };
}

async function prepare(forceNew, variant) {
  const scopes = VARIANTS[variant];
  if (!scopes) throw new Error(`unknown variant ${variant}; use ${Object.keys(VARIANTS).join('|')}`);
  const existing = loadState();
  if (existing && !existing.consumed && !forceNew) {
    console.log('PENDING_FLOW=yes (refusing a second DCR; this is the one clean flow)');
    console.log(`CREATED_AT=${existing.createdAt} VARIANT=${existing.variant}`);
    console.log(`AUTHORIZE_URL=${existing.authorizeUrl}`);
    return;
  }
  const { res: prmRes, body: prm } = await fetchJson(PRM_URL, { headers: { accept: 'application/json' } });
  if (!prmRes.ok) throw new Error(`protected-resource metadata -> HTTP ${prmRes.status}`);
  if (prm.resource !== RESOURCE) throw new Error(`resource mismatch: ${prm.resource}`);
  const unsupported = scopes.filter((s) => !(prm.scopes_supported ?? []).includes(s));
  if (unsupported.length) throw new Error(`scopes not supported by resource: ${unsupported.join(' ')}`);
  const issuer = prm.authorization_servers?.[0];
  if (!issuer) throw new Error('no authorization_servers in protected-resource metadata');
  const { res: asRes, body: as } = await fetchJson(
    `${issuer}/.well-known/oauth-authorization-server`, { headers: { accept: 'application/json' } });
  if (!asRes.ok || !as.registration_endpoint) {
    throw new Error(`authorization-server metadata -> HTTP ${asRes.status}`);
  }
  const { res: dcrRes, body: client } = await fetchJson(as.registration_endpoint, {
    method: 'POST',
    headers: { 'content-type': 'application/json', accept: 'application/json' },
    body: JSON.stringify({
      profile: 'ai.dcr3p',
      client_name: 'LastDayProof external MCP check',
      redirect_uris: [REDIRECT_URI],
      grant_types: ['authorization_code', 'refresh_token'],
      response_types: ['code'],
      token_endpoint_auth_method: 'none',
      scope: scopes.join(' '),
    }),
  });
  if (!dcrRes.ok || !client.client_id) {
    throw new Error(`DCR -> HTTP ${dcrRes.status} ${client.error ?? ''} ${client.error_description ?? ''}`.trim());
  }
  const verifier = randomBytes(32).toString('base64url');
  const challenge = createHash('sha256').update(verifier).digest('base64url');
  const state = randomBytes(16).toString('base64url');
  const authorize = new URL(as.authorization_endpoint);
  authorize.search = new URLSearchParams({
    response_type: 'code',
    client_id: client.client_id,
    redirect_uri: REDIRECT_URI,
    scope: scopes.join(' '),
    state,
    code_challenge: challenge,
    code_challenge_method: 'S256',
    ...(variant === 'no-resource-authorize' ? {} : { resource: RESOURCE }),
  }).toString();
  saveState({
    createdAt: new Date().toISOString(), consumed: false, variant,
    resource: RESOURCE, redirectUri: REDIRECT_URI, scope: scopes.join(' '),
    tokenEndpoint: as.token_endpoint, clientId: client.client_id,
    clientSecret: client.client_secret ?? null, verifier, state,
    authorizeUrl: authorize.toString(),
  });
  console.log('DCR_REGISTERED=yes (credentials in 0600 state file outside repo, never printed)');
  console.log(`VARIANT=${variant}`);
  console.log(`RESOURCE=${RESOURCE}`);
  console.log(`REDIRECT_URI=${REDIRECT_URI}`);
  console.log(`SCOPE=${scopes.join(' ')}`);
  console.log(`STATE_FILE=${STATE_PATH}`);
  console.log(`AUTHORIZE_URL=${authorize.toString()}`);
}

async function mcpCall(token, sessionId, payload) {
  const res = await fetch(RESOURCE, {
    method: 'POST', signal: AbortSignal.timeout(60_000),
    headers: {
      'content-type': 'application/json',
      accept: 'application/json, text/event-stream',
      authorization: `Bearer ${token}`,
      'mcp-protocol-version': '2025-06-18',
      ...(sessionId ? { 'mcp-session-id': sessionId } : {}),
    },
    body: JSON.stringify(payload),
  });
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch {
    for (const line of text.split('\n')) {
      if (line.startsWith('data:')) { try { json = JSON.parse(line.slice(5)); } catch { /* scan on */ } }
    }
  }
  return { status: res.status, sessionId: res.headers.get('mcp-session-id') ?? sessionId, json, raw: text };
}

async function exchange(callbackUrl, includeRevocation) {
  const flow = loadState();
  if (!flow) throw new Error('no pending flow state; run prepare first (one flow only)');
  if (flow.consumed) throw new Error('flow already consumed; run prepare --force-new');
  if (flow.resource !== RESOURCE || flow.redirectUri !== REDIRECT_URI) {
    throw new Error('state file resource/redirect mismatch; refusing to mix flows');
  }
  let cb;
  try { cb = new URL(callbackUrl); } catch { throw new Error('callback argument is not a URL'); }
  if (`${cb.origin}${cb.pathname}` !== REDIRECT_URI) throw new Error('callback URL is not this flow\'s redirect URI');
  const error = cb.searchParams.get('error');
  if (error) throw new Error(`authorize error: ${error} ${cb.searchParams.get('error_description') ?? ''}`.trim());
  const code = cb.searchParams.get('code');
  if (!code) throw new Error('callback URL has no code parameter');
  if (cb.searchParams.get('state') !== flow.state) {
    throw new Error('state mismatch: code belongs to a different flow; NOT exchanged');
  }
  flow.consumed = true;
  saveState(flow);
  try {
    const params = new URLSearchParams({
      grant_type: 'authorization_code', code,
      redirect_uri: flow.redirectUri, client_id: flow.clientId,
      code_verifier: flow.verifier,
      ...(flow.variant === 'no-resource-token' ? {} : { resource: flow.resource }),
      ...(flow.variant === 'secret-post' && flow.clientSecret
        ? { client_secret: flow.clientSecret } : {}),
    });
    const { res, body } = await fetchJson(flow.tokenEndpoint, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', accept: 'application/json' },
      body: params,
    });
    if (!res.ok || !body.access_token) {
      throw new Error(`token exchange -> HTTP ${res.status} ${body.error ?? ''} ${body.error_description ?? ''}`.trim());
    }
    const token = body.access_token;
    console.log(`TOKEN_EXCHANGE=ok scope=${body.scope ?? '(not returned)'} expires_in=${body.expires_in ?? '(not returned)'} (token not printed)`);
    const init = await mcpCall(token, null, {
      jsonrpc: '2.0', id: 1, method: 'initialize',
      params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'lastdayproof-mcp-check', version: '1.0.0' } },
    });
    if (init.status !== 200 || init.json?.error) {
      throw new Error(`MCP initialize -> HTTP ${init.status} ${JSON.stringify(init.json?.error ?? init.raw.slice(0, 300))}`);
    }
    console.log(`MCP_INITIALIZE=ok server=${init.json?.result?.serverInfo?.name ?? 'unknown'} protocol=${init.json?.result?.protocolVersion ?? 'unknown'}`);
    await mcpCall(token, init.sessionId, { jsonrpc: '2.0', method: 'notifications/initialized' });
    const list = await mcpCall(token, init.sessionId, { jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} });
    if (list.status !== 200 || list.json?.error) {
      throw new Error(`MCP tools/list -> HTTP ${list.status} ${JSON.stringify(list.json?.error ?? list.raw.slice(0, 300))}`);
    }
    const toolNames = (list.json?.result?.tools ?? []).map((t) => t.name);
    console.log(`TOOLS_LIST=ok TOOLS=${JSON.stringify(toolNames)}`);
    const wanted = includeRevocation
      ? [...READ_TOOLS, ['request_revocation', {}]] : READ_TOOLS;
    let id = 3;
    for (const [name, args] of wanted) {
      const actual = toolNames.find((n) => n === name) ?? toolNames.find((n) => n.endsWith(name));
      if (!actual) { console.log(`TOOL_CALL ${name} MISSING from tools/list`); continue; }
      const call = await mcpCall(token, init.sessionId, {
        jsonrpc: '2.0', id: id++, method: 'tools/call',
        params: { name: actual, arguments: args },
      });
      const result = call.json?.result;
      const texts = (result?.content ?? []).filter((c) => c.type === 'text').map((c) => c.text);
      const rendered = JSON.stringify(result?.structuredContent ?? (texts.join('\n') || result || call.json?.error || call.raw));
      console.log(`TOOL_CALL ${actual} http=${call.status} isError=${result?.isError ?? false}`);
      console.log(rendered.length > 2500 ? `${rendered.slice(0, 2500)}...[truncated]` : rendered);
    }
    if (!includeRevocation) console.log('TOOL_CALL request_revocation SKIPPED (posts a Jira comment; --include-revocation-request to call)');
  } finally {
    rmSync(STATE_PATH, { force: true });
    console.log('FLOW_STATE=deleted (single-use flow closed)');
  }
}

const [mode, ...rest] = process.argv.slice(2);
try {
  if (mode === 'prepare') {
    const variant = (rest.find((a) => a.startsWith('--variant=')) ?? '--variant=bb-scopes').split('=')[1];
    await prepare(rest.includes('--force-new'), variant);
  } else if (mode === 'status') {
    const flow = loadState();
    if (!flow) console.log('PENDING_FLOW=no');
    else {
      console.log(`PENDING_FLOW=${flow.consumed ? 'consumed' : 'yes'} CREATED_AT=${flow.createdAt} VARIANT=${flow.variant}`);
      console.log(`AUTHORIZE_URL=${flow.authorizeUrl}`);
    }
  } else if (mode === 'exchange') {
    const url = rest.find((a) => !a.startsWith('--'));
    if (!url) throw new Error("usage: exchange '<callback_url>' [--include-revocation-request]");
    await exchange(url, rest.includes('--include-revocation-request'));
  } else {
    console.error('usage: mcp-oauth-flow.mjs prepare [--force-new] [--variant=bb-scopes|no-resource-token|secret-post|no-resource-authorize] | status | exchange <callback_url> [--include-revocation-request]');
    process.exit(2);
  }
} catch (err) {
  console.error(`FAILED: ${err.message}`);
  process.exit(1);
}

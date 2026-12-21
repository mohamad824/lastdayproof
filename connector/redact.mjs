// Operator-output redaction (21 Dec 2026, CodeQL js/clear-text-logging).
//
// The operator CLIs in this directory print machine-readable results on
// stdout for the operator who supplied the inputs (signed evidence,
// attestation JSON, OAuth flow status). That stdout is a delivery
// channel, not a log — but it must still never carry a secret value:
// state, code_challenge/code_verifier, authorization code, token,
// password, client secret, private key, or Authorization material.
// Every operator-facing print of structured data goes through
// redactForOperator() first: secret-named fields are replaced, and
// secret-bearing URL query parameters are masked, while the intended
// public payload (public key, signature, token *metadata*, verdicts)
// survives unchanged. Defence in depth: the connectors already never
// put secret values in these objects; this layer makes a future
// regression print "[redacted]" instead of leaking.

// Anchored at the end of the (separator-stripped) key name so public
// surface names survive: credentialExposure and apiTokens are metadata
// surfaces, not secret values; publicKey is public. clientSecret,
// code_challenge, accessToken, privateKey etc. are redacted.
const SECRET_KEY = /(secret|password|passwd|privatekey|apikey|accesstoken|refreshtoken|authtoken|sessiontoken|idtoken|credentialvalue|authorization|verifier|challenge)$|^code$|^state$|^token$|^key$/i;
const isSecretKey = k => SECRET_KEY.test(k.replace(/[^a-z]/gi, ''));
const SECRET_PARAM = /^(state|code|code_challenge|code_verifier|access_token|refresh_token|id_token|token|client_secret|password|api_key)$/i;

export const REDACTED = '[redacted]';

// Mask secret-bearing query parameters in a URL string. Non-URL strings
// are returned unchanged (callers pass only URL-shaped values here).
export function redactUrl(value) {
  let url;
  try { url = new URL(String(value)); } catch { return REDACTED; }
  if (url.username) url.username = REDACTED;
  if (url.password) url.password = REDACTED;
  for (const name of [...url.searchParams.keys()])
    if (SECRET_PARAM.test(name)) url.searchParams.set(name, REDACTED);
  return url.toString();
}

// Deep-copy `value` with every secret-named field replaced by
// "[redacted]" and every URL-shaped string's secret query parameters
// masked. Public fields (signature, publicKey, digest, metadata)
// are preserved: they are the intended operator output.
export function redactForOperator(value) {
  if (Array.isArray(value)) return value.map(redactForOperator);
  if (typeof value === 'string')
    return /^https?:\/\//i.test(value) ? redactUrl(value) : value;
  if (!value || typeof value !== 'object') return value;
  const out = {};
  for (const [k, v] of Object.entries(value))
    out[k] = isSecretKey(k) ? REDACTED : redactForOperator(v);
  return out;
}

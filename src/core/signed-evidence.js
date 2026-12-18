// Build signed external evidence exactly as verifyExternalEvidence expects.
// Used by the reference connector scripts and the labelled demo connector.
// Private keys / HMAC secrets are supplied by the caller and never stored.
import { generateKeyPairSync, sign as cryptoSign, createHmac } from 'node:crypto';
import { payloadDigest, evidenceEnvelope, stripSecrets } from './detectors.js';
export function generateConnectorKeyPair() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  return { publicKey: publicKey.export({ type: 'spki', format: 'der' }).toString('base64'),
    privateKey: privateKey.export({ type: 'pkcs8', format: 'pem' }) };
}
export function buildSignedEvidence({ connectorId, source, surface, checkedAt, subjectAccountId,
  items, completeness, privateKey, hmacSecret, keyId }) {
  const payload = stripSecrets({ subjectAccountId, items, completeness });
  const ev = { connectorId, source, checkedAt, digest: payloadDigest(payload), payload };
  const envelope = evidenceEnvelope({ ...ev, surface });
  ev.signature = privateKey
    ? { alg: 'ed25519', keyId: keyId || null,
        value: cryptoSign(null, Buffer.from(envelope), privateKey).toString('base64') }
    : { alg: 'hmac-sha256', keyId: keyId || null,
        value: createHmac('sha256', hmacSecret).update(envelope).digest('base64') };
  return ev;
}
export const completenessFor = (items, method, inventoryScope, attestedAt, attestor) =>
  ({ complete: true, method, inventoryScope, itemCount: items.length, attestedAt, attestor });

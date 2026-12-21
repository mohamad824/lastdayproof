#!/usr/bin/env node
// Sign a manager attestation for a SEALED bundle — no Atlassian account,
// password, or login card for the attestor. Generates a one-off Ed25519
// keypair, signs, prints ONLY the attestation JSON (public key +
// signature); the private key is discarded, so this attestation cannot
// be re-signed or extended later. For a real manager, the manager runs
// this (or signs the same envelope with their registered key) and the
// operator registers the public key; label test attestations as test.
// Usage: ATTESTOR_EMAIL=... ATTESTOR_NAME=... EXIT_ID=EXIT-SEALED-TEST \
//   LEAVER_ACCOUNT_ID=... LEAVER_EMAIL=... LABEL=test-manager \
//   node connector/manager-attestation.mjs
import { generateKeyPairSync, sign } from 'node:crypto';
import { managerAttestationEnvelope } from '../src/core/manager-attestation.js';
import { redactForOperator } from './redact.mjs';
const req = k => { const v = process.env[k]; if (!v) { console.error(`${k} required`); process.exit(2); } return v; };
const now = new Date();
const payload = { exitId: req('EXIT_ID'), leaverAccountId: req('LEAVER_ACCOUNT_ID'),
  leaverEmail: req('LEAVER_EMAIL'), attestorEmail: req('ATTESTOR_EMAIL'),
  attestorName: process.env.ATTESTOR_NAME || req('ATTESTOR_EMAIL'),
  employmentStatus: 'ended',
  lastDay: process.env.LAST_DAY || new Date(now - 864e5).toISOString(),
  attestedAt: now.toISOString(), label: process.env.LABEL || null,
  ...(process.env.ADMIN_ACCOUNT_ID ? { adminAccountId: process.env.ADMIN_ACCOUNT_ID } : {}),
  ...(process.env.ADMIN_EMAIL ? { adminEmail: process.env.ADMIN_EMAIL } : {}) };
const { publicKey, privateKey } = generateKeyPairSync('ed25519');
const attestation = { payload,
  publicKey: publicKey.export({ type: 'spki', format: 'der' }).toString('base64'),
  signature: { alg: 'ed25519',
    value: sign(null, Buffer.from(managerAttestationEnvelope(payload)), privateKey).toString('base64') } };
// Operator delivery channel, redacted: public key + signature + payload
// only; the private key never enters this object and any secret-named
// field would print as [redacted] (connector/redact.mjs).
console.log(JSON.stringify(redactForOperator(attestation)));

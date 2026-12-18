#!/usr/bin/env node
// Generate an Ed25519 connector keypair. Register ONLY publicKey on the exit
// record (trustedConnectors). Keep privateKey in your secret manager; never
// commit it, never send it to LastDayProof.
import { generateConnectorKeyPair } from '../src/core/signed-evidence.js';
console.log(JSON.stringify(generateConnectorKeyPair(), null, 2));

#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
/**
 * Zero-dependency security, isolation, multi-Tender Ed25519, and CSV reconciliation test suite for A Grove.
 */

import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createGroveServer, jcs } from './server.mjs';

const tmpBase = fs.mkdtempSync(path.join(os.tmpdir(), 'grove-app-test-'));
const sharedDir = path.join(tmpBase, 'shared-grove');
const localDir = path.join(tmpBase, 'local-secrets');
const srcDir = path.join(tmpBase, 'org-exports');
const outsideFile = path.join(tmpBase, 'outside.txt');

fs.mkdirSync(srcDir, { recursive: true });
fs.writeFileSync(path.join(srcDir, 'inventory.csv'), 'Tool,Active Seats\nSuiteA,40\n', 'utf8');
fs.writeFileSync(path.join(srcDir, 'procurement.csv'), 'Tool,Billed Seats\nSuiteA,45\n', 'utf8');
fs.writeFileSync(outsideFile, 'must-never-be-read', 'utf8');

const app = createGroveServer({ port: 0, dataDir: sharedDir, localDir, skipModelProbes: true });
const { url, token } = await app.start();

try {
  // 1. Unauthenticated /api/state rejected
  assert.equal((await fetch(`${url}/api/state`)).status, 403);

  // 2. Foreign Origin rejected
  assert.equal((await fetch(`${url}/api/state`, {
    headers: { 'X-Grove-Token': token, Origin: 'https://evil.example.invalid' }
  })).status, 403);

  // 3. GET / serves UI with token + strict CSP + DENY framing
  const rootRes = await fetch(`${url}/`);
  assert.equal(rootRes.status, 200);
  assert.equal(rootRes.headers.get('x-frame-options'), 'DENY');
  assert.ok((rootRes.headers.get('content-security-policy') || '').includes("connect-src 'self'"));
  const html = await rootRes.text();
  assert.ok(html.includes(`content="${token}"`));

  const auth = { 'X-Grove-Token': token, 'Content-Type': 'application/json' };

  // 4. Blank-slate start with 1 auto-enrolled founding Tender
  const st0 = await (await fetch(`${url}/api/state`, { headers: { 'X-Grove-Token': token } })).json();
  assert.deepEqual(st0.enabledAddons, []);
  assert.equal(st0.tenders.length, 1);
  assert.equal(st0.tenders[0].role, 'founder');

  // 5. Private keys & compute config NEVER inside shared GROVE_DATA_DIR
  assert.equal(fs.existsSync(path.join(localDir, 'device-key.json')), true);
  assert.equal(fs.existsSync(path.join(sharedDir, 'device-key.json')), false);
  assert.equal(fs.existsSync(path.join(sharedDir, 'compute.json')), false);

  // 6. Grant shared folder + read valid file + block path traversal
  const addSrc = await (await fetch(`${url}/api/sources/add`, {
    method: 'POST', headers: auth, body: JSON.stringify({ path: srcDir, label: 'Org Exports' })
  })).json();
  assert.equal(addSrc.ok, true);
  assert.equal(addSrc.files.length, 2);

  const readOk = await (await fetch(`${url}/api/files/read`, {
    method: 'POST', headers: auth, body: JSON.stringify({ sourceId: addSrc.connector.id, rel: 'inventory.csv' })
  })).json();
  assert.ok(readOk.text.includes('40'));

  const readEsc = await fetch(`${url}/api/files/read`, {
    method: 'POST', headers: auth, body: JSON.stringify({ sourceId: addSrc.connector.id, rel: '../outside.txt' })
  });
  assert.equal(readEsc.status, 403);

  // 7. Plain-code CSV reconciliation detects +5 seat discrepancy with 0 AI calls
  const recon = await (await fetch(`${url}/api/reconcile`, {
    method: 'POST', headers: auth, body: '{}'
  })).json();
  assert.equal(recon.tables.length, 2);
  assert.equal(recon.findings.length, 1);
  assert.equal(Math.abs(recon.findings[0].variance), 5);

  // 8. API key stays strictly machine-local & masked in browser responses
  await fetch(`${url}/api/config`, {
    method: 'POST', headers: auth, body: JSON.stringify({ keys: { openai: 'sk-synthetic-grove-9876' } })
  });
  const st1 = await (await fetch(`${url}/api/state`, { headers: { 'X-Grove-Token': token } })).json();
  assert.equal(st1.keysMasked.openai, 'sk-s…9876');
  assert.ok(!JSON.stringify(st1).includes('sk-synthetic-grove-9876'));
  assert.equal(fs.existsSync(path.join(sharedDir, 'compute.json')), false);

  // 9. Multi-Tender enrollment, cross-Tender Ed25519 signing, verification, and 1-byte tamper detection
  const sign1 = await (await fetch(`${url}/api/sign-decision`, {
    method: 'POST', headers: auth,
    body: JSON.stringify({
      question: 'Hold renewal #4082 until 5-seat credit is issued?',
      options: { a: 'Pay full', b: 'Hold & request credit', c: 'Defer' },
      chosen: 'b',
      rationale: 'Private escalation rationale — stays local only',
      withholdRationale: true
    })
  })).json();
  assert.equal(sign1.ok, true);
  assert.equal(sign1.verification.valid, 1);
  assert.equal('rationale' in sign1.record.packet.body, false);
  // Private disclosure must stay machine-local, NEVER inside shared GROVE_DATA_DIR
  const founderPktRaw = fs.readFileSync(path.join(sharedDir, 'tenders', st0.localTenderId, 'packets', 'seq-000000.json'), 'utf8');
  assert.ok(!founderPktRaw.includes('Private escalation rationale'));

  // Enroll a second independent Tender ("Alder") with their own Ed25519 keypair
  const { publicKey: alderPub, privateKey: alderPriv } = crypto.generateKeyPairSync('ed25519');
  const alderRawPub = alderPub.export({ type: 'spki', format: 'der' }).subarray(-32);
  const alderPubStr = 'ed25519:' + Buffer.from(alderRawPub).toString('base64url');

  const enroll = await (await fetch(`${url}/api/tenders`, {
    method: 'POST', headers: auth,
    body: JSON.stringify({ id: 'alder', name: 'Alder', role: 'tender', pubKey: alderPubStr })
  })).json();
  assert.equal(enroll.ok, true);
  assert.equal(enroll.tenders.length, 2);

  // Simulate Alder writing their own signed seq-000000.json into the shared GROVE_DATA_DIR
  const unsignedAlder = {
    gp: 'grove-packet.v1',
    kind: 'decision',
    issuer: { key: alderPubStr },
    audience: { grove: st0.grove.id, ring: 1, epoch: 'e0' },
    issued_at: '2026-12-14T18:00:00Z',
    chain: { seq: 0, prev: null },
    body: { question: 'Confirm 4 open offboarding tickets?', chosen: 'a', decided_at: '2026-12-14T18:00:00Z' },
    provenance: {
      authored_by: 'human',
      gate: { outcome: 'approve', consent: 'per_item' },
      ai_assist: { mode: 'none', role: 'none' }
    }
  };
  const alderDigest = crypto.createHash('sha256').update(Buffer.from(jcs(unsignedAlder), 'utf8')).digest();
  const alderId = 'gp1:sha256:' + alderDigest.toString('hex');
  const alderSig = crypto.sign(null, Buffer.concat([Buffer.from('grove-packet.v1/sig\n', 'utf8'), alderDigest]), alderPriv);
  const alderPkt = { ...unsignedAlder, id: alderId, sig: { alg: 'Ed25519', value: Buffer.from(alderSig).toString('base64url') } };
  const alderPktPath = path.join(sharedDir, 'tenders', 'alder', 'packets', 'seq-000000.json');
  fs.writeFileSync(alderPktPath, JSON.stringify({ packet: alderPkt, tenderId: 'alder' }, null, 2) + '\n', 'utf8');

  const vGood = await (await fetch(`${url}/api/packets/verify`, { headers: { 'X-Grove-Token': token } })).json();
  assert.equal(vGood.ok, true);
  assert.equal(vGood.valid, 2);
  assert.equal(vGood.invalid, 0);

  // Flip 1 byte ("chosen": "a" -> "b") and verify tamper is caught immediately
  const tampered = JSON.parse(fs.readFileSync(alderPktPath, 'utf8'));
  tampered.packet.body.chosen = 'b';
  fs.writeFileSync(alderPktPath, JSON.stringify(tampered, null, 2) + '\n', 'utf8');
  const vBad = await (await fetch(`${url}/api/packets/verify`, { headers: { 'X-Grove-Token': token } })).json();
  assert.equal(vBad.ok, false);
  assert.equal(vBad.invalid, 1);

  // 10. Shared per-seed JSON persistence
  const chatRes = await (await fetch(`${url}/api/chat`, {
    method: 'POST', headers: auth, body: JSON.stringify({ text: 'Check seat reconciliation across org exports' })
  })).json();
  assert.equal(chatRes.seed.msgs.length, 2);
  assert.ok(fs.existsSync(path.join(sharedDir, 'seeds', `${chatRes.seed.id}.json`)));

  console.log('OK: app/smoke_test.mjs passed (10/10 security, SMB/VM key isolation, CSV reconciliation, multi-Tender Ed25519 & tamper checks)');
} finally {
  await app.stop();
  fs.rmSync(tmpBase, { recursive: true, force: true });
}

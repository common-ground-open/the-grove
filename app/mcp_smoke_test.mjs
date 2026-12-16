#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
/**
 * Zero-dependency end-to-end test suite for A Grove MCP Server (stdio + Streamable HTTP).
 */

import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import { fileURLToPath } from 'node:url';
import { createGroveStore } from './core.mjs';
import { createGroveMcpHttpServer } from './mcp.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const MCP_PATH = path.join(__dirname, 'mcp.mjs');

const tmpBase = fs.mkdtempSync(path.join(os.tmpdir(), 'grove-mcp-test-'));
const sharedDir = path.join(tmpBase, 'shared-grove');
const localDir = path.join(tmpBase, 'local-secrets');
const srcDir = path.join(tmpBase, 'org-exports');
const outsideFile = path.join(tmpBase, 'outside.txt');

fs.mkdirSync(srcDir, { recursive: true });
fs.writeFileSync(
  path.join(srcDir, 'inventory.csv'),
  [
    'Asset ID,Tool,Active Seats',
    'A-100,SuiteA,40',
    'A-101,SuiteB,12',
    'A-102,SuiteC,8',
    'A-100,SuiteA,40'
  ].join('\n') + '\n',
  'utf8'
);
fs.writeFileSync(
  path.join(srcDir, 'procurement.csv'),
  [
    'Asset ID,Tool,Active Seats',
    'A-100,SuiteA,45',
    'A-101,SuiteB,12',
    'A-103,SuiteD,5'
  ].join('\n') + '\n',
  'utf8'
);
fs.writeFileSync(outsideFile, 'must-never-be-read-over-mcp', 'utf8');

// Seed one read-only folder connector in GROVE_DATA_DIR
const seedStore = createGroveStore(sharedDir, localDir);
const seedKey = seedStore.ensureDeviceKey();
seedStore.ensureGrove(seedKey);
seedStore.saveConnectors([{ id: 'org-exports', label: 'Org Exports', path: fs.realpathSync(srcDir), addedAt: '2026-12-15T00:00:00Z' }]);

const env = { ...process.env, GROVE_DATA_DIR: sharedDir, GROVE_LOCAL_DIR: localDir };

function startStdioClient() {
  const child = spawn(process.execPath, [MCP_PATH], { env, stdio: ['pipe', 'pipe', 'pipe'] });
  const rl = readline.createInterface({ input: child.stdout });
  const pending = new Map();
  let nextId = 1;

  rl.on('line', line => {
    if (!line.trim()) return;
    const msg = JSON.parse(line);
    if (msg.id !== undefined && pending.has(msg.id)) {
      const { resolve } = pending.get(msg.id);
      pending.delete(msg.id);
      resolve(msg);
    }
  });

  function request(method, params = {}) {
    const id = nextId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        pending.delete(id);
        reject(new Error(`Timeout waiting for MCP response to ${method}`));
      }, 5000);
      pending.set(id, {
        resolve: msg => { clearTimeout(timer); resolve(msg); }
      });
      child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n');
    });
  }

  function notify(method, params = {}) {
    child.stdin.write(JSON.stringify({ jsonrpc: '2.0', method, params }) + '\n');
  }

  function close() {
    rl.close();
    child.stdin.end();
    child.kill();
  }

  return { request, notify, close };
}

const client = startStdioClient();
let httpSrv = null;

try {
  // 1. stdio initialize + capabilities + lists
  const init = await client.request('initialize', { protocolVersion: '2025-03-26', clientInfo: { name: 'smoke-test', version: '1.0' } });
  assert.equal(init.result.serverInfo.name, 'the-grove-mcp');
  assert.equal(init.result.protocolVersion, '2025-03-26');
  client.notify('notifications/initialized');

  const tools = await client.request('tools/list');
  assert.equal(tools.result.tools.length, 7);
  const resources = await client.request('resources/list');
  assert.equal(resources.result.resources.length, 3);
  const prompts = await client.request('prompts/list');
  assert.equal(prompts.result.prompts.length, 2);

  // 2. grove_list_sources + grove_read_file (valid read + path traversal blocked)
  const listed = await client.request('tools/call', { name: 'grove_list_sources', arguments: {} });
  assert.equal(listed.result.structuredContent.files.length, 2);

  const readGood = await client.request('tools/call', { name: 'grove_read_file', arguments: { sourceId: 'org-exports', rel: 'inventory.csv' } });
  assert.ok(readGood.result.content[0].text.includes('BEGIN UNTRUSTED FILE DATA'));
  assert.ok(readGood.result.content[0].text.includes('SuiteA'));

  const readBad = await client.request('tools/call', { name: 'grove_read_file', arguments: { sourceId: 'org-exports', rel: '../outside.txt' } });
  assert.equal(readBad.result.isError, true);
  assert.ok(readBad.result.content[0].text.includes('Path traversal blocked'));

  // 3. Plain-code row-level CSV reconciliation over MCP (granted files)
  const recon = await client.request('tools/call', {
    name: 'grove_reconcile_csv',
    arguments: {
      leftSourceId: 'org-exports', leftRel: 'inventory.csv',
      rightSourceId: 'org-exports', rightRel: 'procurement.csv',
      keyColumn: 'Asset ID'
    }
  });
  const sc = recon.result.structuredContent;
  assert.equal(sc.computedBy, 'plain-code (0 AI calls)');
  assert.equal(sc.exactMatches, 1);
  assert.equal(sc.fieldMismatches.length, 1);
  assert.equal(sc.fieldMismatches[0].key, 'A-100');
  assert.equal(sc.onlyInLeft.length, 1);
  assert.equal(sc.onlyInLeft[0].key, 'A-102');
  assert.equal(sc.onlyInRight.length, 1);
  assert.equal(sc.onlyInRight[0].key, 'A-103');
  assert.equal(sc.duplicateKeys.left.length, 1);
  assert.ok(recon.result.content[0].text.includes('[row 2 · inventory.csv]'));

  // 4. Built-in synthetic demo packs (renewal-seat-leak integer-cents cost math + itsm-inventory-drift)
  const exDir = path.resolve(__dirname, '..', 'examples');
  const leakRecon = await client.request('tools/call', {
    name: 'grove_reconcile_csv',
    arguments: {
      leftCsv: fs.readFileSync(path.join(exDir, 'renewal-seat-leak', 'identity-active.csv'), 'utf8'),
      leftName: 'identity-active.csv',
      rightCsv: fs.readFileSync(path.join(exDir, 'renewal-seat-leak', 'vendor-billing.csv'), 'utf8'),
      rightName: 'vendor-billing.csv',
      keyColumn: 'Account'
    }
  });
  const lsc = leakRecon.result.structuredContent;
  assert.equal(lsc.exactMatches, 4);
  assert.equal(lsc.fieldMismatches.length, 2);
  assert.equal(lsc.onlyInRight.length, 3);
  assert.equal(lsc.duplicateKeys.right.length, 1);
  assert.equal(lsc.costImpact.flaggedItems, 6);
  assert.equal(lsc.costImpact.totalPeriodCents, 27000);
  assert.equal(lsc.costImpact.annualizedCents, 324000);
  assert.equal(lsc.costImpact.annualizedFormatted, '$3,240.00');
  assert.ok(leakRecon.result.content[0].text.includes('$3,240.00/yr annualized'));

  const driftRecon = await client.request('tools/call', {
    name: 'grove_reconcile_csv',
    arguments: {
      leftCsv: fs.readFileSync(path.join(exDir, 'itsm-inventory-drift', 'itsm-offboarding.csv'), 'utf8'),
      leftName: 'itsm-offboarding.csv',
      rightCsv: fs.readFileSync(path.join(exDir, 'itsm-inventory-drift', 'inventory-assigned.csv'), 'utf8'),
      rightName: 'inventory-assigned.csv',
      keyColumn: 'Asset ID'
    }
  });
  const dsc = driftRecon.result.structuredContent;
  assert.equal(dsc.exactMatches, 1);
  assert.equal(dsc.fieldMismatches.length, 3);
  assert.equal(dsc.onlyInLeft.length, 1);
  assert.equal(dsc.onlyInRight.length, 1);

  // 5. AI can ONLY stage decision proposals — NEVER sign RFC-0001 packets directly
  const staged = await client.request('tools/call', {
    name: 'grove_propose_decision',
    arguments: {
      question: 'Hold renewal for A-100 (5-seat mismatch) and notify owner@example.invalid?',
      options: { a: 'Pay full invoice', b: 'Hold and request 5-seat credit', c: 'Defer to Q1' },
      recommended: 'b',
      citations: ['[row 2 · inventory.csv]', '[row 2 · procurement.csv]']
    }
  });
  const propOut = staged.result.structuredContent;
  assert.equal(propOut.signingStatus, 'NOT_SIGNED_BY_AI');
  assert.equal(propOut.proposal.status, 'pending_human_approval');
  assert.equal(propOut.proposal.secretLint.clean, false); // flagged synthetic email

  // Confirm 0 signed packets exist before human approval
  const vBefore = await client.request('tools/call', { name: 'grove_verify_packets', arguments: {} });
  assert.equal(vBefore.result.structuredContent.total, 0);

  // 6. Explicit human approval via CLI signs the RFC-0001 packet using local Ed25519 key
  const approveRes = spawnSync(
    process.execPath,
    [MCP_PATH, '--approve', propOut.proposal.id, '--choose', 'b', '--rationale', 'Private local negotiation note'],
    { env, encoding: 'utf8' }
  );
  assert.equal(approveRes.status, 0, approveRes.stderr);
  assert.ok(approveRes.stdout.includes('Packet ID: gp1:sha256:'));

  // Verify over MCP + confirm private rationale & private key never entered shared GROVE_DATA_DIR
  const vAfter = await client.request('tools/call', { name: 'grove_verify_packets', arguments: {} });
  assert.equal(vAfter.result.structuredContent.ok, true);
  assert.equal(vAfter.result.structuredContent.valid, 1);
  assert.ok(!JSON.stringify(vAfter).includes('PRIVATE KEY'));

  const pktPath = path.join(sharedDir, 'tenders', seedKey.tenderId, 'packets', 'seq-000000.json');
  const pktRaw = fs.readFileSync(pktPath, 'utf8');
  assert.ok(!pktRaw.includes('Private local negotiation note'));
  assert.equal(fs.existsSync(path.join(sharedDir, 'device-key.json')), false);

  // 7. 1-byte tamper detection over MCP
  const tampered = JSON.parse(pktRaw);
  tampered.packet.body.chosen = 'a';
  fs.writeFileSync(pktPath, JSON.stringify(tampered, null, 2) + '\n', 'utf8');
  const vTamper = await client.request('tools/call', { name: 'grove_verify_packets', arguments: {} });
  assert.equal(vTamper.result.structuredContent.ok, false);
  assert.equal(vTamper.result.structuredContent.invalid, 1);
  assert.equal(vTamper.result.structuredContent.packets[0].code, 'E_ID');

  // 8. Streamable HTTP transport (--http for Open WebUI) + Bearer auth + Origin guard
  const token = 'grove-test-token-synthetic-42';
  httpSrv = createGroveMcpHttpServer({ port: 0, dataDir: sharedDir, localDir, token });
  const { url: mcpUrl, host, port } = await httpSrv.start();

  const health = await fetch(`http://${host}:${port}/health`);
  assert.equal(health.status, 200);

  // Missing Bearer token -> 401
  const noAuth = await fetch(mcpUrl, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' })
  });
  assert.equal(noAuth.status, 401);

  // Foreign Origin -> 403
  const badOrigin = await fetch(mcpUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}`, Origin: 'https://evil.example.invalid' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' })
  });
  assert.equal(badOrigin.status, 403);

  // Valid Streamable HTTP initialize + tools/call + notification (202)
  const httpInit = await (await fetch(mcpUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-03-26' } })
  })).json();
  assert.equal(httpInit.result.serverInfo.name, 'the-grove-mcp');

  const httpStatus = await (await fetch(mcpUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
    body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'grove_status', arguments: {} } })
  })).json();
  assert.equal(httpStatus.result.structuredContent.tendersCount, 1);

  const httpNotify = await fetch(mcpUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
    body: JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' })
  });
  assert.equal(httpNotify.status, 202);

  console.log('OK: app/mcp_smoke_test.mjs passed (8/8 stdio + Streamable HTTP MCP, CSV diff, human-only signing, tamper & Origin/Bearer checks)');
} finally {
  client.close();
  if (httpSrv) await httpSrv.stop();
  fs.rmSync(tmpBase, { recursive: true, force: true });
}

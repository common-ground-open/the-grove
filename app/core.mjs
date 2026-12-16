// SPDX-License-Identifier: Apache-2.0
/**
 * A Grove — Shared Zero-Dependency Core Engine (Node 18+)
 *
 * Used identically by:
 * - app/mcp.mjs    (MCP Server over stdio for OpenCode / Claude Desktop / Cherry Studio,
 *                   and Streamable HTTP for Open WebUI / team hosts)
 * - app/server.mjs (Minimal built-in local web workspace fallback)
 *
 * Security & storage invariants:
 * - Shared GROVE_DATA_DIR stores immutable per-Tender JSON files (SMB/NAS & VM safe).
 * - Private Ed25519 keys, API keys, and withheld _sd disclosures stay strictly machine-local
 *   in GROVE_LOCAL_DIR (~/.common-ground/grove-local/) and NEVER enter GROVE_DATA_DIR.
 * - Granted source folders are strictly read-only, realpath-jailed, and capped at 5 MB per read.
 * - CSV reconciliation and RFC-0001 verification run 100% in deterministic plain code (0 AI calls).
 */

import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';
import zlib from 'node:zlib';

export const VALID_ADDONS = new Set(['files', 'decisions', 'redact']);
export const VALID_ROLES = new Set(['founder', 'tender', 'auditor']);
export const TEXT_EXTS = new Set(['.md', '.txt', '.csv', '.tsv', '.json', '.yaml', '.yml', '.log', '.js', '.ts', '.py', '.html', '.css', '.xml']);
export const IMG_EXTS = new Set(['.png', '.jpg', '.jpeg', '.webp']);
export const SKIP_DIRS = new Set(['.git', 'node_modules', '__pycache__', '.venv', 'venv', 'dist', 'build']);
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

export const b64u = buf => Buffer.from(buf).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
export const sha256 = buf => crypto.createHash('sha256').update(buf).digest();
export const nowISO = () => new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
export const safeSlug = s => String(s || '').toLowerCase().replace(/[^a-z0-9_-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 48) || 'tender';

export function resolveDefaultDirs(options = {}) {
  return {
    dataDir: options.dataDir || process.env.GROVE_DATA_DIR || path.join(os.homedir(), '.common-ground', 'grove-data'),
    localDir: options.localDir || process.env.GROVE_LOCAL_DIR || path.join(os.homedir(), '.common-ground', 'grove-local')
  };
}

/* ===================== RFC 8785 JCS Canonical JSON ===================== */
export function jcs(v) {
  if (v === null) return 'null';
  const t = typeof v;
  if (t === 'boolean') return v ? 'true' : 'false';
  if (t === 'number') {
    if (!Number.isFinite(v)) throw new Error('non-finite number');
    return Object.is(v, -0) ? '0' : String(v);
  }
  if (t === 'string') return JSON.stringify(v);
  if (Array.isArray(v)) return '[' + v.map(jcs).join(',') + ']';
  if (t === 'object') {
    const keys = Object.keys(v).filter(k => v[k] !== undefined).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    return '{' + keys.map(k => JSON.stringify(k) + ':' + jcs(v[k])).join(',') + '}';
  }
  throw new Error('unsupported JSON value');
}

/* ===================== Deterministic Secret-Lint Text Guard ===================== */
export function secretLint(text) {
  const src = String(text || '');
  const hits = [];
  const rules = [
    { kind: 'private_key', re: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/g },
    { kind: 'api_token', re: /\b(?:sk-[A-Za-z0-9_-]{12,}|ghp_[A-Za-z0-9]{20,}|glpat-[A-Za-z0-9_-]{12,}|AKIA[0-9A-Z]{16}|Bearer\s+[A-Za-z0-9._-]{20,})\b/g },
    { kind: 'email', re: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g },
    { kind: 'ipv4', re: /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g }
  ];
  for (const r of rules) {
    const m = src.match(r.re);
    if (m && m.length) {
      hits.push({ kind: r.kind, count: m.length, sample: m[0].slice(0, 8) + '…' });
    }
  }
  return { clean: hits.length === 0, hits };
}

/* ===================== Minimal DOCX Text Extractor (stdlib zlib) ===================== */
export function extractDocxText(buf) {
  let eocd = -1;
  for (let i = buf.length - 22; i >= Math.max(0, buf.length - 65558); i--) {
    if (buf.readUInt32LE(i) === 0x06054b50) { eocd = i; break; }
  }
  if (eocd < 0) return '';
  const cdOffset = buf.readUInt32LE(eocd + 16);
  const cdCount = buf.readUInt16LE(eocd + 10);
  let pos = cdOffset;
  for (let n = 0; n < cdCount && pos + 46 <= buf.length; n++) {
    if (buf.readUInt32LE(pos) !== 0x02014b50) break;
    const method = buf.readUInt16LE(pos + 10);
    const compSize = buf.readUInt32LE(pos + 20);
    const nameLen = buf.readUInt16LE(pos + 28);
    const extraLen = buf.readUInt16LE(pos + 30);
    const commentLen = buf.readUInt16LE(pos + 32);
    const localOff = buf.readUInt32LE(pos + 42);
    const name = buf.subarray(pos + 46, pos + 46 + nameLen).toString('utf8');
    pos += 46 + nameLen + extraLen + commentLen;
    if (name === 'word/document.xml') {
      const lNameLen = buf.readUInt16LE(localOff + 26);
      const lExtraLen = buf.readUInt16LE(localOff + 28);
      const dataStart = localOff + 30 + lNameLen + lExtraLen;
      const slice = buf.subarray(dataStart, dataStart + compSize);
      const xml = (method === 8 ? zlib.inflateRawSync(slice) : slice).toString('utf8');
      return xml
        .replace(/<\/w:p>/g, '\n')
        .replace(/<[^>]+>/g, '')
        .replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&apos;/g, "'")
        .replace(/\n{3,}/g, '\n\n').trim();
    }
  }
  return '';
}

/* ===================== Deterministic CSV Parser & Reconciliation (Zero AI) ===================== */
export function parseCsv(text) {
  const rows = [];
  let row = [], cur = '', inQ = false;
  const src = String(text || '').replace(/^\uFEFF/, '');
  for (let i = 0; i < src.length; i++) {
    const ch = src[i];
    if (inQ) {
      if (ch === '"' && src[i + 1] === '"') { cur += '"'; i++; }
      else if (ch === '"') inQ = false;
      else cur += ch;
    } else if (ch === '"') {
      inQ = true;
    } else if (ch === ',') {
      row.push(cur.trim()); cur = '';
    } else if (ch === '\n' || ch === '\r') {
      if (ch === '\r' && src[i + 1] === '\n') i++;
      row.push(cur.trim()); cur = '';
      if (row.some(c => c !== '')) rows.push(row);
      row = [];
    } else {
      cur += ch;
    }
  }
  row.push(cur.trim());
  if (row.some(c => c !== '')) rows.push(row);
  if (!rows.length) return { headers: [], records: [] };
  const headers = rows[0];
  const records = rows.slice(1).map((r, idx) => {
    const obj = {};
    headers.forEach((h, cIdx) => { obj[h] = r[cIdx] ?? ''; });
    return Object.assign(obj, { __row: idx + 2 }); // 1-based CSV line number (header is row 1)
  });
  return { headers, records };
}

export function summarizeCsvFiles(fileContents) {
  const tables = [];
  const findings = [];
  for (const fc of fileContents) {
    const parsed = parseCsv(fc.text);
    const numCols = {};
    for (const h of parsed.headers) {
      let sum = 0, count = 0;
      for (const r of parsed.records) {
        const cleaned = String(r[h] || '').replace(/[$,\s]/g, '');
        if (/^-?\d+(\.\d+)?$/.test(cleaned)) { sum += Number(cleaned); count++; }
      }
      if (count > 0 && count === parsed.records.length) {
        numCols[h] = Math.round(sum * 100) / 100;
      }
    }
    tables.push({ name: fc.name, rel: fc.rel || fc.name, hash: fc.hash || ('sha256:' + sha256(Buffer.from(String(fc.text || ''), 'utf8')).toString('hex')), headers: parsed.headers, rowCount: parsed.records.length, totals: numCols });
  }
  if (tables.length >= 2) {
    const seatLike = tables.map(t => {
      const col = Object.keys(t.totals).find(k => /seat|license|user|qty|count|amount|cost|total/i.test(k));
      return col ? { table: t.name, col, total: t.totals[col] } : null;
    }).filter(Boolean);
    if (seatLike.length >= 2) {
      for (let i = 1; i < seatLike.length; i++) {
        const diff = Math.round((seatLike[i].total - seatLike[0].total) * 100) / 100;
        if (diff !== 0) {
          findings.push({
            kind: 'numeric_variance',
            summary: `${seatLike[i].table} (${seatLike[i].col}=${seatLike[i].total}) differs from ${seatLike[0].table} (${seatLike[0].col}=${seatLike[0].total}) by ${diff > 0 ? '+' : ''}${diff}`,
            left: seatLike[0],
            right: seatLike[i],
            variance: diff
          });
        }
      }
    }
  }
  return { tables, findings, computedBy: 'plain-code (0 AI calls)' };
}

function normHeader(h) {
  return String(h || '').trim().toLowerCase().replace(/[^a-z0-9]+/g, '_');
}

function pickKeyColumn(leftHeaders, rightHeaders, requestedKey) {
  const rightByNorm = new Map(rightHeaders.map(h => [normHeader(h), h]));
  if (requestedKey) {
    const rk = normHeader(requestedKey);
    const lMatch = leftHeaders.find(h => normHeader(h) === rk);
    const rMatch = rightByNorm.get(rk);
    if (!lMatch || !rMatch) {
      throw Object.assign(new Error(`Key column "${requestedKey}" must exist in both CSVs (left: [${leftHeaders.join(', ')}], right: [${rightHeaders.join(', ')}])`), { status: 400 });
    }
    return { leftKey: lMatch, rightKey: rMatch };
  }
  const shared = leftHeaders.filter(h => rightByNorm.has(normHeader(h))).map(h => ({ leftKey: h, rightKey: rightByNorm.get(normHeader(h)) }));
  if (!shared.length) return null;
  const preferred = shared.find(p => /^(id|asset_id|serial|serial_number|hostname|tool|sku|email|account|user|ticket_id|key)$/i.test(normHeader(p.leftKey)));
  return preferred || shared[0];
}

function parseMoneyCents(val) {
  const cleaned = String(val ?? '').replace(/[$,\s]/g, '');
  if (!/^-?\d+(\.\d{1,2})?$/.test(cleaned)) return null;
  return Math.round(Number(cleaned) * 100);
}

function fmtUsd(cents) {
  const neg = cents < 0 ? '-' : '';
  const abs = Math.abs(cents);
  return `${neg}$${(abs / 100).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
}

function detectCostColumn(headers) {
  for (const h of headers) {
    const n = normHeader(h);
    if (/^(monthly_cost|cost_per_month|monthly_usd|price_monthly|unit_monthly_cost)$/.test(n)) {
      return { header: h, period: 'monthly' };
    }
    if (/^(annual_cost|cost_per_year|annual_usd|price_annual)$/.test(n)) {
      return { header: h, period: 'annual' };
    }
    if (/^(unit_cost|cost_usd|price|cost)$/.test(n)) {
      return { header: h, period: 'unit' };
    }
  }
  return null;
}

export function reconcileCsvPair(leftFile, rightFile, options = {}) {
  const summary = summarizeCsvFiles([leftFile, rightFile]);
  const left = parseCsv(leftFile.text);
  const right = parseCsv(rightFile.text);
  const keyPair = pickKeyColumn(left.headers, right.headers, options.keyColumn);

  const result = {
    left: { name: leftFile.name, rel: leftFile.rel || leftFile.name, rows: left.records.length, headers: left.headers, hash: summary.tables[0].hash },
    right: { name: rightFile.name, rel: rightFile.rel || rightFile.name, rows: right.records.length, headers: right.headers, hash: summary.tables[1].hash },
    keyColumn: keyPair ? { left: keyPair.leftKey, right: keyPair.rightKey } : null,
    numericSummary: summary,
    exactMatches: 0,
    onlyInLeft: [],
    onlyInRight: [],
    fieldMismatches: [],
    duplicateKeys: { left: [], right: [] },
    costImpact: null,
    computedBy: 'plain-code (0 AI calls)'
  };

  if (!keyPair) {
    result.markdown = formatReconcileMarkdown(result);
    return result;
  }

  const indexRows = (records, keyCol, dupList) => {
    const map = new Map();
    for (const r of records) {
      const k = String(r[keyCol] ?? '').trim();
      if (!k) continue;
      if (map.has(k)) {
        dupList.push({ key: k, rows: [map.get(k).__row, r.__row], duplicateRow: r });
      } else {
        map.set(k, r);
      }
    }
    return map;
  };

  const leftMap = indexRows(left.records, keyPair.leftKey, result.duplicateKeys.left);
  const rightMap = indexRows(right.records, keyPair.rightKey, result.duplicateKeys.right);

  const rightNormMap = new Map(right.headers.map(h => [normHeader(h), h]));
  const sharedCompareCols = left.headers
    .filter(h => normHeader(h) !== normHeader(keyPair.leftKey) && rightNormMap.has(normHeader(h)))
    .map(h => ({ leftCol: h, rightCol: rightNormMap.get(normHeader(h)) }));

  const compareNumericAware = (a, b) => {
    const sa = String(a ?? '').trim();
    const sb = String(b ?? '').trim();
    if (sa === sb) return true;
    const na = sa.replace(/[$,\s]/g, '');
    const nb = sb.replace(/[$,\s]/g, '');
    if (/^-?\d+(\.\d+)?$/.test(na) && /^-?\d+(\.\d+)?$/.test(nb)) return Number(na) === Number(nb);
    return false;
  };

  const rightCost = detectCostColumn(right.headers);
  const leftCost = detectCostColumn(left.headers);
  const costSpec = rightCost ? { side: 'right', ...rightCost } : (leftCost ? { side: 'left', ...leftCost } : null);
  let onlyInCostCents = 0;
  let mismatchCostCents = 0;
  let dupCostCents = 0;
  let flaggedCostItems = 0;

  for (const [key, lRow] of leftMap.entries()) {
    if (!rightMap.has(key)) {
      const entry = { key, row: lRow.__row, citation: `[row ${lRow.__row} · ${leftFile.name}]` };
      if (costSpec && costSpec.side === 'left') {
        const c = parseMoneyCents(lRow[costSpec.header]);
        if (c !== null) { onlyInCostCents += c; flaggedCostItems++; entry.costCents = c; }
      }
      result.onlyInLeft.push(entry);
      continue;
    }
    const rRow = rightMap.get(key);
    const diffs = [];
    for (const c of sharedCompareCols) {
      if (!compareNumericAware(lRow[c.leftCol], rRow[c.rightCol])) {
        diffs.push({ column: c.leftCol, leftValue: lRow[c.leftCol], rightValue: rRow[c.rightCol] });
      }
    }
    if (diffs.length) {
      const mEntry = {
        key,
        leftRow: lRow.__row,
        rightRow: rRow.__row,
        citations: [`[row ${lRow.__row} · ${leftFile.name}]`, `[row ${rRow.__row} · ${rightFile.name}]`],
        diffs
      };
      if (costSpec) {
        const rowSrc = costSpec.side === 'right' ? rRow : lRow;
        const c = parseMoneyCents(rowSrc[costSpec.header]);
        if (c !== null) { mismatchCostCents += c; flaggedCostItems++; mEntry.costCents = c; }
      }
      result.fieldMismatches.push(mEntry);
    } else {
      result.exactMatches++;
    }
  }

  for (const [key, rRow] of rightMap.entries()) {
    if (!leftMap.has(key)) {
      const entry = { key, row: rRow.__row, citation: `[row ${rRow.__row} · ${rightFile.name}]` };
      if (costSpec && costSpec.side === 'right') {
        const c = parseMoneyCents(rRow[costSpec.header]);
        if (c !== null) { onlyInCostCents += c; flaggedCostItems++; entry.costCents = c; }
      }
      result.onlyInRight.push(entry);
    }
  }

  if (costSpec) {
    const dupSource = costSpec.side === 'right' ? result.duplicateKeys.right : result.duplicateKeys.left;
    for (const d of dupSource) {
      const c = parseMoneyCents(d.duplicateRow[costSpec.header]);
      if (c !== null) { dupCostCents += c; flaggedCostItems++; }
    }
  }
  // Strip raw row object from duplicateKeys output
  result.duplicateKeys.left = result.duplicateKeys.left.map(({ key, rows }) => ({ key, rows }));
  result.duplicateKeys.right = result.duplicateKeys.right.map(({ key, rows }) => ({ key, rows }));

  if (costSpec && flaggedCostItems > 0) {
    const totalPeriodCents = onlyInCostCents + mismatchCostCents + dupCostCents;
    const annualCents = costSpec.period === 'monthly' ? totalPeriodCents * 12
      : costSpec.period === 'annual' ? totalPeriodCents : null;
    result.costImpact = {
      column: costSpec.header,
      side: costSpec.side,
      period: costSpec.period,
      flaggedItems: flaggedCostItems,
      onlyInSideCents: onlyInCostCents,
      mismatchCents: mismatchCostCents,
      duplicateCents: dupCostCents,
      totalPeriodCents,
      totalPeriodFormatted: fmtUsd(totalPeriodCents),
      annualizedCents: annualCents,
      annualizedFormatted: annualCents !== null ? fmtUsd(annualCents) : null,
      basis: 'plain-code integer cents (0 AI calls)'
    };
  }

  result.markdown = formatReconcileMarkdown(result);
  return result;
}

function mdCell(v) {
  return String(v ?? '').replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
}

function formatReconcileMarkdown(r) {
  const lines = [
    `### Plain-Code Reconciliation (${r.computedBy})`,
    `- **Left:** \`${r.left.name}\` (${r.left.rows} rows, \`${r.left.hash.slice(0, 19)}…\`)`,
    `- **Right:** \`${r.right.name}\` (${r.right.rows} rows, \`${r.right.hash.slice(0, 19)}…\`)`
  ];
  if (r.keyColumn) {
    lines.push(`- **Join key:** \`${r.keyColumn.left}\` · **Exact matches:** ${r.exactMatches} · **Field mismatches:** ${r.fieldMismatches.length} · **Only in left:** ${r.onlyInLeft.length} · **Only in right:** ${r.onlyInRight.length}`);
  }
  if (r.costImpact) {
    const ci = r.costImpact;
    const perLabel = ci.period === 'monthly' ? '/mo' : ci.period === 'annual' ? '/yr' : '';
    const annText = ci.annualizedFormatted ? ` (**${ci.annualizedFormatted}/yr annualized**)` : '';
    lines.push('', '#### Flagged Cost Impact (Plain Code — Integer Cents)');
    lines.push(`- **${ci.flaggedItems} flagged item(s)** using \`${ci.column}\`: **${ci.totalPeriodFormatted}${perLabel}**${annText}`);
    if (ci.onlyInSideCents) lines.push(`  - Unmatched rows: ${fmtUsd(ci.onlyInSideCents)}${perLabel}`);
    if (ci.mismatchCents) lines.push(`  - Field/status mismatches: ${fmtUsd(ci.mismatchCents)}${perLabel}`);
    if (ci.duplicateCents) lines.push(`  - Duplicate key rows: ${fmtUsd(ci.duplicateCents)}${perLabel}`);
  }
  if (r.numericSummary.findings.length) {
    lines.push('', '#### Numeric Totals Variance');
    for (const f of r.numericSummary.findings) lines.push(`- ${f.summary}`);
  }
  if (r.duplicateKeys.left.length || r.duplicateKeys.right.length) {
    lines.push('', '#### Duplicate Key Warnings');
    for (const d of r.duplicateKeys.left) lines.push(`- \`${r.left.name}\` duplicate key \`${d.key}\` at rows ${d.rows.join(', ')}`);
    for (const d of r.duplicateKeys.right) lines.push(`- \`${r.right.name}\` duplicate key \`${d.key}\` at rows ${d.rows.join(', ')}`);
  }
  if (r.fieldMismatches.length || r.onlyInLeft.length || r.onlyInRight.length) {
    lines.push('', '| Key | Status | Details | Citation |', '|---|---|---|---|');
    for (const m of r.fieldMismatches.slice(0, 40)) {
      const detail = m.diffs.map(d => `${d.column}: "${d.leftValue}" vs "${d.rightValue}"`).join('; ');
      lines.push(`| ${mdCell(m.key)} | Mismatch | ${mdCell(detail)} | ${mdCell(m.citations.join(' '))} |`);
    }
    for (const x of r.onlyInLeft.slice(0, 25)) {
      lines.push(`| ${mdCell(x.key)} | Missing in ${mdCell(r.right.name)} | Present only in ${mdCell(r.left.name)} | ${mdCell(x.citation)} |`);
    }
    for (const x of r.onlyInRight.slice(0, 25)) {
      lines.push(`| ${mdCell(x.key)} | Missing in ${mdCell(r.left.name)} | Present only in ${mdCell(r.right.name)} | ${mdCell(x.citation)} |`);
    }
  } else if (!r.numericSummary.findings.length) {
    lines.push('', 'No discrepancies detected.');
  }
  return lines.join('\n');
}

/* ===================== Split Storage: Shared GROVE_DATA_DIR + Machine-Local Secrets ===================== */
export function createGroveStore(dataDir, localDir) {
  fs.mkdirSync(dataDir, { recursive: true, mode: 0o700 });
  fs.mkdirSync(path.join(dataDir, 'tenders'), { recursive: true, mode: 0o700 });
  fs.mkdirSync(path.join(dataDir, 'seeds'), { recursive: true, mode: 0o700 });
  fs.mkdirSync(path.join(dataDir, 'sources'), { recursive: true, mode: 0o700 });
  fs.mkdirSync(path.join(dataDir, 'proposals'), { recursive: true, mode: 0o700 });
  fs.mkdirSync(localDir, { recursive: true, mode: 0o700 });

  function readJson(filePath, fallback) {
    try { return JSON.parse(fs.readFileSync(filePath, 'utf8')); }
    catch { return structuredClone(fallback); }
  }
  function writeJsonAtomic(filePath, val, mode = 0o600) {
    fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o700 });
    const tmp = `${filePath}.${crypto.randomBytes(4).toString('hex')}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(val, null, 2) + '\n', { mode });
    fs.renameSync(tmp, filePath);
  }

  // Machine-local private Ed25519 key (NEVER stored in shared GROVE_DATA_DIR)
  function ensureDeviceKey() {
    const p = path.join(localDir, 'device-key.json');
    const existing = readJson(p, null);
    if (existing && existing.pubB64u && existing.privPem && existing.tenderId) return existing;
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
    const spki = publicKey.export({ type: 'spki', format: 'der' });
    const rawPub = spki.subarray(spki.length - 32);
    const pubB64u = b64u(rawPub);
    const keyObj = {
      tenderId: 'founder-' + sha256(rawPub).toString('hex').slice(0, 8),
      pubB64u,
      pubPem: publicKey.export({ type: 'spki', format: 'pem' }),
      privPem: privateKey.export({ type: 'pkcs8', format: 'pem' }),
      created: nowISO()
    };
    writeJsonAtomic(p, keyObj, 0o600);
    return keyObj;
  }

  // Machine-local compute config & API keys (NEVER stored in shared GROVE_DATA_DIR)
  function getLocalConfig() {
    const p = path.join(localDir, 'compute.json');
    const cfg = readJson(p, {
      enabledAddons: [],
      selectedModel: { provider: 'offline', model: 'offline' },
      ollamaUrl: 'http://127.0.0.1:11434',
      lmStudioUrl: 'http://127.0.0.1:1234',
      keys: { anthropic: '', openai: '', gemini: '', openrouter: '' }
    });
    if (!cfg.keys) cfg.keys = { anthropic: '', openai: '', gemini: '', openrouter: '' };
    if (!Array.isArray(cfg.enabledAddons)) cfg.enabledAddons = [];
    return cfg;
  }
  const saveLocalConfig = cfg => writeJsonAtomic(path.join(localDir, 'compute.json'), cfg, 0o600);

  function effectiveKey(cfg, name) {
    const envMap = {
      anthropic: process.env.ANTHROPIC_API_KEY,
      openai: process.env.OPENAI_API_KEY,
      gemini: process.env.GEMINI_API_KEY,
      openrouter: process.env.OPENROUTER_API_KEY
    };
    return (cfg.keys && cfg.keys[name]) || envMap[name] || '';
  }
  function maskKey(k) {
    if (!k) return '';
    return k.length <= 8 ? '••••' : k.slice(0, 4) + '…' + k.slice(-4);
  }

  // Shared Grove metadata & Tenders
  function ensureGrove(localKey) {
    const gPath = path.join(dataDir, 'grove.json');
    let grove = readJson(gPath, null);
    if (!grove) {
      grove = {
        id: 'grove-' + crypto.randomBytes(4).toString('hex'),
        name: 'My Grove',
        ring: 1,
        epoch: 'e0',
        founderTenderId: localKey.tenderId,
        createdAt: nowISO()
      };
      writeJsonAtomic(gPath, grove, 0o644);
    }
    const founderProf = path.join(dataDir, 'tenders', localKey.tenderId, 'profile.json');
    if (!fs.existsSync(founderProf)) {
      writeJsonAtomic(founderProf, {
        id: localKey.tenderId,
        name: 'Founding Tender (This Device)',
        role: 'founder',
        pubKey: 'ed25519:' + localKey.pubB64u,
        allowedSources: ['*'],
        enrolledAt: nowISO()
      }, 0o644);
      fs.mkdirSync(path.join(dataDir, 'tenders', localKey.tenderId, 'packets'), { recursive: true });
    }
    return grove;
  }

  const getGrove = () => readJson(path.join(dataDir, 'grove.json'), { id: 'local-grove', name: 'My Grove', ring: 1, epoch: 'e0' });
  const saveGrove = g => writeJsonAtomic(path.join(dataDir, 'grove.json'), g, 0o644);

  function listTenders() {
    const dir = path.join(dataDir, 'tenders');
    let entries = [];
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return []; }
    const out = [];
    for (const e of entries) {
      if (!e.isDirectory()) continue;
      const prof = readJson(path.join(dir, e.name, 'profile.json'), null);
      if (prof && prof.id) out.push(prof);
    }
    return out.sort((a, b) => (a.enrolledAt || '').localeCompare(b.enrolledAt || ''));
  }

  function enrollTender({ id, name, role, pubKey, allowedSources }) {
    const cleanId = safeSlug(id || name);
    const cleanRole = VALID_ROLES.has(role) ? role : 'tender';
    const cleanPub = String(pubKey || '').trim();
    if (cleanPub && !/^ed25519:[A-Za-z0-9_-]{43}$/.test(cleanPub)) {
      throw Object.assign(new Error('pubKey must match ed25519:<43-char base64url>'), { status: 400 });
    }
    const profile = {
      id: cleanId,
      name: String(name || cleanId).trim().slice(0, 80),
      role: cleanRole,
      pubKey: cleanPub || null,
      allowedSources: Array.isArray(allowedSources) && allowedSources.length ? allowedSources.map(String) : ['*'],
      enrolledAt: nowISO()
    };
    const tDir = path.join(dataDir, 'tenders', cleanId);
    fs.mkdirSync(path.join(tDir, 'packets'), { recursive: true });
    writeJsonAtomic(path.join(tDir, 'profile.json'), profile, 0o644);
    return profile;
  }

  // Immutable per-Tender packet log
  function listTenderPackets(tenderId) {
    const pDir = path.join(dataDir, 'tenders', tenderId, 'packets');
    let files = [];
    try { files = fs.readdirSync(pDir).filter(f => /^seq-\d+\.json$/.test(f)).sort(); } catch { return []; }
    return files.map(f => ({ file: f, record: readJson(path.join(pDir, f), null) })).filter(x => x.record && x.record.packet);
  }

  function writeTenderPacket(tenderId, seq, record) {
    const fname = `seq-${String(seq).padStart(6, '0')}.json`;
    const pPath = path.join(dataDir, 'tenders', tenderId, 'packets', fname);
    if (fs.existsSync(pPath)) throw new Error(`Immutable packet already exists: ${fname}`);
    writeJsonAtomic(pPath, record, 0o644);
    return fname;
  }

  // Staged decision proposals (LLM may stage, ONLY human may approve & sign)
  function listProposals() {
    const pDir = path.join(dataDir, 'proposals');
    let files = [];
    try { files = fs.readdirSync(pDir).filter(f => f.endsWith('.json')); } catch { return []; }
    return files.map(f => readJson(path.join(pDir, f), null))
      .filter(p => p && p.id)
      .sort((a, b) => (b.createdAt || '').localeCompare(a.createdAt || ''))
      .slice(0, 100);
  }
  function getProposal(id) {
    if (!/^[a-zA-Z0-9_-]{3,64}$/.test(String(id || ''))) return null;
    return readJson(path.join(dataDir, 'proposals', `${id}.json`), null);
  }
  function saveProposal(prop) {
    writeJsonAtomic(path.join(dataDir, 'proposals', `${prop.id}.json`), prop, 0o644);
    return prop;
  }

  // Per-seed JSON files (SMB-safe: separate file per seed)
  function listSeeds() {
    const sDir = path.join(dataDir, 'seeds');
    let files = [];
    try { files = fs.readdirSync(sDir).filter(f => f.endsWith('.json')); } catch { return []; }
    return files.map(f => readJson(path.join(sDir, f), null))
      .filter(s => s && s.id)
      .sort((a, b) => (b.updatedAt || b.created || '').localeCompare(a.updatedAt || a.created || ''))
      .slice(0, 200);
  }
  function getSeed(seedId) {
    if (!/^[a-zA-Z0-9_-]{3,64}$/.test(seedId)) return null;
    return readJson(path.join(dataDir, 'seeds', `${seedId}.json`), null);
  }
  function saveSeed(seed) {
    seed.updatedAt = nowISO();
    writeJsonAtomic(path.join(dataDir, 'seeds', `${seed.id}.json`), seed, 0o644);
  }

  // Shared read-only source connectors
  function getConnectors() {
    return readJson(path.join(dataDir, 'sources', 'connectors.json'), []);
  }
  const saveConnectors = list => writeJsonAtomic(path.join(dataDir, 'sources', 'connectors.json'), list, 0o644);

  return {
    dataDir, localDir, ensureDeviceKey, getLocalConfig, saveLocalConfig, effectiveKey, maskKey,
    ensureGrove, getGrove, saveGrove, listTenders, enrollTender, listTenderPackets, writeTenderPacket,
    listProposals, getProposal, saveProposal,
    listSeeds, getSeed, saveSeed, getConnectors, saveConnectors
  };
}

/* ===================== RFC-0001 Signing & Cross-Tender Verification ===================== */
export function stageDecisionProposal(store, { question, options, recommended, citations }) {
  const cleanQ = String(question || '').trim();
  if (!cleanQ) throw Object.assign(new Error('question is required'), { status: 400 });
  const opts = {
    a: String((options && options.a) || '').trim(),
    b: String((options && options.b) || '').trim(),
    c: String((options && options.c) || '').trim()
  };
  if (!opts.a && !opts.b && !opts.c) {
    throw Object.assign(new Error('At least one option (a, b, or c) is required'), { status: 400 });
  }
  const lint = secretLint([cleanQ, opts.a, opts.b, opts.c].join('\n'));
  const prop = {
    id: 'prop-' + Date.now().toString(36) + '-' + crypto.randomBytes(3).toString('hex'),
    status: 'pending_human_approval',
    question: cleanQ.slice(0, 400),
    options: opts,
    recommended: ['a', 'b', 'c'].includes(recommended) ? recommended : null,
    citations: Array.isArray(citations) ? citations.map(c => String(c).slice(0, 120)).slice(0, 20) : [],
    secretLint: lint,
    signedPacketId: null,
    createdAt: nowISO()
  };
  store.saveProposal(prop);
  return prop;
}

export function approveAndSignProposal(store, localKey, { proposalId, chosen, rationale, withholdRationale = true }) {
  const prop = store.getProposal(proposalId);
  if (!prop) throw Object.assign(new Error(`Proposal not found: ${proposalId}`), { status: 404 });
  if (prop.status === 'signed') throw Object.assign(new Error(`Proposal already signed as ${prop.signedPacketId}`), { status: 409 });
  if (!['a', 'b', 'c'].includes(chosen)) throw Object.assign(new Error('chosen must be a, b, or c'), { status: 400 });

  const record = signGroveDecision(store, localKey, {
    question: prop.question,
    options: prop.options,
    chosen,
    rationale,
    withholdRationale
  });
  prop.status = 'signed';
  prop.chosen = chosen;
  prop.signedPacketId = record.packet.id;
  prop.signedByTenderId = localKey.tenderId;
  prop.signedAt = record.packet.issued_at;
  store.saveProposal(prop);
  return { proposal: prop, record };
}

export function signGroveDecision(store, localKey, { question, options, chosen, rationale, withholdRationale }) {
  const grove = store.getGrove();
  const existing = store.listTenderPackets(localKey.tenderId);
  const last = existing.length ? existing[existing.length - 1].record.packet : null;
  const seq = last ? (last.chain.seq + 1) : 0;
  const prev = last ? last.id : null;
  const ts = nowISO();

  const body = { question: String(question).trim(), chosen: String(chosen), decided_at: ts };
  if (options && typeof options === 'object') {
    body.options = { a: String(options.a || ''), b: String(options.b || ''), c: String(options.c || '') };
  }

  const disclosures = {};
  if (rationale && String(rationale).trim()) {
    if (withholdRationale !== false) {
      const salt = b64u(crypto.randomBytes(16));
      const enc = b64u(Buffer.from(jcs([salt, 'rationale', String(rationale).trim()]), 'utf8'));
      const digest = b64u(sha256(Buffer.from(enc, 'utf8')));
      const decoys = [0, 1, 2].map(() => b64u(sha256(crypto.randomBytes(32))));
      body._sd = [digest, ...decoys].sort();
      disclosures.rationale = enc;
    } else {
      body.rationale = String(rationale).trim();
    }
  }

  const unsigned = {
    gp: 'grove-packet.v1',
    kind: 'decision',
    issuer: { key: 'ed25519:' + localKey.pubB64u },
    audience: { grove: grove.id, ring: grove.ring ?? 1, epoch: grove.epoch || 'e0' },
    issued_at: ts,
    chain: { seq, prev },
    body,
    provenance: {
      authored_by: 'human',
      gate: { outcome: 'approve', consent: 'per_item' },
      ai_assist: { mode: 'none', role: 'none' }
    },
    ...(body._sd ? { sd: { alg: 'sha-256' } } : {})
  };

  const idDigest = sha256(Buffer.from(jcs(unsigned), 'utf8'));
  const id = 'gp1:sha256:' + idDigest.toString('hex');
  const sigInput = Buffer.concat([Buffer.from('grove-packet.v1/sig\n', 'utf8'), idDigest]);
  const privKey = crypto.createPrivateKey(localKey.privPem);
  const pubKey = crypto.createPublicKey(localKey.pubPem);
  const sigBytes = crypto.sign(null, sigInput, privKey);
  if (!crypto.verify(null, sigInput, pubKey, sigBytes)) throw new Error('Ed25519 self-verification failed');

  const packet = { ...unsigned, id, sig: { alg: 'Ed25519', value: b64u(sigBytes) } };
  // Never store private disclosures in the shared packet directory — keep disclosures machine-local!
  const sharedRecord = { packet, tenderId: localKey.tenderId };
  store.writeTenderPacket(localKey.tenderId, seq, sharedRecord);
  if (Object.keys(disclosures).length) {
    const locDiscPath = path.join(store.localDir, 'disclosures.json');
    let all = {};
    try { all = JSON.parse(fs.readFileSync(locDiscPath, 'utf8')); } catch { all = {}; }
    all[id] = disclosures;
    fs.writeFileSync(locDiscPath, JSON.stringify(all, null, 2) + '\n', { mode: 0o600 });
  }
  return sharedRecord;
}

export function verifySinglePacket(packet, enrolledPubKey) {
  if (!packet || packet.gp !== 'grove-packet.v1') return { ok: false, code: 'E_SCHEMA' };
  if (!enrolledPubKey || !packet.issuer || packet.issuer.key !== enrolledPubKey) {
    return { ok: false, code: 'E_KEY_UNENROLLED' };
  }
  const unsigned = { ...packet };
  delete unsigned.id;
  delete unsigned.sig;
  const idDigest = sha256(Buffer.from(jcs(unsigned), 'utf8'));
  const expectedId = 'gp1:sha256:' + idDigest.toString('hex');
  if (packet.id !== expectedId) return { ok: false, code: 'E_ID' };
  if (!packet.sig || packet.sig.alg !== 'Ed25519' || typeof packet.sig.value !== 'string') {
    return { ok: false, code: 'E_SIG_ALG' };
  }
  try {
    const rawPub = Buffer.from(enrolledPubKey.slice('ed25519:'.length), 'base64url');
    const pubKey = crypto.createPublicKey({ key: Buffer.concat([ED25519_SPKI_PREFIX, rawPub]), format: 'der', type: 'spki' });
    const sigInput = Buffer.concat([Buffer.from('grove-packet.v1/sig\n', 'utf8'), idDigest]);
    const sigBytes = Buffer.from(packet.sig.value, 'base64url');
    if (sigBytes.length !== 64) return { ok: false, code: 'E_SIG' };
    return crypto.verify(null, sigInput, pubKey, sigBytes) ? { ok: true, code: 'OK' } : { ok: false, code: 'E_SIG' };
  } catch {
    return { ok: false, code: 'E_SIG' };
  }
}

export function verifyAllTeamPackets(store) {
  const tenders = store.listTenders();
  const results = [];
  let validCount = 0, badCount = 0;

  for (const t of tenders) {
    const pkts = store.listTenderPackets(t.id);
    let expectedSeq = 0;
    let expectedPrev = null;
    for (const item of pkts) {
      const p = item.record.packet;
      const v = verifySinglePacket(p, t.pubKey);
      let ok = v.ok, code = v.code;
      if (ok && (!p.chain || p.chain.seq !== expectedSeq || p.chain.prev !== expectedPrev)) {
        ok = false; code = 'E_CHAIN';
      }
      if (ok) { validCount++; expectedSeq++; expectedPrev = p.id; }
      else { badCount++; }
      results.push({
        tenderId: t.id,
        tenderName: t.name,
        role: t.role,
        file: item.file,
        id: p.id,
        seq: p.chain ? p.chain.seq : null,
        question: p.body ? p.body.question : '',
        chosen: p.body ? p.body.chosen : '',
        issued_at: p.issued_at || '',
        ok,
        code
      });
    }
  }
  return { ok: badCount === 0, total: results.length, valid: validCount, invalid: badCount, packets: results };
}

/* ===================== Read-Only Shared Sources (Realpath Jail + Per-Tender Access) ===================== */
export function allowedConnectorsForTender(store, tenderId) {
  const tenders = store.listTenders();
  const me = tenders.find(t => t.id === tenderId);
  const all = store.getConnectors();
  if (!me || !Array.isArray(me.allowedSources)) return [];
  if (me.allowedSources.includes('*')) return all;
  return all.filter(c => me.allowedSources.includes(c.id));
}

export function listAllowedFiles(connectors, query = '') {
  const results = [];
  const q = query.trim().toLowerCase();
  const maxFiles = 80;

  function walk(conn, rootReal, dir, depth) {
    if (depth > 3 || results.length >= maxFiles) return;
    let entries;
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const ent of entries) {
      if (results.length >= maxFiles) break;
      if (ent.name.startsWith('.') || SKIP_DIRS.has(ent.name)) continue;
      const full = path.join(dir, ent.name);
      if (ent.isDirectory()) { walk(conn, rootReal, full, depth + 1); continue; }
      if (!ent.isFile()) continue;
      const ext = path.extname(ent.name).toLowerCase();
      if (!TEXT_EXTS.has(ext) && !IMG_EXTS.has(ext) && ext !== '.docx') continue;
      const rel = path.relative(rootReal, full);
      if (q && !rel.toLowerCase().includes(q) && !ent.name.toLowerCase().includes(q)) continue;
      let st;
      try { st = fs.statSync(full); } catch { continue; }
      results.push({ sourceId: conn.id, sourceLabel: conn.label, root: rootReal, rel, name: ent.name, ext, size: st.size, mtime: st.mtime.toISOString() });
    }
  }

  for (const conn of connectors) {
    try {
      const rootReal = fs.realpathSync(conn.path);
      if (fs.statSync(rootReal).isDirectory()) walk(conn, rootReal, rootReal, 0);
    } catch { /* skip missing path */ }
  }
  return results;
}

export function readAllowedFile(connectors, sourceId, relPath) {
  const conn = connectors.find(c => c.id === sourceId);
  if (!conn) throw Object.assign(new Error('Source not granted to this Tender'), { status: 403 });
  const rootReal = fs.realpathSync(conn.path);
  const resolved = path.resolve(rootReal, relPath);
  let realTarget;
  try { realTarget = fs.realpathSync(resolved); }
  catch { throw Object.assign(new Error('File not found'), { status: 404 }); }
  const prefix = rootReal.endsWith(path.sep) ? rootReal : rootReal + path.sep;
  if (realTarget !== rootReal && !realTarget.startsWith(prefix)) {
    throw Object.assign(new Error('Path traversal blocked'), { status: 403 });
  }
  const st = fs.statSync(realTarget);
  if (!st.isFile()) throw Object.assign(new Error('Not a regular file'), { status: 400 });
  if (st.size > 5 * 1024 * 1024) throw Object.assign(new Error('File exceeds 5 MB read cap'), { status: 413 });
  const ext = path.extname(realTarget).toLowerCase();
  const raw = fs.readFileSync(realTarget);
  const hash = 'sha256:' + sha256(raw).toString('hex');

  if (IMG_EXTS.has(ext)) {
    const mime = ext === '.png' ? 'image/png' : ext === '.webp' ? 'image/webp' : 'image/jpeg';
    return { sourceId: conn.id, name: path.basename(realTarget), rel: path.relative(rootReal, realTarget), kind: 'image', hash, size: st.size, dataUrl: `data:${mime};base64,${raw.toString('base64')}` };
  }
  if (ext === '.docx') {
    return { sourceId: conn.id, name: path.basename(realTarget), rel: path.relative(rootReal, realTarget), kind: 'docx', hash, size: st.size, text: extractDocxText(raw).slice(0, 24000) };
  }
  if (TEXT_EXTS.has(ext)) {
    return { sourceId: conn.id, name: path.basename(realTarget), rel: path.relative(rootReal, realTarget), kind: 'text', hash, size: st.size, text: raw.toString('utf8').slice(0, 24000) };
  }
  throw Object.assign(new Error('Unsupported file type'), { status: 415 });
}

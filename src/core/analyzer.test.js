import test from 'node:test';
import assert from 'node:assert/strict';
import { detectFileType, escapeHtml, formatBytes } from './analyzer.js';

const bytes = (...values) => new Uint8Array(values);

test('detects executable and document formats from file signatures', () => {
  assert.equal(detectFileType('renamed.bin', bytes(0x4d, 0x5a)).id, 'pe');
  assert.equal(detectFileType('renamed.bin', bytes(0x7f, 0x45, 0x4c, 0x46)).id, 'elf');
  assert.equal(detectFileType('renamed.bin', bytes(0x25, 0x50, 0x44, 0x46)).id, 'pdf');
  assert.equal(detectFileType('renamed.bin', bytes(0x50, 0x4b, 0x03, 0x04)).id, 'zip');
});

test('does not trust an APK extension when its signature is absent', () => {
  const detected = detectFileType('sample.apk', bytes(0x00, 0x01, 0x02));
  assert.equal(detected.id, 'apk-unknown');
  assert.equal(detected.family, 'android');
});

test('recognizes additional archive signatures', () => {
  assert.equal(detectFileType('archive.rar', bytes(0x52, 0x61, 0x72, 0x21, 0x1a, 0x07)).id, 'rar');
  assert.equal(detectFileType('archive.7z', bytes(0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c)).id, '7z');
  assert.equal(detectFileType('archive.gz', bytes(0x1f, 0x8b)).id, 'gzip');
});

test('formats byte counts without producing invalid values', () => {
  assert.equal(formatBytes(0), '0 Б');
  assert.equal(formatBytes(1024), '1.0 КБ');
  assert.equal(formatBytes(1024 * 1024), '1.00 МБ');
  assert.equal(formatBytes(-1), '—');
  assert.equal(formatBytes(Number.NaN), '—');
});

test('escapes untrusted file-derived text for HTML output', () => {
  assert.equal(escapeHtml(`<script>alert("x")</script> & 'test'`), '&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt; &amp; &#39;test&#39;');
});


import { analyzeFile } from './analyzer.js';

const encoder = new TextEncoder();
const u16 = (view, offset, value) => view.setUint16(offset, value, true);
const u32 = (view, offset, value) => view.setUint32(offset, value, true);

function makeStoredZip(entries) {
  const localParts = [];
  const centralParts = [];
  let localOffset = 0;
  for (const [name, value] of Object.entries(entries)) {
    const nameBytes = encoder.encode(name);
    const data = typeof value === 'string' ? encoder.encode(value) : new Uint8Array(value);
    const local = new Uint8Array(30 + nameBytes.length + data.length);
    const lv = new DataView(local.buffer);
    u32(lv, 0, 0x04034b50);
    u16(lv, 4, 20);
    u32(lv, 18, data.length);
    u32(lv, 22, data.length);
    u16(lv, 26, nameBytes.length);
    local.set(nameBytes, 30);
    local.set(data, 30 + nameBytes.length);
    localParts.push(local);

    const central = new Uint8Array(46 + nameBytes.length);
    const cv = new DataView(central.buffer);
    u32(cv, 0, 0x02014b50);
    u16(cv, 4, 20);
    u16(cv, 6, 20);
    u32(cv, 20, data.length);
    u32(cv, 24, data.length);
    u16(cv, 28, nameBytes.length);
    u32(cv, 42, localOffset);
    central.set(nameBytes, 46);
    centralParts.push(central);
    localOffset += local.length;
  }
  const centralSize = centralParts.reduce((sum, part) => sum + part.length, 0);
  const end = new Uint8Array(22);
  const ev = new DataView(end.buffer);
  u32(ev, 0, 0x06054b50);
  u16(ev, 8, centralParts.length);
  u16(ev, 10, centralParts.length);
  u32(ev, 12, centralSize);
  u32(ev, 16, localOffset);
  return new Blob([...localParts, ...centralParts, end], { type: 'application/zip' });
}

test('scans files nested inside ZIP containers', async () => {
  const nested = makeStoredZip({
    'readme.txt': 'ordinary archive member',
    'payload.dat': 'powershell -EncodedCommand SQBFAFgA'
  });
  const outer = makeStoredZip({
    'bundle.zip': new Uint8Array(await nested.arrayBuffer()),
    'notes.txt': 'hello'
  });
  Object.defineProperty(outer, 'name', { value: 'outer.zip' });
  const report = await analyzeFile(outer);
  const detection = report.findings.find(item => item.id === 'encoded-powershell');
  assert.ok(detection, 'expected encoded PowerShell indicator inside nested ZIP');
  assert.equal(detection.source, 'bundle.zip!payload.dat');
});


test('keeps heuristic PowerShell indicators below high severity and aggregates repeats', async () => {
  const repeated = [
    'powershell.exe -EncodedCommand SQBFAFgA',
    'powershell.exe -EncodedCommand SQBFAFgA',
    'powershell.exe -EncodedCommand SQBFAFgA'
  ].join('\\n');
  const file = new Blob([repeated], { type: 'text/plain' });
  Object.defineProperty(file, 'name', { value: 'sample.txt' });
  const report = await analyzeFile(file);
  const hits = report.findings.filter(item => item.id === 'encoded-powershell');
  assert.equal(hits.length, 1, 'repeated matches should be grouped into one report row');
  assert.equal(hits[0].severity, 'medium', 'a heuristic string alone must not be red/high');
  assert.equal(hits[0].occurrences, 3, 'the report should retain the number of repeated matches');
  assert.notEqual(report.verdict, 'attention');
});

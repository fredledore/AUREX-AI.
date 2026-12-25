import test from 'node:test';
import assert from 'node:assert/strict';
import { analyzeFile, detectFileType, escapeHtml, formatBytes } from '../src/core/analyzer.js';

test('detects common file signatures instead of trusting the extension', () => {
  assert.equal(detectFileType('renamed.bin', new Uint8Array([0x25, 0x50, 0x44, 0x46])).id, 'pdf');
  assert.equal(detectFileType('picture.jpg', new Uint8Array([0x4d, 0x5a])).id, 'pe');
  assert.equal(detectFileType('package.apk', new Uint8Array([0x50, 0x4b, 0x03, 0x04])).id, 'zip');
});

test('keeps extension-only APK identification explicitly unconfirmed', () => {
  assert.equal(detectFileType('application.apk', new Uint8Array([0x00, 0x01, 0x02])).id, 'apk-unknown');
});

test('formats byte counts consistently', () => {
  assert.equal(formatBytes(0), '0 Б');
  assert.equal(formatBytes(1024), '1.0 КБ');
  assert.equal(formatBytes(1048576), '1.00 МБ');
});

test('escapes untrusted filenames and evidence before rendering HTML', () => {
  assert.equal(escapeHtml('<img src=x onerror=alert(1)>'), '&lt;img src=x onerror=alert(1)&gt;');
});

test('returns a concrete static indicator with a byte offset', async () => {
  const blob = new Blob(['header----VirtualAllocEx----tail']);
  Object.defineProperty(blob, 'name', { value: 'sample.bin' });
  const report = await analyzeFile(blob);
  assert.equal(report.sha256.length, 64);
  assert.equal(report.verdict, 'attention');
  assert.ok(report.findings.some(item => item.id === 'win-process-injection' && item.offset >= 0));
  assert.equal(report.analysisMode, 'local-static-v1');
});

function makeStoredZip(entryName, contentText) {
  const name = new TextEncoder().encode(entryName);
  const data = new TextEncoder().encode(contentText);
  const local = new Uint8Array(30 + name.length + data.length);
  const localView = new DataView(local.buffer);
  localView.setUint32(0, 0x04034b50, true);
  localView.setUint16(4, 20, true);
  localView.setUint16(26, name.length, true);
  localView.setUint32(18, data.length, true);
  localView.setUint32(22, data.length, true);
  local.set(name, 30);
  local.set(data, 30 + name.length);

  const central = new Uint8Array(46 + name.length);
  const centralView = new DataView(central.buffer);
  centralView.setUint32(0, 0x02014b50, true);
  centralView.setUint16(4, 20, true);
  centralView.setUint16(6, 20, true);
  centralView.setUint32(20, data.length, true);
  centralView.setUint32(24, data.length, true);
  centralView.setUint16(28, name.length, true);
  central.set(name, 46);

  const end = new Uint8Array(22);
  const endView = new DataView(end.buffer);
  endView.setUint32(0, 0x06054b50, true);
  endView.setUint16(8, 1, true);
  endView.setUint16(10, 1, true);
  endView.setUint32(12, central.length, true);
  endView.setUint32(16, local.length, true);

  const result = new Uint8Array(local.length + central.length + end.length);
  result.set(local, 0);
  result.set(central, local.length);
  result.set(end, local.length + central.length);
  return result;
}

test('flags ZIP path traversal with the exact archive entry name', async () => {
  const file = new Blob([makeStoredZip('../outside/payload.exe', 'MZ sample')]);
  Object.defineProperty(file, 'name', { value: 'sample.zip' });
  const report = await analyzeFile(file);
  const finding = report.findings.find(item => item.id === 'archive-path-traversal');
  assert.ok(finding);
  assert.equal(finding.source, '../outside/payload.exe');
  assert.equal(finding.severity, 'high');
});

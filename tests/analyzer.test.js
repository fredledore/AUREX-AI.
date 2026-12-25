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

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

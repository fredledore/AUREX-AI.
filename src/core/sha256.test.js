import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { Sha256, sha256File } from './sha256.js';

const referenceHash = value => createHash('sha256').update(value).digest('hex');

test('matches standard SHA-256 vectors', () => {
  assert.equal(new Sha256().update(new TextEncoder().encode('')).digest(), 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
  assert.equal(new Sha256().update(new TextEncoder().encode('abc')).digest(), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
});

test('handles data across multiple block boundaries and incremental updates', () => {
  const input = new Uint8Array(1024 * 1024 + 137);
  for (let i = 0; i < input.length; i += 1) input[i] = (i * 31 + 17) & 0xff;
  const hasher = new Sha256();
  hasher.update(input.subarray(0, 17));
  hasher.update(input.subarray(17, 65539));
  hasher.update(input.subarray(65539));
  assert.equal(hasher.digest(), referenceHash(input));
});

test('hashes a Blob/File in bounded chunks', async () => {
  const input = new Uint8Array(2 * 1024 * 1024 + 29);
  for (let i = 0; i < input.length; i += 1) input[i] = (i * 13) & 0xff;
  const blob = new Blob([input]);
  assert.equal(await sha256File(blob, 64 * 1024), referenceHash(input));
});

test('rejects updates after finalization', () => {
  const hasher = new Sha256();
  hasher.digest();
  assert.throws(() => hasher.update(new Uint8Array([1])), /finalized/);
});

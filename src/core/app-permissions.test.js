import test from 'node:test';
import assert from 'node:assert/strict';
import { analyzeAppPermissions } from './app-permissions.js';

test('ordinary camera and location permissions do not become high risk', () => {
  const result = analyzeAppPermissions([
    'android.permission.CAMERA',
    'android.permission.ACCESS_FINE_LOCATION'
  ]);
  assert.equal(result.riskLevel, 'low');
  assert.equal(result.highRiskPermissions.length, 0);
});

test('one sensitive permission requires review, not a malware verdict', () => {
  const result = analyzeAppPermissions(['android.permission.READ_SMS']);
  assert.equal(result.riskLevel, 'review');
  assert.equal(result.highRiskPermissions.length, 1);
});

test('multiple sensitive permissions are highlighted for manual review', () => {
  const result = analyzeAppPermissions([
    'android.permission.READ_SMS',
    'android.permission.SEND_SMS'
  ]);
  assert.equal(result.riskLevel, 'attention');
  assert.equal(result.permissionLabels[0], 'Чтение SMS');
});

test('duplicate and malformed permission values are safely normalized', () => {
  const result = analyzeAppPermissions([
    'android.permission.CAMERA',
    'android.permission.CAMERA',
    null,
    42
  ]);
  assert.equal(result.requestedPermissions.length, 1);
  assert.equal(result.riskLevel, 'low');
});

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { load, useMemoryStorage } from './load.mjs';

useMemoryStorage();
const { DEFAULT_SETTINGS, loadSettings, saveSettings } = load('src/settings/settings-store.ts');

test('starts with the defaults, also when the saved settings are damaged', () => {
  assert.deepEqual(loadSettings(), DEFAULT_SETTINGS);
  localStorage.setItem('shellx.settings', '{broken');
  assert.deepEqual(loadSettings(), DEFAULT_SETTINGS);
});

test('corrects invalid values', () => {
  localStorage.setItem('shellx.settings', JSON.stringify({
    sftpAutoOpen: 'yes', sftpDefaultPath: 'unsafe', keepaliveDefault: 1, keepaliveIntervalSeconds: -5,
    autoReconnectEnabled: null, autoReconnectIntervalSeconds: 9000, auditSessionsPerServer: 0, auditSessionIdleMinutes: 999, checkForUpdates: 'no'
  }));
  assert.deepEqual(loadSettings(), {
    ...DEFAULT_SETTINGS, keepaliveIntervalSeconds: 5, autoReconnectIntervalSeconds: 3600, auditSessionsPerServer: 1, auditSessionIdleMinutes: 240
  });
});

test('rounds before saving', () => {
  saveSettings({ ...DEFAULT_SETTINGS, keepaliveIntervalSeconds: 22.6 });
  assert.equal(JSON.parse(localStorage.getItem('shellx.settings')).keepaliveIntervalSeconds, 23);
});

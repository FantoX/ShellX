import assert from 'node:assert/strict';
import { test } from 'node:test';
import { load } from './load.mjs';

const { updateLabel, updateStatus } = load('src/updates/updates.ts');
const state = (found, rest) => ({ step: 'idle', percent: 0, error: '', ...rest, found: found && { current: '0.2.0', version: '0.2.1', installs: true, ready: false, ...found } });

test('shows no update button without a newer version', () => {
  for (const known of [undefined, { version: null }]) {
    for (const step of ['idle', 'checking']) assert.equal(updateLabel(state(known, { step })), '');
  }
  assert.equal(updateStatus(state({ version: null })), 'ShellX 0.2.0 is the newest version.');
  assert.match(updateStatus(state(undefined)), /has not looked/);
});

test('leads from the new version to the restart', () => {
  assert.equal(updateLabel(state({})), 'Update');
  assert.equal(updateLabel(state({ installs: false })), 'Download Update');
  assert.equal(updateLabel(state({}, { step: 'downloading', percent: 43 })), 'Downloading 43%');
  assert.equal(updateLabel(state({ ready: true })), 'Restart to Update');
  assert.match(updateStatus(state({})), /0\.2\.1 is available\. You have 0\.2\.0/);
});

test('keeps the button when something went wrong', () => {
  const failed = state({}, { error: 'No internet.' });
  assert.equal(updateLabel(failed), 'Update');
  assert.equal(updateStatus(failed), 'No internet.');
});

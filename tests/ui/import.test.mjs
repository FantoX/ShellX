import assert from 'node:assert/strict';
import { test } from 'node:test';
import { load } from './load.mjs';

const { addSources, importRequests, newSessionKeys, presentSessions, sessionAddress } = load('src/sessions/session-import.ts');

const session = (host, more = {}, rest = {}) => ({
  profile: { name: host, connectionType: 'ssh', host, port: 22, username: 'deploy', authType: 'password', groupName: 'g',
    environment: 'custom', keepAliveEnabled: null, keepAliveIntervalSeconds: 30, loggingEnabled: false, ...more },
  credentials: {}, known: false, note: '', ...rest
});
const sources = [
  { app: 'MobaXterm', place: 'a', skipped: [], sessions: [session('one'), session('one', { name: 'one again' }), session('two', {}, { known: true })] },
  { app: 'PuTTY', place: 'b', skipped: [], sessions: [session('ONE'), session('three', { keepAliveEnabled: true, keepAliveIntervalSeconds: 65 })] }
];

test('chooses what is new, and a server of two programs once', () => {
  assert.deepEqual(newSessionKeys(sources), ['MobaXterm|a|0', 'MobaXterm|a|1', 'PuTTY|b|1']);
  assert.deepEqual([...presentSessions(sources).values()], ['Already in ShellX', 'Same server as in MobaXterm']);
});

test('keeps the choices made before a file is added', () => {
  const file = (place, ...sessions) => ({ app: 'MobaXterm', place, skipped: [], sessions });
  const added = addSources(sources, new Set(['MobaXterm|a|2', 'PuTTY|b|0']), [file('c', session('three'), session('four'))]);
  assert.deepEqual(added.sources.map(({ place }) => place), ['a', 'b', 'c']);
  assert.deepEqual([...added.chosen], ['MobaXterm|a|2', 'PuTTY|b|0', 'MobaXterm|c|1']);
  // The same file again starts over, because its sessions may be others now.
  const again = addSources(added.sources, added.chosen, [file('a', session('five'))]);
  assert.deepEqual(again.sources.map(({ place }) => place), ['b', 'c', 'a']);
  assert.deepEqual([...again.chosen], ['PuTTY|b|0', 'MobaXterm|c|1', 'MobaXterm|a|0']);
});

test('uses the keepalive of the settings unless the program had its own', () => {
  const settings = { keepaliveDefault: false, keepaliveIntervalSeconds: 45 };
  const requests = importRequests(sources, new Set(['MobaXterm|a|0', 'PuTTY|b|1']), settings);
  assert.deepEqual(requests.map(({ profile }) => [profile.host, profile.keepAliveEnabled, profile.keepAliveIntervalSeconds]),
    [['one', false, 45], ['three', true, 65]]);
});

test('shows a port only if it is not the usual one', () => {
  const address = (more) => sessionAddress(session('h', more).profile);
  assert.deepEqual([address({}), address({ port: 2222, username: '' }), address({ connectionType: 'telnet', port: 23, username: '' }), address({ connectionType: 'raw', username: '' })],
    ['deploy@h', 'h:2222', 'h', 'h:22']);
});

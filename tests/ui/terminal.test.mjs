import assert from 'node:assert/strict';
import { test } from 'node:test';
import { load } from './load.mjs';

const { TerminalHistory } = load('src/terminal/terminal-history.ts');
const { getConnectedServerTabs } = load('src/terminal/server-targets.ts');
const { isTerminalAtLiveBottom, stripTerminalFlowControl } = load('src/terminal/TerminalPane.tsx');

function started() {
  const history = new TerminalHistory();
  history.open('first-tab', 'first-session', 'a');
  history.open('second-tab', 'second-session', 'b');
  return history;
}

test('history keeps the raw output and the plain lines', () => {
  const history = started();
  assert.equal(history.lines('a'), undefined);
  const chunks = ['\x1b[31mone\x1b[0m\r\ntwo\r', '\n\x1b]title\x07\x1bPdiscard\x1b\\three', '🙂\0\ud800', '\r\n\x1b[', '32m tail'];
  for (const chunk of chunks) assert.ok(history.append('a', chunk));
  assert.equal(history.replay('a'), chunks.join(''));
  assert.deepEqual(history.lines('a'), ['one', 'two', '', 'three🙂\0\ud800', '32m tail']);
  assert.deepEqual(history.lines('a', 1), ['32m tail']);
  assert.deepEqual(history.lines('a', 0), []);
  assert.ok(history.lastDataAt('a') > 0);
});

test('history is limited in lines and in length', () => {
  const history = started();
  const lines = Array.from({ length: 10_005 }, (_, index) => `line-${index}`);
  history.append('b', lines.join('\n') + '\nunfinished');
  assert.deepEqual(history.lines('b'), [...lines.slice(-10_000), 'unfinished']);
  assert.deepEqual(history.lines('b', 1200), [...lines.slice(-1199), 'unfinished']);
  history.append('a', 'x'.repeat(260_000));
  history.append('a', 'z');
  assert.equal(history.replay('a'), 'x'.repeat(259_999) + 'z');
});

test('history ends with its tab, session or connection', () => {
  const history = started();
  assert.equal(history.append('unowned', 'late'), false);
  history.open('first-tab', 'first-session', 'replacement');
  assert.equal(history.append('a', 'late'), false);
  assert.equal(history.lastDataAt('a'), 0);
  assert.equal(history.append('replacement', 'reconnected'), true);
  history.closeSession('first-session');
  assert.equal(history.append('replacement', 'late'), false);
  history.close('b');
  assert.equal(history.append('b', 'late'), false);
  history.open('third-tab', 'third-session', 'c');
  history.clear();
  assert.equal(history.append('c', 'late'), false);
});

test('output cannot freeze the terminal', () => {
  assert.equal(stripTerminalFlowControl('a\u0013b\u0011c'), 'ab\u0011c');
  const at = (viewportY) => ({ buffer: { active: { baseY: 100, viewportY } } });
  assert.deepEqual([100, 99, 60].map((line) => isTerminalAtLiveBottom(at(line))), [true, true, false]);
});

test('tabs of one server count once, and production wins', () => {
  const session = { id: 'profile-a', host: 'Example.test', port: 22, connectionType: 'ssh', environment: 'dev' };
  const tab = (connectionId, change = {}, more = {}) => ({ connectionId, status: 'connected', session: { ...session, ...change }, ...more });
  const production = { id: 'profile-b', host: 'example.test', environment: 'prod' };
  const targets = getConnectedServerTabs([
    tab('first'), tab('duplicate', production), tab('other-port', { port: 2200 }), tab('other-protocol', { connectionType: 'raw' }),
    tab('local', {}, { localProfile: {} }), tab('offline', { host: 'offline.test' }, { status: 'disconnected' })
  ]);
  assert.deepEqual(targets.map(({ connectionId }) => connectionId), ['duplicate', 'other-port', 'other-protocol']);
  const [remaining] = getConnectedServerTabs([tab('first'), tab('duplicate', production, { status: 'disconnected' })]);
  assert.equal(remaining.serverKey, targets[0].serverKey);
});

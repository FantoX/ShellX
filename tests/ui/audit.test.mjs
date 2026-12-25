import assert from 'node:assert/strict';
import { test } from 'node:test';
import { load, useMemoryStorage } from './load.mjs';

useMemoryStorage();
const audit = load('src/audit/command-audit.ts');
const minute = 60_000;
const time = (offset) => new Date(Date.UTC(2026, 11, 7) + offset).toISOString();
const entry = (id, timestamp, additional = {}) => ({
  id, timestamp, sessionId: 'fixture', sessionName: 'Audit fixture', command: 'echo sample',
  source: 'terminal', action: 'executed', riskLevel: 'normal', ...additional
});
const ids = (entries) => entries.map(({ id }) => id);
const unusualCommand = '  echo "🚀",\r\nnext\rlast\nnul\0\uD800  ';
const history = [
  entry('late', time(3 * minute + 1), { command: unusualCommand, port: 0, targetCount: 0 }),
  entry('boundary', time(minute), { tabId: 'tab-2', tabTitle: 'Tab 2', riskLevel: 'warning' }),
  entry('same-a', time(0), { tabId: 'tab-1', tabTitle: 'Tab 1' }),
  entry('separate', time(0), { sessionId: undefined, host: 'localhost', source: 'bulk', action: 'inserted' }),
  entry('same-b', '2026-12-07T01:00:00.000+01:00', { tabId: 'tab-2', tabTitle: 'Tab 2' }),
  entry('another-server', time(10 * minute), { sessionId: 'second', riskLevel: 'danger' }),
  entry('legacy', 'invalid date', { source: 'snippet', tabTitle: 'Legacy' })
];

test('groups commands by server and by pauses between them', () => {
  const groups = audit.buildCommandAuditServerGroups(history, 1);
  assert.deepEqual(groups.map(({ key }) => key), ['saved:second', 'saved:fixture', 'target:unknown:@localhost:']);
  assert.deepEqual(groups[1].sessions.map(({ entries }) => ids(entries)), [['late'], ['boundary', 'same-a', 'same-b'], ['legacy']]);
  const session = groups[1].sessions[1];
  assert.deepEqual(session.terminalLabels, ['Tab 1', 'Tab 2']);
  assert.equal(session.terminalCount, 2);
  assert.equal(session.highestRisk, 'warning');
});

test('keeps the latest sessions of each server', () => {
  assert.deepEqual(ids(audit.pruneCommandAuditEntries(history, 1, 1)), ['another-server', 'late', 'separate']);
});

test('joins repeated commands', () => {
  const [joined, ...others] = audit.compactCommandAuditEntries([history[2], history[4]]);
  assert.equal(joined.repeatCount, 2);
  assert.equal(others.length, 0);
});

test('exports CSV and does not record that export again', () => {
  const header = 'timestamp,action,source,risk,session,host,port,username,environment,connection_type,target_count,command';
  assert.equal(audit.serializeCommandAuditCsv([]), header);
  const csv = audit.serializeCommandAuditCsv([history[0]]);
  assert.equal(csv, `${header}\r\n${time(3 * minute + 1)},executed,terminal,normal,Audit fixture,,0,,,,0,"${unusualCommand.replaceAll('"', '""')}"`);
  assert.equal(audit.shouldAuditCommand(header), false);
  assert.equal(audit.shouldAuditCommand(csv.split('\r\n')[1]), false);
  assert.equal(audit.shouldAuditCommand(''), false);
});

test('never records secrets', () => {
  const { command } = audit.createCommandAuditEntry({
    command: 'curl -H "Authorization: Bearer abc123" --password=hunter2 https://user:pass@example.test',
    source: 'terminal', action: 'executed'
  });
  assert.doesNotMatch(command, /abc123|hunter2|user:pass/);
  assert.match(command, /\[REDACTED]/);
});

test('saves and loads entries', () => {
  localStorage.clear();
  assert.deepEqual(audit.loadCommandAuditEntries(), []);
  audit.saveCommandAuditEntries([history[2], history[1]]);
  assert.deepEqual(ids(audit.loadCommandAuditEntries()), ['same-a', 'boundary']);
});

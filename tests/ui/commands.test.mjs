import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { load, useMemoryStorage } from './load.mjs';

useMemoryStorage();
const functions = { ...load('src/audit/command-audit.ts'), ...load('src/commands/command-library.ts') };

// Each line is a function, a command and the expected answer.
test('recognizes risky, destructive and secret commands', () => {
  const lines = readFileSync(new URL('recorded.jsonl', import.meta.url), 'utf8').trimEnd().split('\n');
  for (const [name, command, expected] of lines.map((line) => JSON.parse(line))) {
    assert.equal(functions[name](command), expected, `${name}: ${command}`);
  }
});

test('counts useful commands and ignores the rest', () => {
  const commands = ['  kubectl\tget pods -A  ', 'kubectl get pods -A', 'docker ps -a', 'curl password x', 'rm -rf /tmp/x', 'ls -la'];
  const usage = commands.reduce(functions.upsertCommandUsage, []);
  assert.deepEqual(usage.map(({ command, count }) => [command, count]), [['kubectl get pods -A', 2], ['docker ps -a', 1]]);
});

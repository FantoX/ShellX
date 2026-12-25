import assert from 'node:assert/strict';
import { test } from 'node:test';
import { load } from './load.mjs';

const { compareLines } = load('src/panels/sftp-file-diff.ts');
const { serializeSecurityScanReport } = load('src/panels/security-scan-report.ts');

test('compares two files line by line', () => {
  for (const [source, target, expected] of [
    ['', '', []],
    ['', '\r\n\r', [['added', '\n'], ['added', '\n']]],
    ['line', 'line\n', [['removed', 'line'], ['added', 'line\n']]],
    ['a\nb\n', 'b\na\n', [['removed', 'a\n'], ['unchanged', 'b\n'], ['added', 'a\n']]],
    ['a\r\n🙂\rtail', 'a\n🙂\ntail', [['unchanged', 'a\n'], ['unchanged', '🙂\n'], ['unchanged', 'tail']]]
  ]) assert.deepEqual(compareLines(source, target).map(({ kind, value }) => [kind, value]), expected);
  const longest = 'same\n'.repeat(1500);
  assert.equal(compareLines(longest, longest).length, 1500);
  assert.throws(() => compareLines(longest + 'more', ''), /up to 1,500 lines per file/);
});

const snapshot = {
  id: 'report-1', scannedAt: '2039-12-31T00:00:00.000Z', durationMs: 100, mode: 'quick', includeUdp: false,
  summary: { targets: 2 }, warnings: ['=HYPERLINK("x")'],
  targets: [{
    id: 'host-1', sessionName: ' =SUM(1,2)', host: '10.0.0.2', username: 'ops', environment: 'prod', status: 'partial', summary: {},
    coverage: [{ check: 'firewall', status: 'partial', source: 'iptables' }],
    ports: [{ id: 'p1', protocol: 'tcp', address: '10.0.0.2', port: 443, service: 'https', process: 'nginx', source: 'listener', exposure: 'private', risk: 'low' }],
    findings: [{ id: 'f1', severity: 'high', category: 'tls', title: 'Expires soon', evidence: 'CN=soon', recommendation: 'Renew it', portId: 'p1' }],
    packageUpdates: [{ name: 'openssl', currentVersion: '1.0', candidateVersion: '1.1', manager: 'apt', security: true }],
    firewall: [{ name: 'iptables', state: 'unknown', detail: 'No confirmed restrictions' }],
    tls: [{ port: 443, subject: 'CN=soon', valid: true }],
    sshConfig: [{ key: 'permitrootlogin', value: 'yes', source: 'sshd -T' }],
    hardening: [{ key: 'kernel.randomize_va_space', value: '0', source: '/proc' }],
    warnings: ['Test note, with "quotes"\nand a line break']
  }, { id: 'host-2', sessionName: 'Offline host', host: '10.0.0.3', status: 'error', summary: {}, ports: [], findings: [], packageUpdates: [], firewall: [], tls: [], warnings: [] }]
};

test('exports a scan as JSON and CSV', () => {
  assert.deepEqual(JSON.parse(serializeSecurityScanReport(snapshot, 'json')), { schemaVersion: 1, ...snapshot });
  const csv = serializeSecurityScanReport(snapshot, 'csv');
  assert.match(csv, /^"schema_version","scan_id"/);
  assert.ok(csv.includes(`"' =SUM(1,2)"`) && csv.includes(`"'=HYPERLINK(""x"")"`), 'spreadsheets must not run formulas');
  assert.ok(csv.includes('"Test note, with ""quotes""\nand a line break"'));
  assert.ok(csv.includes('"openssl","security"') && csv.includes('"1.0 → 1.1"') && csv.includes('"Offline host"'));
  for (const row of ['scan_summary', 'scan_note', 'target', 'coverage', 'finding', 'port', 'package_update', 'firewall', 'tls_certificate', 'ssh_config', 'hardening', 'target_note']) {
    assert.ok(csv.includes(`,"${row}",`), row);
  }
});

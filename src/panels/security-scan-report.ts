import type { SecurityScanSnapshot, SecurityScanTarget } from '../host/types';

export type SecurityReportFormat = 'json' | 'csv';

interface ReportRow {
  type: string;
  name: string;
  status?: string;
  severity?: string;
  category?: string;
  address?: string;
  port?: number;
  protocol?: string;
  source?: string;
  detail?: string;
  recommendation?: string;
}

function csvCell(value: unknown): string {
  const text = String(value ?? '');
  const safeText = /^[\t\r\n]/.test(text) ||
    /^[=+\-@＝＋－＠]/u.test(text.trimStart()) ? "'" + text : text;
  return '"' + safeText.replace(/"/g, '""') + '"';
}

export function serializeSecurityScanReport(snapshot: SecurityScanSnapshot, format: SecurityReportFormat): string {
  if (format === 'json') return JSON.stringify({ schemaVersion: 1, ...snapshot }, null, 2) + '\n';

  const header = [
    'schema_version', 'scan_id', 'scanned_at', 'mode', 'udp_requested', 'duration_ms', 'record_type', 'target_id', 'session', 'host',
    'hostname', 'username', 'environment', 'target_status', 'name', 'status', 'severity', 'category',
    'address', 'port', 'protocol', 'source', 'detail', 'recommendation',
  ];
  let csv = '';
  const append = (row: unknown[]): void => {
    csv += row.map(csvCell).join(',') + '\r\n';
  };
  append(header);
  const add = (row: ReportRow, target?: SecurityScanTarget): void => {
    append([
      1, snapshot.id, snapshot.scannedAt, snapshot.mode, snapshot.includeUdp, snapshot.durationMs, row.type, target?.id, target?.sessionName, target?.host,
      target?.hostname, target?.username, target?.environment, target?.status, row.name, row.status, row.severity,
      row.category, row.address, row.port, row.protocol, row.source, row.detail, row.recommendation,
    ]);
  };

  add({ type: 'scan_summary', name: 'Scan summary', detail: JSON.stringify(snapshot.summary) });
  for (const warning of snapshot.warnings) add({ type: 'scan_note', name: 'Scan note', detail: warning });
  for (const target of snapshot.targets) {
    add({
      type: 'target', name: target.sessionName, status: target.status,
      detail: JSON.stringify({ os: target.osName, kernel: target.kernel, architecture: target.architecture, summary: target.summary }),
    }, target);
    for (const item of target.coverage ?? []) {
      add({ type: 'coverage', name: item.check, status: item.status, source: item.source }, target);
    }
    const ports = new Map(target.ports.map((port) => [port.id, port]));
    for (const finding of target.findings) {
      const port = finding.portId ? ports.get(finding.portId) : undefined;
      add({
        type: 'finding', name: finding.title, severity: finding.severity, category: finding.category,
        address: port?.address, port: port?.port, protocol: port?.protocol, source: port?.source,
        detail: finding.evidence, recommendation: finding.recommendation,
      }, target);
    }
    for (const port of target.ports) {
      add({
        type: 'port', name: port.service, status: port.exposure, severity: port.risk, address: port.address,
        port: port.port, protocol: port.protocol, source: port.source, detail: port.process,
      }, target);
    }
    for (const update of target.packageUpdates) {
      add({
        type: 'package_update', name: update.name, status: update.security ? 'security' : 'general', source: update.manager,
        detail: [update.currentVersion, update.candidateVersion].filter(Boolean).join(' → '),
      }, target);
    }
    for (const signal of target.firewall) add({ type: 'firewall', name: signal.name, status: signal.state, detail: signal.detail }, target);
    for (const certificate of target.tls) {
      add({
        type: 'tls_certificate', name: certificate.subject ?? 'Certificate', port: certificate.port,
        status: certificate.valid ? 'metadata_read' : 'unreadable',
        detail: JSON.stringify({ issuer: certificate.issuer, notBefore: certificate.notBefore, notAfter: certificate.notAfter, warning: certificate.warning }),
      }, target);
    }
    for (const fact of target.sshConfig ?? []) add({ type: 'ssh_config', name: fact.key, source: fact.source, detail: fact.value }, target);
    for (const fact of target.hardening ?? []) add({ type: 'hardening', name: fact.key, source: fact.source, detail: fact.value }, target);
    for (const note of target.warnings) add({ type: 'target_note', name: 'Target note', detail: note }, target);
  }
  return csv;
}

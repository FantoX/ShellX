import { useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Download,
  Flame,
  Info,
  LockKeyhole,
  RefreshCw,
  Search,
  Server,
  ShieldAlert,
  ShieldCheck,
  X,
} from "lucide-react";
import type {
  SecurityCheck,
  SecurityFinding,
  SecurityOpenPort,
  SecurityScanMode,
  SecurityScanSnapshot,
  SecurityScanTarget,
  SecuritySeverity,
} from "../host/types";
import type { TerminalTabState } from "../types";
import { serverTargetKey, type ConnectedServerTab } from "../terminal/server-targets";
import { serializeSecurityScanReport, type SecurityReportFormat } from "./security-scan-report";

interface SecurityScannerPanelProps {
  serverTabs: ConnectedServerTab[];
  activeTerminalTab?: TerminalTabState;
  onAuditScan: (connectionIds: string[]) => void;
}

type SeverityFilter = SecuritySeverity | "all";
type ScannerNotice = {
  kind: "info" | "error" | "success";
  message: string;
} | null;

const severityOrder: SecuritySeverity[] = [
  "critical",
  "high",
  "medium",
  "low",
  "info",
];

const coverageLabels: Record<SecurityCheck, string> = {
  identity: "Host identity",
  listeners: "Listening sockets",
  "active-scan": "TCP probes from the host",
  ssh: "SSH settings",
  packages: "Package updates",
  firewall: "Firewall signals",
  tls: "TLS certificate dates",
  hardening: "Linux kernel hardening",
};

export function SecurityScannerPanel({
  serverTabs,
  activeTerminalTab,
  onAuditScan,
}: SecurityScannerPanelProps): JSX.Element {
  const activeServerKey = activeTerminalTab?.status === "connected"
    ? serverTargetKey(activeTerminalTab.session)
    : undefined;
  const connectedTargets = useMemo(
    () =>
      serverTabs
        .filter((tab) => (tab.session.connectionType ?? "ssh") === "ssh")
        .map((tab) => ({
          serverKey: tab.serverKey,
          connectionId: tab.connectionId,
          name: tab.title,
          host: tab.session.host,
          username: tab.session.username,
          environment: tab.session.environment,
          isActive: tab.serverKey === activeServerKey,
        })),
    [activeServerKey, serverTabs],
  );

  const [selectedServerKeys, setSelectedServerKeys] = useState<string[]>(
    [],
  );
  const [mode, setMode] = useState<SecurityScanMode>("standard");
  const [includeUdp, setIncludeUdp] = useState(true);
  const [snapshot, setSnapshot] = useState<SecurityScanSnapshot>();
  const [selectedTargetId, setSelectedTargetId] = useState<string>();
  const [query, setQuery] = useState("");
  const [severityFilter, setSeverityFilter] = useState<SeverityFilter>("all");
  const [scanning, setScanning] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [notice, setNotice] = useState<ScannerNotice>(null);

  useEffect(() => {
    const available = new Set(
      connectedTargets.map((target) => target.serverKey),
    );
    setSelectedServerKeys((current) => {
      const retained = current.filter((serverKey) =>
        available.has(serverKey),
      );
      if (retained.length > 0 || connectedTargets.length === 0) {
        return retained.length === current.length ? current : retained;
      }
      const active = connectedTargets.find((target) => target.isActive);
      return [active?.serverKey ?? connectedTargets[0].serverKey];
    });
  }, [connectedTargets]);

  useEffect(() => {
    if (!snapshot) {
      return;
    }
    if (
      !selectedTargetId ||
      !snapshot.targets.some((target) => target.id === selectedTargetId)
    ) {
      setSelectedTargetId(snapshot.targets[0]?.id);
    }
  }, [selectedTargetId, snapshot]);

  const selectedTarget = useMemo(
    () =>
      snapshot?.targets.find((target) => target.id === selectedTargetId) ??
      snapshot?.targets[0],
    [selectedTargetId, snapshot],
  );

  const filteredFindings = useMemo(() => {
    const normalizedQuery = query.trim().toLowerCase();
    const findings =
      snapshot?.targets.flatMap((target) =>
        target.findings.map((finding) => ({ finding, target })),
      ) ?? [];
    return findings.filter(({ finding, target }) => {
      const matchesSeverity =
        severityFilter === "all" || finding.severity === severityFilter;
      if (!matchesSeverity) {
        return false;
      }
      if (!normalizedQuery) {
        return true;
      }
      return [
        finding.title,
        finding.evidence,
        finding.recommendation,
        finding.category,
        target.sessionName,
        target.host,
        target.osName ?? "",
      ]
        .join(" ")
        .toLowerCase()
        .includes(normalizedQuery);
    });
  }, [query, severityFilter, snapshot]);

  const filteredPorts = useMemo(() => {
    const normalizedQuery = query.trim().toLowerCase();
    const ports = selectedTarget?.ports ?? [];
    if (!normalizedQuery) {
      return ports;
    }
    return ports.filter((port) =>
      [
        port.service,
        port.process ?? "",
        port.address,
        String(port.port),
        port.protocol,
        port.exposure,
        port.source ?? "",
      ]
        .join(" ")
        .toLowerCase()
        .includes(normalizedQuery),
    );
  }, [query, selectedTarget]);

  const selectedConnectionIds = connectedTargets
    .filter((target) => selectedServerKeys.includes(target.serverKey))
    .map((target) => target.connectionId);
  const selectedCount = selectedConnectionIds.length;
  const canAttemptScan = selectedCount > 0 && !scanning;

  const runScan = async (): Promise<void> => {
    if (scanning) {
      return;
    }

    if (selectedCount === 0) {
      setNotice({
        kind: "error",
        message:
          "Connect at least one SSH session and select it before scanning.",
      });
      return;
    }

    setScanning(true);
    setNotice({
      kind: "info",
      message:
        "Collecting port, firewall, SSH, package, TLS, and kernel evidence.",
    });
    try {
      const result = await window.shellx.scanner.scan({
        connectionIds: selectedConnectionIds,
        mode,
        includeUdp,
      });
      setSnapshot(result);
      setSelectedTargetId(result.targets[0]?.id);
      const partial = result.targets.filter((target) => target.status === "partial").length;
      const scanned = result.summary.scannedTargets;
      setNotice({
        kind: scanned === 0 ? "error" : partial > 0 || scanned < result.summary.targets ? "info" : "success",
        message: scanned === 0
          ? "No target could be scanned. Review the scan notes."
          : `${scanned}/${result.summary.targets} targets scanned. ${partial > 0 ? `${partial} with partial coverage. ` : ""}${result.summary.critical + result.summary.high} urgent findings.`,
      });
      onAuditScan(selectedConnectionIds);
    } catch (error) {
      setNotice({
        kind: "error",
        message:
          error instanceof Error ? error.message : "Security scan failed.",
      });
    } finally {
      setScanning(false);
    }
  };

  const exportSnapshot = async (format: SecurityReportFormat): Promise<void> => {
    if (!snapshot || exporting) return;
    setExporting(true);
    const label = format.toUpperCase();
    try {
      const filePath = await window.shellx.dialog.showSaveDialog({
        title: `Export ShellX security scan as ${label}`,
        defaultPath: `shellx-security-scan-${snapshot.scannedAt.slice(0, 10)}.${format}`,
        filters: [{ name: label, extensions: [format] }],
      });
      if (!filePath) return;

      const report = serializeSecurityScanReport(snapshot, format);
      const result = await window.shellx.shell.writeTextFile(filePath, format === "csv" ? "\ufeff" + report : report);
      if (!result.success) throw new Error(result.error ?? "Could not export the security scan.");
      setNotice({ kind: "success", message: `${label} report saved.` });
    } catch (error) {
      setNotice({ kind: "error", message: error instanceof Error ? error.message : "Could not export the security scan." });
    } finally {
      setExporting(false);
    }
  };

  const toggleTarget = (serverKey: string): void => {
    setSelectedServerKeys((current) =>
      current.includes(serverKey)
        ? current.filter((key) => key !== serverKey)
        : [...current, serverKey],
    );
  };

  return (
    <aside className="primary-sidebar security-scanner-panel">
      <header className="sidebar-header scanner-header">
        <div>
          <p className="section-kicker">Security Scanner</p>
          <h2>
            {snapshot
              ? formatScanHeadline(snapshot)
              : `${selectedCount} target${selectedCount === 1 ? "" : "s"} selected`}
          </h2>
        </div>
        <div className="scanner-header-actions">
          <button
            type="button"
            className="scanner-primary-action"
            disabled={!canAttemptScan}
            title={
              selectedCount === 0
                ? "Select at least one connected SSH target"
                : "Run security scan"
            }
            onClick={() => void runScan()}
          >
            <RefreshCw size={13} className={scanning ? "is-spinning" : ""} />
            {scanning ? "Scanning" : "Scan"}
          </button>
        </div>
      </header>

      <div className="scanner-scroll">
        <section className="scanner-purpose-card">
          <span className="scanner-purpose-icon">
            <ShieldAlert size={18} />
          </span>
          <div>
            <strong>
              Read-only security checks for connected SSH hosts.
            </strong>
            <span>
              Reviews listener, SSH, firewall, package, TLS, and kernel evidence.
              TCP probe results reflect the SSH host’s network view.
            </span>
            <span className="scanner-trust-row">
              <em>No exploit attempts</em>
              <em>No credential capture</em>
              <em>Runs on connected hosts</em>
            </span>
          </div>
        </section>

        <section className="scanner-card scanner-target-card">
          <div className="scanner-card-heading">
            <div>
              <strong>Scan targets</strong>
              <span>
                {connectedTargets.length} connected SSH targets available
              </span>
            </div>
            <div className="scanner-mini-actions">
              <button
                type="button"
                disabled={connectedTargets.length === 0}
                onClick={() =>
                  setSelectedServerKeys(
                    connectedTargets.map((target) => target.serverKey),
                  )
                }
              >
                All
              </button>
              <button
                type="button"
                disabled={selectedConnectionIds.length === 0}
                onClick={() => setSelectedServerKeys([])}
              >
                None
              </button>
            </div>
          </div>

          <div className="scanner-target-list">
            {connectedTargets.map((target) => {
              const selected = selectedServerKeys.includes(
                target.serverKey,
              );
              return (
                <button
                  type="button"
                  key={target.serverKey}
                  className={`scanner-target ${selected ? "is-selected" : ""}`}
                  onClick={() => toggleTarget(target.serverKey)}
                >
                  <span className="scanner-target-check">
                    {selected ? (
                      <CheckCircle2 size={13} />
                    ) : (
                      <Server size={13} />
                    )}
                  </span>
                  <span>
                    <strong>{target.name}</strong>
                    <small>
                      {target.username}@{target.host}
                    </small>
                  </span>
                  <em className={`scanner-env ${target.environment}`}>
                    {target.environment}
                  </em>
                </button>
              );
            })}
            {connectedTargets.length === 0 && (
              <div className="scanner-inline-empty">
                Connect an SSH session to run a server-side security scan.
              </div>
            )}
          </div>
        </section>

        <section className="scanner-card">
          <div className="scanner-card-heading">
            <div>
              <strong>Scan profile</strong>
              <span>Pick depth before collecting evidence</span>
            </div>
          </div>
          <div className="scanner-mode-grid">
            {(["quick", "standard", "deep"] as SecurityScanMode[]).map(
              (item) => (
                <button
                  type="button"
                  key={item}
                  className={mode === item ? "is-active" : ""}
                  onClick={() => {
                    setMode(item);
                    if (item === "quick") {
                      setIncludeUdp(false);
                    }
                  }}
                >
                  <strong>{item}</strong>
                  <span>{modeDescription(item)}</span>
                </button>
              ),
            )}
          </div>
          <label className="scanner-toggle-line">
            <span>
              <strong>Include UDP listeners</strong>
              <small>
                Useful for DNS, NTP, VPN, memcached, and cluster services.
              </small>
            </span>
            <input
              type="checkbox"
              checked={includeUdp}
              onChange={(event) => setIncludeUdp(event.target.checked)}
            />
          </label>
        </section>

        {notice && (
          <div
            className={`scanner-notice ${notice.kind}`}
            role={notice.kind === "error" ? "alert" : "status"}
          >
            {notice.kind === "error" ? (
              <AlertTriangle size={14} />
            ) : notice.kind === "success" ? (
              <ShieldCheck size={14} />
            ) : (
              <Info size={14} />
            )}
            <span>{notice.message}</span>
            <button
              type="button"
              aria-label="Dismiss scanner notice"
              onClick={() => setNotice(null)}
            >
              <X size={13} />
            </button>
          </div>
        )}

        {scanning && (
          <div className="scanner-progress" role="status" aria-live="polite">
            <span>
              <RefreshCw size={15} />
            </span>
            <div>
              <strong>Running {mode} scan</strong>
              <small>
                Collectors are bounded and read-only. Keep the SSH session
                connected.
              </small>
            </div>
            <em>{selectedCount}</em>
          </div>
        )}

        {!snapshot && !scanning && (
          <section className="scanner-empty-state">
            <span>
              <LockKeyhole size={25} />
            </span>
            <strong>No scan evidence yet.</strong>
            <p>
              Select connected SSH targets, choose a scan profile, then run a
              read-only exposure and hardening check.
            </p>
            <button
              type="button"
              disabled={!canAttemptScan}
              onClick={() => void runScan()}
            >
              Run first scan
            </button>
          </section>
        )}

        {snapshot && (
          <>
            <div className="scanner-mini-actions scanner-export-actions" role="group" aria-label="Export security scan report">
              <span><Download size={13} aria-hidden="true" /> Export report</span>
              <button type="button" disabled={exporting} onClick={() => void exportSnapshot("json")} aria-label="Export security report as JSON">JSON</button>
              <button type="button" disabled={exporting} onClick={() => void exportSnapshot("csv")} aria-label="Export security report as CSV">CSV</button>
            </div>

            <section
              className="scanner-summary-grid"
              aria-label="Security scan summary"
            >
              <SummaryMetric
                label="Critical"
                value={snapshot.summary.critical}
                severity="critical"
                active={severityFilter === "critical"}
                onClick={() =>
                  setSeverityFilter(toggleSeverity(severityFilter, "critical"))
                }
              />
              <SummaryMetric
                label="High"
                value={snapshot.summary.high}
                severity="high"
                active={severityFilter === "high"}
                onClick={() =>
                  setSeverityFilter(toggleSeverity(severityFilter, "high"))
                }
              />
              <SummaryMetric
                label="Non-loopback"
                value={snapshot.summary.exposedPorts}
                severity="medium"
                active={false}
              />
              <SummaryMetric
                label="Updates"
                value={
                  snapshot.summary.securityUpdates ||
                  snapshot.summary.packageUpdates
                }
                severity={
                  snapshot.summary.securityUpdates > 0 ? "high" : "info"
                }
                active={false}
              />
            </section>

            <label className="scanner-search">
              <Search size={14} />
              <input
                value={query}
                onChange={(event) => setQuery(event.target.value)}
                placeholder="Search finding, host, service, port..."
                aria-label="Search security scan results"
              />
              {query && (
                <button
                  type="button"
                  aria-label="Clear search"
                  onClick={() => setQuery("")}
                >
                  <X size={13} />
                </button>
              )}
            </label>

            <div className="scanner-severity-row">
              {(["all", ...severityOrder] as SeverityFilter[]).map(
                (severity) => (
                  <button
                    type="button"
                    key={severity}
                    className={severityFilter === severity ? "is-active" : ""}
                    onClick={() => setSeverityFilter(severity)}
                  >
                    {severity}
                  </button>
                ),
              )}
            </div>

            <section className="scanner-card">
              <div className="scanner-card-heading">
                <div>
                  <strong>Findings triage</strong>
                  <span>{filteredFindings.length} matching findings</span>
                </div>
              </div>
              <div className="scanner-finding-list">
                {filteredFindings.slice(0, 80).map(({ finding, target }) => (
                  <FindingRow
                    key={`${target.id}-${finding.id}`}
                    finding={finding}
                    target={target}
                    onSelectTarget={() => setSelectedTargetId(target.id)}
                  />
                ))}
                {filteredFindings.length === 0 && (
                  <div className="scanner-inline-empty">
                    No findings match the current filter.
                  </div>
                )}
              </div>
            </section>

            <section className="scanner-card">
              <div className="scanner-card-heading">
                <div>
                  <strong>PORT INFO</strong>
                  <span>{snapshot.summary.scannedTargets}/{snapshot.summary.targets} scanned</span>
                </div>
              </div>
              <div className="scanner-host-tabs">
                {snapshot.targets.map((target) => (
                  <button
                    type="button"
                    key={target.id}
                    className={
                      selectedTarget?.id === target.id ? "is-active" : ""
                    }
                    onClick={() => setSelectedTargetId(target.id)}
                  >
                    <span className={`scanner-host-status ${target.status}`} />
                    <strong>{target.sessionName}</strong>
                    <small>
                      {target.status === "error" ? "Failed" : target.status === "partial" ? "Partial" : `${target.summary.critical + target.summary.high} urgent`}
                    </small>
                  </button>
                ))}
              </div>

              {selectedTarget && (
                <div className="scanner-host-detail">
                  <div className="scanner-host-identity">
                    <span>
                      <Server size={14} />
                    </span>
                    <div>
                      <strong>{selectedTarget.hostname}</strong>
                      <small>
                        {selectedTarget.osName ?? "OS unknown"}{" "}
                        {selectedTarget.kernel
                          ? `- ${selectedTarget.kernel}`
                          : ""}
                      </small>
                    </div>
                    <SeverityBadge
                      severity={topTargetSeverity(selectedTarget)}
                    />
                  </div>

                  <div className="scanner-host-metrics">
                    <span>
                      <strong>{selectedTarget.summary.openPorts}</strong>
                      <em>open ports</em>
                    </span>
                    <span>
                      <strong>{selectedTarget.summary.exposedPorts}</strong>
                      <em>non-loopback binds</em>
                    </span>
                    <span>
                      <strong>{selectedTarget.packageUpdates.length}</strong>
                      <em>updates</em>
                    </span>
                    <span>
                      <strong>{selectedTarget.firewall.length}</strong>
                      <em>firewall signals</em>
                    </span>
                  </div>

                  <div className="scanner-port-list">
                    {filteredPorts.slice(0, 80).map((port) => (
                      <PortRow key={port.id} port={port} />
                    ))}
                    {filteredPorts.length === 0 && (
                      <div className="scanner-inline-empty">
                        No ports match the current search.
                      </div>
                    )}
                  </div>

                  {selectedTarget.coverage && (
                    <details className="scanner-warning-card scanner-coverage">
                      <summary><ShieldCheck size={13} /><span>Check coverage</span></summary>
                      <dl>
                        {selectedTarget.coverage.map((entry) => (
                          <div key={entry.check}>
                            <dt>{coverageLabels[entry.check]}</dt>
                            <dd className={entry.status}>
                              {entry.status}
                              {entry.source && <small>{entry.source}</small>}
                            </dd>
                          </div>
                        ))}
                      </dl>
                    </details>
                  )}
                  {selectedTarget.warnings.length > 0 && (
                    <details className="scanner-warning-card">
                      <summary>
                        <AlertTriangle size={13} />
                        <span>
                          {selectedTarget.warnings.length} scan note
                          {selectedTarget.warnings.length === 1 ? "" : "s"}
                        </span>
                      </summary>
                      {selectedTarget.warnings.slice(0, 8).map((warning) => (
                        <p key={warning}>{warning}</p>
                      ))}
                    </details>
                  )}
                </div>
              )}
              {!selectedTarget && snapshot.warnings.length > 0 && (
                <details className="scanner-warning-card">
                  <summary><AlertTriangle size={13} /><span>Scan notes</span></summary>
                  {snapshot.warnings.map((warning, index) => <p key={index}>{warning}</p>)}
                </details>
              )}
            </section>
          </>
        )}
      </div>
    </aside>
  );
}

function FindingRow({
  finding,
  target,
  onSelectTarget,
}: {
  finding: SecurityFinding;
  target: SecurityScanTarget;
  onSelectTarget: () => void;
}): JSX.Element {
  return (
    <button
      type="button"
      className={`scanner-finding-row ${finding.severity}`}
      onClick={onSelectTarget}
    >
      <span className="scanner-finding-icon">
        {findingIcon(finding.severity)}
      </span>
      <span>
        <strong>{finding.title}</strong>
        <small>
          {target.sessionName} - {finding.evidence}
        </small>
        <em>{finding.recommendation}</em>
      </span>
      <SeverityBadge severity={finding.severity} />
    </button>
  );
}

function PortRow({ port }: { port: SecurityOpenPort }): JSX.Element {
  return (
    <div className={`scanner-port-row ${port.risk}`}>
      <span className="scanner-port-proto">{port.protocol.toUpperCase()}</span>
      <span>
        <strong title="Common service names are inferred from port numbers">
          {port.port} / {port.service}
        </strong>
        <small>
          {port.address} - {port.exposure}
          {port.process ? ` - ${port.process}` : ""}
          {port.source ? ` - ${port.source === "active" ? "host-side probe" : "local listener"}` : ""}
        </small>
      </span>
      <SeverityBadge severity={port.risk} />
    </div>
  );
}

function SummaryMetric({
  label,
  value,
  severity,
  active,
  onClick,
}: {
  label: string;
  value: number;
  severity: SecuritySeverity;
  active: boolean;
  onClick?: () => void;
}): JSX.Element {
  const content = (
    <>
      <strong>{value}</strong>
      <span>{label}</span>
    </>
  );
  if (!onClick) {
    return (
      <div className={`scanner-summary-metric ${severity}`}>{content}</div>
    );
  }
  return (
    <button
      type="button"
      className={`scanner-summary-metric ${severity} ${active ? "is-active" : ""}`}
      onClick={onClick}
    >
      {content}
    </button>
  );
}

function SeverityBadge({
  severity,
}: {
  severity: SecuritySeverity;
}): JSX.Element {
  return <em className={`scanner-severity-badge ${severity}`}>{severity}</em>;
}

function findingIcon(severity: SecuritySeverity): JSX.Element {
  if (severity === "critical" || severity === "high") {
    return <Flame size={13} />;
  }
  if (severity === "medium") {
    return <AlertTriangle size={13} />;
  }
  return <Info size={13} />;
}

function topTargetSeverity(target: SecurityScanTarget): SecuritySeverity {
  for (const severity of severityOrder) {
    if (target.summary[severity] > 0) {
      return severity;
    }
  }
  return "info";
}

function toggleSeverity(
  current: SeverityFilter,
  next: SecuritySeverity,
): SeverityFilter {
  return current === next ? "all" : next;
}

function formatScanHeadline(snapshot: SecurityScanSnapshot): string {
  const urgent = snapshot.summary.critical + snapshot.summary.high;
  return `${urgent} urgent / ${snapshot.summary.openPorts} ports`;
}

function modeDescription(mode: SecurityScanMode): string {
  if (mode === "quick") {
    return "Listeners, SSH, firewall, kernel";
  }
  if (mode === "deep") {
    return "Broader port checks and TLS dates";
  }
  return "Adds package update checks";
}

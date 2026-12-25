import { useCallback, useEffect, useMemo, useState } from "react";
import {
  ActivitySquare,
  AlertTriangle,
  CheckCircle2,
  Clock3,
  Cpu,
  Gauge,
  HardDrive,
  Loader2,
  MemoryStick,
  Network,
  RefreshCw,
  Route,
  Server,
  Signal,
  Users,
  WifiOff,
  Zap,
} from "lucide-react";
import type { SSHResourceMetrics } from "../host/types";
import type { ConnectedServerTab } from "../terminal/server-targets";

type HealthStatus = "checking" | "healthy" | "warning" | "critical" | "offline";

interface HealthSnapshot {
  status: HealthStatus;
  metrics?: SSHResourceMetrics;
  sampleLatencyMs?: number;
  error?: string;
  lastCheck?: string;
}

interface HealthPanelProps {
  serverTabs: ConnectedServerTab[];
}

interface HealthPreferences {
  autoRefresh: boolean;
  refreshIntervalSeconds: number;
}

const healthPrefsKey = "shellx.healthPanel.preferences";
const refreshIntervals = [5, 10, 15, 30, 60];

export function HealthPanel({ serverTabs }: HealthPanelProps): JSX.Element {
  const [preferences, setPreferences] = useState<HealthPreferences>(
    loadHealthPreferences,
  );
  const [selectedServerKeys, setSelectedServerKeys] = useState<string[]>([]);
  const [snapshots, setSnapshots] = useState<Record<string, HealthSnapshot>>(
    {},
  );
  const [refreshing, setRefreshing] = useState(false);

  const connectedTabs = useMemo(
    () => serverTabs.filter((tab) => (tab.session.connectionType ?? "ssh") === "ssh"),
    [serverTabs],
  );

  useEffect(() => {
    setSelectedServerKeys((current) => {
      const available = new Set(connectedTabs.map((tab) => tab.serverKey));
      const retained = current.filter((key) => available.has(key));
      if (retained.length > 0 || available.size === 0) {
        return retained.length === current.length ? current : retained;
      }
      return [...available];
    });
  }, [connectedTabs]);

  useEffect(() => {
    const available = new Set(connectedTabs.map((tab) => tab.connectionId));
    setSnapshots((current) => {
      const entries = Object.entries(current);
      const retained = entries.filter(([connectionId]) => available.has(connectionId));
      return retained.length === entries.length ? current : Object.fromEntries(retained);
    });
  }, [connectedTabs]);

  const selectedTabs = useMemo(
    () => connectedTabs.filter((tab) => selectedServerKeys.includes(tab.serverKey)),
    [connectedTabs, selectedServerKeys],
  );

  const selectedKey = useMemo(
    () => selectedTabs.map((tab) => tab.connectionId).join("|"),
    [selectedTabs],
  );

  const savePreferences = useCallback((next: HealthPreferences): void => {
    setPreferences(next);
    localStorage.setItem(healthPrefsKey, JSON.stringify(next));
  }, []);

  const refreshTab = useCallback(
    async (tab: ConnectedServerTab, force = false): Promise<void> => {
      const cachedMetrics = tab.resourceMetrics;
      if (
        !force &&
        isFreshMetrics(cachedMetrics, preferences.refreshIntervalSeconds * 1000)
      ) {
        setSnapshots((current) => ({
          ...current,
          [tab.connectionId]: {
            status: classifyHealth(cachedMetrics),
            metrics: cachedMetrics,
            lastCheck: cachedMetrics.sampledAt,
          },
        }));
        return;
      }

      setSnapshots((current) => ({
        ...current,
        [tab.connectionId]: {
          ...current[tab.connectionId],
          status: "checking",
          error: undefined,
        },
      }));

      try {
        const startedAt = performance.now();
        const metrics = await window.shellx.session.metrics(tab.connectionId);
        const sampleLatencyMs = Math.max(
          1,
          Math.round(performance.now() - startedAt),
        );
        setSnapshots((current) => ({
          ...current,
          [tab.connectionId]: {
            status: classifyHealth(metrics),
            metrics,
            sampleLatencyMs,
            lastCheck: metrics.sampledAt,
          },
        }));
      } catch (error) {
        setSnapshots((current) => ({
          ...current,
          [tab.connectionId]: {
            ...current[tab.connectionId],
            status: "offline",
            error:
              error instanceof Error ? error.message : "Metrics unavailable.",
            lastCheck: new Date().toISOString(),
          },
        }));
      }
    },
    [preferences.refreshIntervalSeconds],
  );

  const refreshTabs = useCallback(
    async (
      tabsToRefresh: ConnectedServerTab[],
      force = false,
    ): Promise<void> => {
      if (tabsToRefresh.length === 0) {
        return;
      }

      setRefreshing(true);
      await Promise.allSettled(
        tabsToRefresh.map((tab) => refreshTab(tab, force)),
      );
      setRefreshing(false);
    },
    [refreshTab],
  );

  const refreshSelected = useCallback(async (): Promise<void> => {
    await refreshTabs(selectedTabs, true);
  }, [refreshTabs, selectedTabs]);

  useEffect(() => {
    if (selectedTabs.length === 0) {
      return;
    }

    void refreshTabs(selectedTabs);
  }, [refreshTabs, selectedKey]);

  useEffect(() => {
    if (!preferences.autoRefresh || selectedTabs.length === 0) {
      return undefined;
    }

    const tabsToRefresh = selectedTabs;
    const timer = window.setInterval(() => {
      void refreshTabs(tabsToRefresh);
    }, preferences.refreshIntervalSeconds * 1000);

    return () => window.clearInterval(timer);
  }, [
    preferences.autoRefresh,
    preferences.refreshIntervalSeconds,
    refreshTabs,
    selectedKey,
  ]);

  const summary = useMemo(() => {
    const counts: Record<HealthStatus, number> = {
      checking: 0,
      healthy: 0,
      warning: 0,
      critical: 0,
      offline: 0,
    };

    for (const tab of selectedTabs) {
      const snapshot = snapshots[tab.connectionId];
      const metrics = freshestMetrics(snapshot?.metrics, tab.resourceMetrics);
      const status = resolveHealthStatus(snapshot, metrics);
      counts[status] += 1;
    }

    return counts;
  }, [selectedTabs, snapshots]);

  const toggleSelectedServer = (serverKey: string): void => {
    setSelectedServerKeys((current) => {
      if (current.includes(serverKey)) {
        return current.length === 1
          ? current
          : current.filter((key) => key !== serverKey);
      }

      return [...current, serverKey];
    });
  };

  return (
    <section className="health-panel" aria-label="Server health">
      <header className="sidebar-header health-header">
        <div>
          <p className="section-kicker">Server Health</p>
          <h2>
            {connectedTabs.length > 0
              ? `${selectedTabs.length}/${connectedTabs.length} monitored`
              : "No active SSH sessions"}
          </h2>
        </div>
        <button
          className="health-icon-button"
          onClick={() => void refreshSelected()}
          disabled={refreshing || selectedTabs.length === 0}
          title="Refresh selected servers"
        >
          {refreshing ? (
            <Loader2 size={15} className="spin" />
          ) : (
            <RefreshCw size={15} />
          )}
        </button>
      </header>

      <div className="health-body">
        {connectedTabs.length === 0 ? (
          <div className="health-empty">
            <Server size={26} />
            <strong>No connected servers</strong>
            <span>
              Connect one or more SSH sessions to start live health monitoring.
            </span>
          </div>
        ) : (
          <>
            <section
              className="health-summary-grid"
              aria-label="Health summary"
            >
              <SummaryTile
                label="Healthy"
                value={summary.healthy}
                status="healthy"
              />
              <SummaryTile
                label="Watch"
                value={summary.warning}
                status="warning"
              />
              <SummaryTile
                label="Critical"
                value={summary.critical}
                status="critical"
              />
              <SummaryTile
                label="Offline"
                value={summary.offline}
                status="offline"
              />
            </section>

            <section className="health-controls" aria-label="Health controls">
              <button
                className={`health-toggle ${preferences.autoRefresh ? "is-on" : ""}`}
                role="switch"
                aria-checked={preferences.autoRefresh}
                onClick={() =>
                  savePreferences({
                    ...preferences,
                    autoRefresh: !preferences.autoRefresh,
                  })
                }
              >
                <span className="health-toggle-track">
                  <span className="health-toggle-thumb" />
                </span>
                <Zap size={13} />
                <span>
                  {preferences.autoRefresh
                    ? "Auto refresh on"
                    : "Auto refresh off"}
                </span>
              </button>
            </section>

            <section
              className="health-selector"
              aria-label="Select monitored sessions"
            >
              {connectedTabs.map((tab) => {
                const snapshot = snapshots[tab.connectionId];
                const metrics = freshestMetrics(
                  snapshot?.metrics,
                  tab.resourceMetrics,
                );
                const status = resolveHealthStatus(snapshot, metrics);
                const selected = selectedServerKeys.includes(tab.serverKey);

                return (
                  <button
                    key={tab.serverKey}
                    className={`health-session-row ${selected ? "is-selected" : ""}`}
                    onClick={() => toggleSelectedServer(tab.serverKey)}
                    title={
                      selected
                        ? "Monitored. Click to remove from health checks."
                        : "Click to monitor this session."
                    }
                  >
                    <span
                      className={`health-select-box ${selected ? "is-selected" : ""}`}
                    >
                      {selected ? <CheckCircle2 size={12} /> : null}
                    </span>
                    <span className="health-session-text">
                      <strong>{tab.title}</strong>
                      <small>
                        {formatSessionEndpoint(
                          tab.session.host,
                          tab.session.port,
                        )}
                      </small>
                    </span>
                    <span className={`health-status-dot ${status}`} />
                  </button>
                );
              })}
            </section>

            <section className="health-card-list" aria-label="Health results">
              {selectedTabs.map((tab) => (
                <HealthCard
                  key={tab.serverKey}
                  tab={tab}
                  snapshot={snapshots[tab.connectionId]}
                />
              ))}
            </section>
          </>
        )}
      </div>

      <div className="panel-note health-note">
        <ActivitySquare size={15} />
        <span>These SSH metrics are Live and read-only.</span>
      </div>

      <style>{`
        .health-panel {
          min-height: 0;
          flex: 1;
          display: flex;
          flex-direction: column;
          background: var(--bg-sidebar);
        }

        .health-header h2 {
          max-width: 190px;
          overflow: hidden;
          text-overflow: ellipsis;
          white-space: nowrap;
        }

        .health-icon-button {
          width: 32px;
          height: 32px;
          display: grid;
          place-items: center;
          border: 1px solid var(--border-subtle);
          border-radius: 4px;
          background: var(--surface-container-low);
          color: var(--on-surface-variant);
          cursor: pointer;
        }

        .health-icon-button:hover:not(:disabled) {
          border-color: rgba(163, 201, 255, 0.45);
          color: var(--primary);
        }

        .health-icon-button:disabled {
          opacity: 0.45;
          cursor: not-allowed;
        }

        .health-body {
          min-height: 0;
          flex: 1;
          overflow: auto;
          padding: 12px;
        }

        .health-empty {
          min-height: 180px;
          display: flex;
          flex-direction: column;
          align-items: center;
          justify-content: center;
          gap: 10px;
          text-align: center;
          color: var(--outline);
        }

        .health-empty strong {
          color: var(--on-surface);
        }

        .health-empty span {
          max-width: 260px;
          font-size: 12px;
          line-height: 1.45;
        }

        .health-summary-grid {
          display: grid;
          grid-template-columns: repeat(4, minmax(0, 1fr));
          gap: 6px;
          margin-bottom: 10px;
        }

        .health-summary-tile {
          min-width: 0;
          display: grid;
          gap: 2px;
          padding: 9px 7px;
          border: 1px solid var(--border-subtle);
          border-radius: 5px;
          background: var(--surface-container-low);
        }

        .health-summary-tile strong {
          color: var(--on-surface);
          font-family: "JetBrains Mono", Consolas, monospace;
          font-size: 17px;
          line-height: 1;
        }

        .health-summary-tile span {
          overflow: hidden;
          color: var(--outline);
          font-size: 10px;
          text-overflow: ellipsis;
          white-space: nowrap;
        }

        .health-summary-tile.healthy { border-color: rgba(63, 185, 80, 0.35); }
        .health-summary-tile.warning { border-color: rgba(210, 153, 34, 0.4); }
        .health-summary-tile.critical { border-color: rgba(248, 81, 73, 0.44); }
        .health-summary-tile.offline { border-color: rgba(138, 145, 158, 0.36); }

        .health-controls {
          display: grid;
          grid-template-columns: minmax(0, 1fr);
          gap: 8px;
          margin-bottom: 10px;
        }

        .health-toggle {
          min-height: 34px;
          display: flex;
          align-items: center;
          gap: 7px;
          border: 1px solid var(--border-subtle);
          border-radius: 5px;
          background: var(--surface-container-lowest);
          color: var(--on-surface-variant);
          font-size: 11px;
          justify-content: flex-start;
          padding: 0 9px;
          cursor: pointer;
        }

        .health-toggle-track {
          width: 30px;
          height: 16px;
          padding: 2px;
          display: inline-flex;
          align-items: center;
          border-radius: 999px;
          background: rgba(139, 148, 158, 0.34);
          transition: background 140ms ease;
        }

        .health-toggle-thumb {
          width: 12px;
          height: 12px;
          border-radius: 999px;
          background: var(--outline);
          transition: transform 140ms ease, background 140ms ease;
        }

        .health-toggle.is-on {
          border-color: rgba(63, 185, 80, 0.38);
          color: var(--success);
        }

        .health-toggle.is-on .health-toggle-track {
          background: rgba(63, 185, 80, 0.34);
        }

        .health-toggle.is-on .health-toggle-thumb {
          transform: translateX(14px);
          background: var(--success);
        }

        .health-selector {
          display: grid;
          gap: 6px;
          margin-bottom: 12px;
        }

        .health-session-row {
          min-width: 0;
          min-height: 46px;
          display: grid;
          grid-template-columns: 20px minmax(0, 1fr) 12px;
          align-items: center;
          gap: 9px;
          padding: 8px 10px;
          border: 1px solid var(--border-subtle);
          border-radius: 5px;
          background: var(--surface-container-low);
          color: var(--on-surface-variant);
          cursor: pointer;
          text-align: left;
        }

        .health-session-row.is-selected {
          border-color: rgba(163, 201, 255, 0.42);
          background: rgba(88, 166, 255, 0.08);
        }

        .health-session-row:hover {
          border-color: rgba(163, 201, 255, 0.38);
        }

        .health-select-box {
          width: 18px;
          height: 18px;
          display: grid;
          place-items: center;
          border: 1px solid var(--outline-variant);
          border-radius: 4px;
          color: var(--primary);
          background: var(--surface-container-lowest);
        }

        .health-select-box.is-selected {
          border-color: rgba(163, 201, 255, 0.55);
          background: rgba(88, 166, 255, 0.16);
        }

        .health-session-text {
          min-width: 0;
          display: grid;
          gap: 2px;
        }

        .health-session-text strong,
        .health-session-text small {
          min-width: 0;
          overflow: hidden;
          text-overflow: ellipsis;
          white-space: nowrap;
        }

        .health-session-text strong {
          color: var(--on-surface);
          font-size: 13px;
        }

        .health-session-text small {
          color: var(--outline);
          font-family: "JetBrains Mono", Consolas, monospace;
          font-size: 10.5px;
        }

        .health-status-dot {
          width: 9px;
          height: 9px;
          border-radius: 999px;
          background: var(--outline);
        }

        .health-status-dot.healthy { background: var(--success); box-shadow: 0 0 8px rgba(63, 185, 80, 0.65); }
        .health-status-dot.warning { background: var(--warning); box-shadow: 0 0 8px rgba(210, 153, 34, 0.65); }
        .health-status-dot.critical { background: var(--danger); box-shadow: 0 0 8px rgba(248, 81, 73, 0.62); }
        .health-status-dot.checking { background: var(--primary); }
        .health-status-dot.offline { background: var(--outline); }

        .health-card-list {
          display: grid;
          gap: 10px;
        }

        .server-health-card {
          overflow: hidden;
          border: 1px solid var(--border-subtle);
          border-left-width: 3px;
          border-radius: 6px;
          background: var(--surface-container-low);
        }

        .server-health-card.healthy { border-left-color: var(--success); }
        .server-health-card.warning { border-left-color: var(--warning); }
        .server-health-card.critical { border-left-color: var(--danger); }
        .server-health-card.checking { border-left-color: var(--primary); }
        .server-health-card.offline { border-left-color: var(--outline); }

        .health-card-top {
          display: grid;
          grid-template-columns: 20px minmax(0, 1fr) auto;
          align-items: center;
          gap: 9px;
          padding: 10px;
          border-bottom: 1px solid var(--border-subtle);
          background: var(--surface-container-lowest);
        }

        .health-card-title {
          min-width: 0;
          display: grid;
          gap: 2px;
        }

        .health-card-title strong,
        .health-card-title span {
          min-width: 0;
          overflow: hidden;
          text-overflow: ellipsis;
          white-space: nowrap;
        }

        .health-card-title strong {
          color: var(--on-surface);
          font-size: 13px;
        }

        .health-card-title span {
          color: var(--outline);
          font-family: "JetBrains Mono", Consolas, monospace;
          font-size: 10.5px;
        }

        .health-state-label {
          min-height: 22px;
          display: inline-flex;
          align-items: center;
          padding: 0 7px;
          border-radius: 4px;
          border: 1px solid var(--outline-variant);
          color: var(--on-surface-variant);
          font-family: "JetBrains Mono", Consolas, monospace;
          font-size: 10px;
          font-weight: 800;
          letter-spacing: 0.06em;
          text-transform: uppercase;
        }

        .health-state-label.healthy { border-color: rgba(63, 185, 80, 0.36); color: var(--success); }
        .health-state-label.warning { border-color: rgba(210, 153, 34, 0.42); color: var(--warning); }
        .health-state-label.critical { border-color: rgba(248, 81, 73, 0.45); color: #ffb4ab; }
        .health-state-label.checking { border-color: rgba(163, 201, 255, 0.4); color: var(--primary); }

        .health-metric-stack {
          display: grid;
          gap: 8px;
          padding: 10px;
        }

        .health-meter {
          display: grid;
          grid-template-columns: 58px minmax(0, 1fr) 44px;
          align-items: center;
          gap: 7px;
        }

        .health-meter-label {
          min-width: 0;
          display: inline-flex;
          align-items: center;
          gap: 5px;
          color: var(--outline);
          font-size: 10.5px;
          font-weight: 700;
        }

        .health-meter-track {
          position: relative;
          height: 7px;
          overflow: hidden;
          border-radius: 999px;
          background: rgba(89, 104, 125, 0.38);
        }

        .health-meter-fill {
          position: absolute;
          inset: 0 auto 0 0;
          min-width: 2px;
          border-radius: inherit;
          transition: width 180ms ease;
        }

        .health-meter-fill.normal { background: linear-gradient(90deg, #38bdf8, #22d3ee); }
        .health-meter-fill.warning { background: linear-gradient(90deg, #f59e0b, #facc15); }
        .health-meter-fill.critical { background: linear-gradient(90deg, #ef4444, #fb7185); }
        .health-meter-fill.unknown { background: rgba(138, 145, 158, 0.42); }

        .health-meter-value {
          text-align: right;
          color: var(--on-surface);
          font-family: "JetBrains Mono", Consolas, monospace;
          font-size: 11px;
          font-weight: 800;
        }

        .health-detail-grid {
          display: grid;
          grid-template-columns: repeat(2, minmax(0, 1fr));
          gap: 1px;
          background: var(--border-subtle);
        }

        .health-detail {
          min-width: 0;
          display: grid;
          align-content: start;
          gap: 3px;
          padding: 8px 9px;
          background: var(--bg-panel);
        }

        .health-detail span,
        .health-detail strong {
          min-width: 0;
          overflow: hidden;
          text-overflow: ellipsis;
          white-space: nowrap;
        }

        .health-detail span {
          display: inline-flex;
          align-items: center;
          gap: 5px;
          color: var(--outline);
          font-size: 10px;
        }

        .health-detail strong {
          color: var(--on-surface);
          font-family: "JetBrains Mono", Consolas, monospace;
          font-size: 11px;
        }

        .health-detail .health-network-label {
          white-space: normal;
        }

        .health-network-label svg {
          flex: 0 0 auto;
        }

        .health-network-totals {
          display: grid;
          gap: 3px;
          margin: 0;
        }

        .health-network-totals div {
          display: flex;
          flex-wrap: wrap;
          align-items: baseline;
          justify-content: space-between;
          column-gap: 4px;
        }

        .health-network-totals dt {
          color: var(--outline);
          font-size: 10px;
        }

        .health-network-totals dd {
          margin: 0;
        }

        .health-error {
          display: flex;
          align-items: flex-start;
          gap: 7px;
          padding: 8px 10px;
          border-top: 1px solid rgba(248, 81, 73, 0.25);
          color: #ffb4ab;
          background: rgba(248, 81, 73, 0.08);
          font-size: 11px;
          line-height: 1.4;
        }

        .health-card-footer {
          display: flex;
          justify-content: space-between;
          gap: 10px;
          padding: 7px 10px;
          border-top: 1px solid var(--border-subtle);
          color: var(--outline);
          background: var(--surface-container-lowest);
          font-family: "JetBrains Mono", Consolas, monospace;
          font-size: 10px;
        }

        .health-card-footer span {
          min-width: 0;
          overflow: hidden;
          text-overflow: ellipsis;
          white-space: nowrap;
        }

        .health-note {
          align-items: flex-start;
        }

        .spin {
          animation: spin 1s linear infinite;
        }

        @keyframes spin {
          from { transform: rotate(0deg); }
          to { transform: rotate(360deg); }
        }
      `}</style>
    </section>
  );
}

function HealthCard({
  tab,
  snapshot,
}: {
  tab: ConnectedServerTab;
  snapshot?: HealthSnapshot;
}): JSX.Element {
  const metrics = freshestMetrics(snapshot?.metrics, tab.resourceMetrics);
  const status = resolveHealthStatus(snapshot, metrics);
  const icon = statusIcon(status);
  const loadAvg = metrics?.loadAvg ?? [0, 0, 0];
  const cpuCount = Math.max(1, metrics?.cpuCount ?? 1);
  const hasLoadMetrics = Boolean(metrics?.loadAvg);
  const hasDiskMetrics =
    typeof metrics?.diskRootPercent === "number" &&
    typeof metrics?.diskRootTotalMb === "number" &&
    metrics.diskRootTotalMb > 0;
  const hasSwapMetrics = typeof metrics?.swapTotalMb === "number";
  const hasProcessMetrics =
    typeof metrics?.processCount === "number" ||
    typeof metrics?.loggedInUsers === "number";
  const loadPressure = hasLoadMetrics
    ? Math.min(100, (loadAvg[0] / cpuCount) * 100)
    : undefined;
  const diskPercent = hasDiskMetrics ? metrics.diskRootPercent : undefined;
  const swapPercent = metrics?.swapPercent ?? 0;
  const liveLatencyMs = snapshot?.sampleLatencyMs ?? tab.latencyMs;

  return (
    <article className={`server-health-card ${status}`}>
      <header className="health-card-top">
        {icon}
        <span className="health-card-title">
          <strong>{tab.title}</strong>
          <span>
            {metrics?.hostname || tab.session.host} -{" "}
            {tab.session.username || "runtime user"}
          </span>
        </span>
        <span className={`health-state-label ${status}`}>{status}</span>
      </header>

      {metrics ? (
        <>
          <div className="health-metric-stack">
            <Meter
              label="CPU"
              icon={<Cpu size={12} />}
              percent={metrics.cpuPercent}
            />
            <Meter
              label="RAM"
              icon={<MemoryStick size={12} />}
              percent={metrics.memoryPercent}
              title={formatMbPair(metrics.memoryUsedMb, metrics.memoryTotalMb)}
            />
            <Meter
              label="Disk"
              icon={<HardDrive size={12} />}
              percent={diskPercent}
              available={hasDiskMetrics}
              title={formatMbPair(
                metrics.diskRootUsedMb,
                metrics.diskRootTotalMb,
              )}
            />
            <Meter
              label="Load"
              icon={<Gauge size={12} />}
              percent={loadPressure}
              available={hasLoadMetrics}
              title={`${loadAvg.map((value) => value.toFixed(2)).join(" ")} / ${cpuCount} CPU`}
            />
          </div>

          <div className="health-detail-grid">
            <Detail
              icon={<Clock3 size={11} />}
              label="Uptime"
              value={formatUptime(metrics.uptimeSeconds)}
            />
            <Detail
              icon={<Signal size={11} />}
              label="SSH Latency"
              value={liveLatencyMs !== undefined ? `${liveLatencyMs} ms` : "--"}
            />
            <Detail
              icon={<Users size={11} />}
              label="Users / Procs"
              value={
                hasProcessMetrics
                  ? `${metrics.loggedInUsers ?? 0} / ${metrics.processCount ?? 0}`
                  : "--"
              }
            />
            <Detail
              icon={<MemoryStick size={11} />}
              label="Swap"
              value={
                hasSwapMetrics
                  ? metrics.swapTotalMb
                    ? `${Math.round(swapPercent)}%`
                    : "none"
                  : "--"
              }
            />
            <div className="health-detail" title="Total network data received and sent by the server">
              <span className="health-network-label"><Network size={11} /> Network totals</span>
              <dl className="health-network-totals">
                <div>
                  <dt>Received</dt>
                  <dd><strong>{metrics.networkRxBytes === undefined ? "--" : formatBytes(metrics.networkRxBytes)}</strong></dd>
                </div>
                <div>
                  <dt>Sent</dt>
                  <dd><strong>{metrics.networkTxBytes === undefined ? "--" : formatBytes(metrics.networkTxBytes)}</strong></dd>
                </div>
              </dl>
            </div>
            <Detail
              icon={<Route size={11} />}
              label="Route"
              value={routeLabel(tab)}
            />
          </div>
        </>
      ) : (
        <div className="health-metric-stack">
          <div className="health-error">
            <Loader2 size={13} className="spin" />
            Waiting for the first health sample.
          </div>
        </div>
      )}

      {snapshot?.error ? (
        <div className="health-error">
          <AlertTriangle size={13} />
          <span>{snapshot.error}</span>
        </div>
      ) : null}

      <footer className="health-card-footer">
        <span>
          {formatSampleTime(snapshot?.lastCheck ?? metrics?.sampledAt)}
        </span>
        <span>{formatSessionEndpoint(tab.session.host, tab.session.port)}</span>
      </footer>
    </article>
  );
}

function SummaryTile({
  label,
  value,
  status,
}: {
  label: string;
  value: number;
  status: HealthStatus;
}): JSX.Element {
  return (
    <div className={`health-summary-tile ${status}`}>
      <strong>{value}</strong>
      <span>{label}</span>
    </div>
  );
}

function Meter({
  label,
  icon,
  percent,
  title,
  available = true,
}: {
  label: string;
  icon: JSX.Element;
  percent?: number;
  title?: string;
  available?: boolean;
}): JSX.Element {
  const safePercent =
    available && typeof percent === "number" && Number.isFinite(percent)
      ? Math.max(0, Math.min(100, percent))
      : 0;
  const tone = !available
    ? "unknown"
    : safePercent >= 90
      ? "critical"
      : safePercent >= 75
        ? "warning"
        : "normal";

  return (
    <div
      className="health-meter"
      title={
        available
          ? (title ?? `${label} ${formatPercent(safePercent)}`)
          : `${label} not reported yet`
      }
    >
      <span className="health-meter-label">
        {icon}
        {label}
      </span>
      <span className="health-meter-track">
        <span
          className={`health-meter-fill ${tone}`}
          style={{ width: `${safePercent}%` }}
        />
      </span>
      <span className="health-meter-value">
        {available ? formatPercent(safePercent) : "--"}
      </span>
    </div>
  );
}

function Detail({
  icon,
  label,
  value,
}: {
  icon: JSX.Element;
  label: string;
  value: string;
}): JSX.Element {
  return (
    <div className="health-detail" title={`${label}: ${value}`}>
      <span>
        {icon}
        {label}
      </span>
      <strong>{value}</strong>
    </div>
  );
}

function classifyHealth(metrics: SSHResourceMetrics): HealthStatus {
  const cpu = metrics.cpuPercent;
  const memory = metrics.memoryPercent;
  const disk = metrics.diskRootPercent ?? 0;
  const swap = metrics.swapPercent ?? 0;
  const cpuCount = Math.max(1, metrics.cpuCount ?? 1);
  const loadPressure = ((metrics.loadAvg?.[0] ?? 0) / cpuCount) * 100;

  if (cpu >= 95 || memory >= 92 || disk >= 95 || loadPressure >= 200) {
    return "critical";
  }

  if (
    cpu >= 85 ||
    memory >= 80 ||
    disk >= 85 ||
    loadPressure >= 125 ||
    swap >= 50
  ) {
    return "warning";
  }

  return "healthy";
}

function resolveHealthStatus(
  snapshot: HealthSnapshot | undefined,
  metrics: SSHResourceMetrics | undefined,
): HealthStatus {
  if (snapshot?.status === "offline" && !metrics) {
    return "offline";
  }

  if (metrics) {
    return classifyHealth(metrics);
  }

  return snapshot?.status ?? "checking";
}

function freshestMetrics(
  snapshotMetrics: SSHResourceMetrics | undefined,
  tabMetrics: SSHResourceMetrics | undefined,
): SSHResourceMetrics | undefined {
  if (!snapshotMetrics) {
    return tabMetrics;
  }
  if (!tabMetrics) {
    return snapshotMetrics;
  }

  const snapshotTime = Date.parse(snapshotMetrics.sampledAt);
  const tabTime = Date.parse(tabMetrics.sampledAt);
  if (Number.isNaN(snapshotTime) || Number.isNaN(tabTime)) {
    return snapshotMetrics;
  }

  return tabTime > snapshotTime ? tabMetrics : snapshotMetrics;
}

function isFreshMetrics(
  metrics: SSHResourceMetrics | undefined,
  maxAgeMs: number,
): metrics is SSHResourceMetrics {
  if (!metrics) {
    return false;
  }

  const sampledAt = Date.parse(metrics.sampledAt);
  return Number.isFinite(sampledAt) && Date.now() - sampledAt <= maxAgeMs;
}

function statusIcon(status: HealthStatus): JSX.Element {
  switch (status) {
    case "healthy":
      return <CheckCircle2 size={17} color="var(--success)" />;
    case "warning":
      return <AlertTriangle size={17} color="var(--warning)" />;
    case "critical":
      return <AlertTriangle size={17} color="var(--danger)" />;
    case "offline":
      return <WifiOff size={17} color="var(--outline)" />;
    case "checking":
    default:
      return <Loader2 size={17} className="spin" color="var(--primary)" />;
  }
}

function formatPercent(value: number): string {
  return `${Math.round(value)}%`;
}

function formatMbPair(used?: number, total?: number): string {
  if (!total) {
    return "--";
  }

  return `${formatBytes((used ?? 0) * 1024 * 1024)} / ${formatBytes(total * 1024 * 1024)}`;
}

function formatBytes(bytes?: number): string {
  const value = Math.max(0, bytes ?? 0);
  if (value === 0) {
    return "0 B";
  }

  const units = ["B", "KB", "MB", "GB", "TB"];
  const index = Math.min(
    units.length - 1,
    Math.floor(Math.log(value) / Math.log(1024)),
  );
  return `${(value / 1024 ** index).toFixed(index === 0 ? 0 : 1)} ${units[index]}`;
}

function formatUptime(seconds?: number): string {
  if (!seconds || seconds < 0) {
    return "--";
  }

  const days = Math.floor(seconds / 86400);
  const hours = Math.floor((seconds % 86400) / 3600);
  const minutes = Math.floor((seconds % 3600) / 60);

  if (days > 0) {
    return `${days}d ${hours}h`;
  }
  if (hours > 0) {
    return `${hours}h ${minutes}m`;
  }
  return `${minutes}m`;
}

function formatSampleTime(value?: string): string {
  if (!value) {
    return "Not sampled yet";
  }

  const date = new Date(value);
  if (Number.isNaN(date.getTime())) {
    return "Sample time unknown";
  }

  return `Last Checked: ${date.toLocaleTimeString()}`;
}

function routeLabel(tab: ConnectedServerTab): string {
  const route = tab.session.networkRoute;
  if (!route) {
    return "OS default";
  }

  if (route.kind === "lan") {
    return route.interfaceName ? `LAN ${route.interfaceName}` : "LAN";
  }

  return "OS default";
}

function formatSessionEndpoint(host: string, port: number): string {
  return port === 22 ? host : `${host}:${port}`;
}

function loadHealthPreferences(): HealthPreferences {
  try {
    const parsed = JSON.parse(
      localStorage.getItem(healthPrefsKey) ?? "",
    ) as Partial<HealthPreferences>;
    const refreshIntervalSeconds = refreshIntervals.includes(
      Number(parsed.refreshIntervalSeconds),
    )
      ? Number(parsed.refreshIntervalSeconds)
      : 10;

    return {
      autoRefresh: parsed.autoRefresh !== false,
      refreshIntervalSeconds,
    };
  } catch {
    return {
      autoRefresh: true,
      refreshIntervalSeconds: 10,
    };
  }
}

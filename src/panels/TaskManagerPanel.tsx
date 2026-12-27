import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  ActivitySquare,
  AlertTriangle,
  ChevronDown,
  Crosshair,
  Cpu,
  MemoryStick,
  RefreshCw,
  Search,
  Server,
  ShieldAlert,
  Square,
  Zap,
} from "lucide-react";
import type { SSHProcessInfo, SSHProcessList, SSHProcessSignal, SSHProcessSortKey } from "../host/types";
import type { TerminalTabState } from "../types";

type ConnectedTaskTab = TerminalTabState & { connectionId: string };
type SnapshotStatus = "idle" | "loading" | "ready" | "error";

interface TaskSnapshot {
  status: SnapshotStatus;
  data?: SSHProcessList;
  error?: string;
}

interface TaskManagerPanelProps {
  terminalTabs: TerminalTabState[];
  activeTerminalTab?: TerminalTabState;
  onAuditProcessSignal: (command: string, connectionId: string) => void;
}

const processLimit = 120;
const autoRefreshMs = 5000;

export function TaskManagerPanel({
  terminalTabs,
  activeTerminalTab,
  onAuditProcessSignal,
}: TaskManagerPanelProps): JSX.Element {
  const [selectedConnectionId, setSelectedConnectionId] = useState("");
  const [snapshots, setSnapshots] = useState<Record<string, TaskSnapshot>>({});
  const [query, setQuery] = useState("");
  const [sortBy, setSortBy] = useState<SSHProcessSortKey>("cpu");
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [followActiveTab, setFollowActiveTab] = useState(true);
  const [targetMenuOpen, setTargetMenuOpen] = useState(false);
  const [notice, setNotice] = useState("");
  const [signallingPid, setSignallingPid] = useState<number | null>(null);
  const targetMenuRef = useRef<HTMLDivElement | null>(null);

  const connectedTabs = useMemo(
    () => terminalTabs.filter(isConnectedSshTab),
    [terminalTabs],
  );
  const connectedKey = useMemo(
    () => connectedTabs.map((tab) => `${tab.id}:${tab.connectionId}`).join("|"),
    [connectedTabs],
  );

  useEffect(() => {
    const available = new Set(connectedTabs.map((tab) => tab.connectionId));
    setSnapshots((current) => {
      const next: Record<string, TaskSnapshot> = {};
      for (const [connectionId, snapshot] of Object.entries(current)) {
        if (available.has(connectionId)) {
          next[connectionId] = snapshot;
        }
      }
      return next;
    });

    setSelectedConnectionId((current) => {
      const activeConnected = activeTerminalTab && isConnectedSshTab(activeTerminalTab)
        ? activeTerminalTab.connectionId
        : undefined;
      if (followActiveTab && activeConnected && available.has(activeConnected)) {
        return activeConnected;
      }

      if (current && available.has(current)) {
        return current;
      }

      return activeConnected ?? connectedTabs[0]?.connectionId ?? "";
    });
  }, [activeTerminalTab, connectedKey, connectedTabs, followActiveTab]);

  const selectedTab = useMemo(
    () => connectedTabs.find((tab) => tab.connectionId === selectedConnectionId),
    [connectedTabs, selectedConnectionId],
  );
  const selectedSnapshot = selectedConnectionId ? snapshots[selectedConnectionId] : undefined;
  const selectedMetrics = selectedTab?.resourceMetrics;
  const selectedTabIndex = selectedTab
    ? connectedTabs.findIndex((tab) => tab.connectionId === selectedTab.connectionId)
    : -1;
  const selectedTargetLabel = selectedTab
    ? formatTaskTargetLabel(selectedTab, Math.max(0, selectedTabIndex), activeTerminalTab?.id)
    : "Select SSH tab";

  const refreshTab = useCallback(
    async (tab: ConnectedTaskTab): Promise<void> => {
      setSnapshots((current) => ({
        ...current,
        [tab.connectionId]: {
          ...current[tab.connectionId],
          status: "loading",
          error: undefined,
        },
      }));

      try {
        const data = await window.shellx.session.processes({
          connectionId: tab.connectionId,
          limit: processLimit,
          sortBy,
        });
        setSnapshots((current) => ({
          ...current,
          [tab.connectionId]: {
            status: "ready",
            data,
          },
        }));
      } catch (error) {
        setSnapshots((current) => ({
          ...current,
          [tab.connectionId]: {
            ...current[tab.connectionId],
            status: "error",
            error: error instanceof Error ? error.message : "Remote process list unavailable.",
          },
        }));
      }
    },
    [sortBy],
  );

  const refreshSelected = useCallback(async (): Promise<void> => {
    if (!selectedTab) {
      return;
    }
    await refreshTab(selectedTab);
  }, [refreshTab, selectedTab]);

  useEffect(() => {
    if (!selectedTab) {
      return;
    }

    void refreshTab(selectedTab);
  }, [refreshTab, selectedTab?.connectionId]);

  useEffect(() => {
    if (!autoRefresh || !selectedTab) {
      return undefined;
    }

    const tab = selectedTab;
    const timer = window.setInterval(() => {
      void refreshTab(tab);
    }, autoRefreshMs);
    return () => window.clearInterval(timer);
  }, [autoRefresh, refreshTab, selectedTab?.connectionId]);

  useEffect(() => {
    if (!notice) {
      return undefined;
    }

    const timer = window.setTimeout(() => setNotice(""), 3500);
    return () => window.clearTimeout(timer);
  }, [notice]);

  useEffect(() => {
    if (!targetMenuOpen) {
      return undefined;
    }

    const closeOnOutsideClick = (event: MouseEvent): void => {
      if (!targetMenuRef.current?.contains(event.target as Node)) {
        setTargetMenuOpen(false);
      }
    };
    const closeOnEscape = (event: KeyboardEvent): void => {
      if (event.key === "Escape") {
        setTargetMenuOpen(false);
      }
    };

    document.addEventListener("mousedown", closeOnOutsideClick);
    document.addEventListener("keydown", closeOnEscape);
    return () => {
      document.removeEventListener("mousedown", closeOnOutsideClick);
      document.removeEventListener("keydown", closeOnEscape);
    };
  }, [targetMenuOpen]);

  const filteredProcesses = useMemo(() => {
    const processList = selectedSnapshot?.data?.processes ?? [];
    const needle = query.trim().toLowerCase();
    if (!needle) {
      return processList;
    }

    return processList.filter((process) =>
      [
        String(process.pid),
        String(process.ppid ?? ""),
        process.user,
        process.state,
        process.commandName,
        process.command,
      ].some((field) => field.toLowerCase().includes(needle)),
    );
  }, [query, selectedSnapshot?.data?.processes]);

  const signalProcess = async (process: SSHProcessInfo, signal: SSHProcessSignal): Promise<void> => {
    if (!selectedTab) {
      return;
    }
    const signalLabel = signal === "KILL" ? "force kill" : "terminate";
    const warning = signal === "KILL"
      ? "SIGKILL cannot be trapped by the process and may leave partial work behind."
      : "SIGTERM asks the process to exit cleanly.";
    const confirmed = await window.shellx.dialog.confirm(
      `${signalLabel.toUpperCase()} PID ${process.pid} (${process.commandName}) on ${selectedTab.title}?\n\n${warning}`,
    );
    if (!confirmed) {
      return;
    }

    setSignallingPid(process.pid);
    try {
      const result = await window.shellx.session.killProcess({
        connectionId: selectedTab.connectionId,
        pid: process.pid,
        signal,
      });
      onAuditProcessSignal(`kill -${signal} ${process.pid}`, selectedTab.connectionId);
      setNotice(result.message);
      await refreshTab(selectedTab);
    } catch (error) {
      setNotice(error instanceof Error ? error.message : `Could not ${signalLabel} PID ${process.pid}.`);
    } finally {
      setSignallingPid(null);
    }
  };

  return (
    <section className="task-manager-panel" aria-label="Remote task manager">
      <header className="sidebar-header task-manager-header">
        <div>
          <p className="section-kicker">Task Manager</p>
          <h2>
            {connectedTabs.length > 0
              ? `${connectedTabs.length} SSH tab${connectedTabs.length === 1 ? "" : "s"} live`
              : "No active SSH tabs"}
          </h2>
        </div>
        <button
          className="health-icon-button"
          onClick={() => void refreshSelected()}
          disabled={!selectedTab || selectedSnapshot?.status === "loading"}
          title="Refresh selected task list"
        >
          <RefreshCw size={15} className={selectedSnapshot?.status === "loading" ? "spin" : ""} />
        </button>
      </header>

      {connectedTabs.length === 0 ? (
        <div className="task-empty-state">
          <ActivitySquare size={28} />
          <strong>No connected SSH sessions</strong>
          <span>Open an SSH terminal tab to inspect live server processes.</span>
        </div>
      ) : (
        <>
          <div className="task-target-panel" aria-label="Connected SSH target">
            <div className="task-target-select-row">
              <div className="task-target-picker" ref={targetMenuRef}>
                <span>Monitor</span>
                <button
                  type="button"
                  className="task-target-trigger"
                  onClick={() => setTargetMenuOpen((open) => !open)}
                  aria-haspopup="listbox"
                  aria-expanded={targetMenuOpen}
                  title={selectedTargetLabel}
                >
                  <span>{selectedTargetLabel}</span>
                  <ChevronDown size={14} />
                </button>
                {targetMenuOpen && (
                  <div className="task-target-menu" role="listbox" aria-label="Select SSH tab to monitor">
                    {connectedTabs.map((tab, index) => {
                      const label = formatTaskTargetLabel(tab, index, activeTerminalTab?.id);
                      const selected = tab.connectionId === selectedConnectionId;
                      return (
                        <button
                          key={tab.connectionId}
                          type="button"
                          className={`task-target-option ${selected ? "is-selected" : ""}`}
                          role="option"
                          aria-selected={selected}
                          onClick={() => {
                            setSelectedConnectionId(tab.connectionId);
                            setFollowActiveTab(false);
                            setTargetMenuOpen(false);
                          }}
                          title={label}
                        >
                          <strong>{index + 1}. {tab.title}</strong>
                          <small>
                            {tab.session.username || "runtime"}@{tab.session.host}
                            {tab.id === activeTerminalTab?.id ? " - active" : ""}
                          </small>
                        </button>
                      );
                    })}
                  </div>
                )}
              </div>
              <button
                type="button"
                className={`task-follow-button ${followActiveTab ? "is-active" : ""}`}
                onClick={() => {
                  const activeConnected = activeTerminalTab && isConnectedSshTab(activeTerminalTab)
                    ? activeTerminalTab.connectionId
                    : undefined;
                  setFollowActiveTab((current) => !current);
                  if (!followActiveTab && activeConnected) {
                    setSelectedConnectionId(activeConnected);
                  }
                }}
                title="Keep Task Manager locked to the currently active SSH terminal tab"
              >
                <Crosshair size={14} />
                Active
              </button>
            </div>

            {selectedTab && (
              <div className="task-target-summary">
                <Server size={16} />
                <span>
                  <strong>{selectedTab.title}</strong>
                  <small>
                    #{selectedTabIndex + 1} {selectedTab.session.username || "runtime"}@{selectedTab.session.host}:{selectedTab.session.port}
                    {selectedTab.id === activeTerminalTab?.id ? " - current terminal" : ""}
                  </small>
                </span>
                <em className={`task-follow-state ${followActiveTab ? "is-live" : ""}`}>
                  {followActiveTab ? "following active" : "pinned"}
                </em>
              </div>
            )}
          </div>

          <div className="task-summary-grid">
            <TaskMetric icon={<Cpu size={14} />} label="CPU" value={selectedMetrics ? formatPercent(selectedMetrics.cpuPercent) : "--"} />
            <TaskMetric icon={<MemoryStick size={14} />} label="RAM" value={selectedMetrics ? formatPercent(selectedMetrics.memoryPercent) : "--"} />
            <TaskMetric icon={<ActivitySquare size={14} />} label="Processes" value={formatNumber(selectedMetrics?.processCount)} />
            <TaskMetric icon={<Zap size={14} />} label="Load" value={selectedMetrics?.loadAvg ? selectedMetrics.loadAvg[0].toFixed(2) : "--"} />
          </div>

          <div className="task-controls">
            <label className="task-search">
              <Search size={14} />
              <input
                value={query}
                onChange={(event) => setQuery(event.target.value)}
                placeholder="Search pid, user, command..."
              />
            </label>
            <div className="task-control-row">
              <select value={sortBy} onChange={(event) => setSortBy(event.target.value as SSHProcessSortKey)}>
                <option value="cpu">Sort by CPU</option>
                <option value="memory">Sort by RAM</option>
              </select>
              <label className="task-toggle">
                <input
                  type="checkbox"
                  checked={autoRefresh}
                  onChange={(event) => setAutoRefresh(event.target.checked)}
                />
                <span>Live</span>
              </label>
            </div>
          </div>

          {notice && <div className="task-notice">{notice}</div>}
          {selectedSnapshot?.status === "error" && (
            <div className="task-error">
              <AlertTriangle size={14} />
              <span>{selectedSnapshot.error}</span>
            </div>
          )}

          <div className="task-process-header">
            <span>{filteredProcesses.length} shown</span>
            <span>{selectedSnapshot?.data ? formatSampleTime(selectedSnapshot.data.sampledAt) : "Not sampled"}</span>
          </div>

          <div className="task-process-table" role="table" aria-label="Remote processes">
            <div className="task-process-row is-heading" role="row">
              <span>Process</span>
              <span>Usage</span>
              <span>Action</span>
            </div>
            {selectedSnapshot?.status === "loading" && filteredProcesses.length === 0 ? (
              <div className="task-process-empty">Sampling remote processes...</div>
            ) : filteredProcesses.length === 0 ? (
              <div className="task-process-empty">No processes match the current filter.</div>
            ) : (
              filteredProcesses.map((process) => (
                <ProcessRow
                  key={`${selectedConnectionId}-${process.pid}-${process.commandName}`}
                  process={process}
                  sessionUsername={selectedTab?.session.username}
                  signallingPid={signallingPid}
                  onSignal={signalProcess}
                />
              ))
            )}
          </div>
        </>
      )}
    </section>
  );
}

function ProcessRow({
  process,
  sessionUsername,
  signallingPid,
  onSignal,
}: {
  process: SSHProcessInfo;
  sessionUsername?: string;
  signallingPid: number | null;
  onSignal: (process: SSHProcessInfo, signal: SSHProcessSignal) => Promise<void>;
}): JSX.Element {
  const protectedProcess = process.pid <= 1;
  const canSignal = canSignalProcess(process, sessionUsername);
  const busy = signallingPid === process.pid;
  const disabledReason = protectedProcess
    ? "Protected system PID"
    : !canSignal
      ? "Only root or the process owner can signal this process from ShellX"
      : undefined;

  return (
    <div className="task-process-row" role="row" title={process.command}>
      <span className="task-command">
        <strong>{process.commandName}</strong>
        <small>{process.command}</small>
      </span>
      <span className="task-process-meta">
        <span><b>PID</b>{process.pid}</span>
        <span><b>User</b>{process.user}</span>
        <span><b>State</b>{process.state}</span>
        <span><b>Time</b>{process.elapsed}</span>
      </span>
      <span className="task-usage-stack">
        <UsageBar label="CPU" value={process.cpuPercent} />
        <UsageBar label="RAM" value={process.memoryPercent} detail={formatKb(process.rssKb)} />
      </span>
      <span className="task-actions">
        <button
          type="button"
          onClick={() => void onSignal(process, "TERM")}
          disabled={protectedProcess || !canSignal || busy}
          title={disabledReason ?? "Terminate process with SIGTERM"}
        >
          <Square size={12} />
          TERM
        </button>
        <button
          type="button"
          className="is-danger"
          onClick={() => void onSignal(process, "KILL")}
          disabled={protectedProcess || !canSignal || busy}
          title={disabledReason ?? "Force kill process with SIGKILL"}
        >
          <ShieldAlert size={13} />
          KILL
        </button>
      </span>
    </div>
  );
}

function UsageBar({ label, value, detail }: { label: string; value: number; detail?: string }): JSX.Element {
  const width = Math.min(100, Math.max(0, value));
  return (
    <span className="task-usage-bar">
      <span>
        <b>{label}</b>
        <strong>{formatPercent(value)}</strong>
      </span>
      <em>
        <i style={{ width: `${width}%` }} />
      </em>
      {detail && <small>{detail}</small>}
    </span>
  );
}

function TaskMetric({ icon, label, value }: { icon: JSX.Element; label: string; value: string }): JSX.Element {
  return (
    <div className="task-metric">
      {icon}
      <span>{label}</span>
      <strong>{value}</strong>
    </div>
  );
}

function isConnectedSshTab(tab: TerminalTabState): tab is ConnectedTaskTab {
  return Boolean(
    tab.connectionId &&
    tab.status === "connected" &&
    (tab.session.connectionType ?? "ssh") === "ssh",
  );
}

function formatTaskTargetLabel(tab: ConnectedTaskTab, index: number, activeTabId: string | undefined): string {
  const username = tab.session.username || "runtime";
  const activeSuffix = tab.id === activeTabId ? " (active)" : "";
  return `${index + 1}. ${tab.title} - ${username}@${tab.session.host}${activeSuffix}`;
}

function formatPercent(value: number | undefined): string {
  if (typeof value !== "number" || !Number.isFinite(value)) {
    return "--";
  }

  return `${value.toFixed(value >= 10 ? 0 : 1)}%`;
}

function formatNumber(value: number | undefined): string {
  if (typeof value !== "number" || !Number.isFinite(value)) {
    return "--";
  }

  return String(Math.round(value));
}

function formatKb(value: number | undefined): string {
  if (typeof value !== "number" || !Number.isFinite(value) || value <= 0) {
    return "";
  }

  if (value >= 1024 * 1024) {
    return `${(value / (1024 * 1024)).toFixed(1)} GB`;
  }
  if (value >= 1024) {
    return `${(value / 1024).toFixed(0)} MB`;
  }
  return `${Math.round(value)} KB`;
}

function canSignalProcess(process: SSHProcessInfo, sessionUsername: string | undefined): boolean {
  const username = sessionUsername?.trim();
  if (!username) {
    return false;
  }
  if (username === "root") {
    return true;
  }

  return process.user === username;
}

function formatSampleTime(value: string): string {
  const timestamp = Date.parse(value);
  if (!Number.isFinite(timestamp)) {
    return "Unknown sample time";
  }

  return new Intl.DateTimeFormat(undefined, {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  }).format(timestamp);
}

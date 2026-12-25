import { useCallback, useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  ClipboardPaste,
  Clock,
  Copy,
  Play,
  Search,
  Server,
  ShieldAlert,
  TerminalSquare,
  XCircle,
} from "lucide-react";
import type { ConnectionType, EnvironmentName } from "../host/types";
import type { CommandAuditAction, TerminalTabState } from "../types";
import { serverTargetKey, type ConnectedServerTab } from "../terminal/server-targets";

interface BulkExecutorPanelProps {
  serverTabs: ConnectedServerTab[];
  activeTerminalTab?: TerminalTabState;
  selectedServerKeys: string[];
  onSelectedServerKeysChange: (
    setter: (previous: string[]) => string[],
  ) => void;
  onAuditCommand: (
    command: string,
    connectionId: string,
    action: CommandAuditAction,
    targetCount: number,
  ) => void;
}

interface BulkTerminalTarget {
  serverKey: string;
  connectionId: string;
  sessionName: string;
  title: string;
  host: string;
  username: string;
  environment: EnvironmentName;
  connectionType: ConnectionType;
}

interface BroadcastRecord {
  id: string;
  target: BulkTerminalTarget;
  command: string;
  status: "sent" | "failed";
  sentAt: number;
  bytes: number;
  error?: string;
}

interface CommandAssessment {
  level: "normal" | "warning" | "danger";
  title: string;
  detail: string;
}

const maxVisibleRecords = 200;

export function BulkExecutorPanel({
  serverTabs,
  activeTerminalTab,
  selectedServerKeys,
  onSelectedServerKeysChange,
  onAuditCommand,
}: BulkExecutorPanelProps): JSX.Element {
  const [records, setRecords] = useState<BroadcastRecord[]>([]);
  const [targetFilter, setTargetFilter] = useState("");
  const [command, setCommand] = useState("");
  const [reviewAccepted, setReviewAccepted] = useState(false);
  const [runToken, setRunToken] = useState("");
  const [submitError, setSubmitError] = useState<string | null>(null);

  const selectedTargetIds = useMemo(
    () => new Set(selectedServerKeys),
    [selectedServerKeys],
  );

  const connectedTargets = useMemo(
    () => serverTabs.map((tab): BulkTerminalTarget => ({
      serverKey: tab.serverKey,
      connectionId: tab.connectionId,
      sessionName: tab.session.name,
      title: tab.title,
      host: tab.session.host,
      username: tab.session.username,
      environment: tab.session.environment,
      connectionType: tab.session.connectionType ?? "ssh",
    })),
    [serverTabs],
  );

  const activeTargetKey = activeTerminalTab?.status === "connected" && activeTerminalTab.connectionId
    ? serverTargetKey(activeTerminalTab.session)
    : undefined;

  useEffect(() => {
    onSelectedServerKeysChange((previous) => {
      const validKeys = new Set(
        connectedTargets.map((target) => target.serverKey),
      );
      const next = new Set(previous.filter((key) => validKeys.has(key)));
      if (next.size === 0 && activeTargetKey && validKeys.has(activeTargetKey)) {
        next.add(activeTargetKey);
      }
      return setsEqual(new Set(previous), next) ? previous : Array.from(next);
    });
  }, [activeTargetKey, connectedTargets, onSelectedServerKeysChange]);

  const selectedTargets = useMemo(
    () =>
      connectedTargets.filter((target) =>
        selectedTargetIds.has(target.serverKey),
      ),
    [connectedTargets, selectedTargetIds],
  );

  const selectedFingerprint = useMemo(
    () =>
      selectedTargets
        .map((target) => target.connectionId)
        .sort()
        .join("|"),
    [selectedTargets],
  );

  const assessment = useMemo(
    () => assessCommand(command, selectedTargets),
    [command, selectedTargets],
  );

  const hasProductionTarget = selectedTargets.some(
    (target) => target.environment === "prod",
  );
  const requiresReview =
    Boolean(command.trim()) &&
    (selectedTargets.length > 1 ||
      hasProductionTarget ||
      assessment.level !== "normal");
  const requiresRunToken =
    Boolean(command.trim()) && assessment.level === "danger";
  const canBroadcast =
    Boolean(command.trim()) &&
    selectedTargets.length > 0 &&
    (!requiresReview || reviewAccepted) &&
    (!requiresRunToken || runToken.trim().toUpperCase() === "RUN");

  const filteredTargets = useMemo(() => {
    const query = targetFilter.trim().toLowerCase();
    if (!query) {
      return connectedTargets;
    }
    return connectedTargets.filter((target) => {
      return [
        target.title,
        target.sessionName,
        target.host,
        target.username,
        target.environment,
        target.connectionType,
      ]
        .join(" ")
        .toLowerCase()
        .includes(query);
    });
  }, [connectedTargets, targetFilter]);

  const successfulCount = records.filter(
    (record) => record.status === "sent",
  ).length;
  const failedCount = records.filter(
    (record) => record.status === "failed",
  ).length;

  useEffect(() => {
    setReviewAccepted(false);
    setRunToken("");
    setSubmitError(null);
  }, [command, selectedFingerprint]);

  const toggleTarget = useCallback(
    (serverKey: string) => {
      onSelectedServerKeysChange((previous) => {
        const next = new Set(previous);
        if (next.has(serverKey)) {
          next.delete(serverKey);
        } else {
          next.add(serverKey);
        }
        return Array.from(next);
      });
    },
    [onSelectedServerKeysChange],
  );

  const selectFilteredTargets = useCallback(() => {
    onSelectedServerKeysChange((previous) => {
      const next = new Set(previous);
      for (const target of filteredTargets) {
        next.add(target.serverKey);
      }
      return Array.from(next);
    });
  }, [filteredTargets, onSelectedServerKeysChange]);

  const selectActiveTarget = useCallback(() => {
    if (activeTargetKey) {
      onSelectedServerKeysChange(() => [activeTargetKey]);
    }
  }, [activeTargetKey, onSelectedServerKeysChange]);

  const clearSelectedTargets = useCallback(() => {
    onSelectedServerKeysChange(() => []);
  }, [onSelectedServerKeysChange]);

  const clearRecords = useCallback(() => {
    setRecords([]);
  }, []);

  const broadcastCommand = useCallback(
    (execute: boolean) => {
      if (!canBroadcast) {
        return;
      }

      const payload = buildTerminalPayload(command, execute);
      const sentAt = Date.now();
      const nextRecords: BroadcastRecord[] = [];

      for (const [index, target] of selectedTargets.entries()) {
        try {
          window.setTimeout(() => {
            window.shellx.terminal.sendInput(target.connectionId, payload);
          }, index * 15);
          nextRecords.push({
            id: crypto.randomUUID(),
            target,
            command,
            status: "sent",
            sentAt,
            bytes: payload.length,
          });
        } catch (error) {
          nextRecords.push({
            id: crypto.randomUUID(),
            target,
            command,
            status: "failed",
            sentAt,
            bytes: 0,
            error:
              error instanceof Error
                ? error.message
                : "Could not send terminal input.",
          });
        }
      }

      setRecords((previous) =>
        [...nextRecords, ...previous].slice(0, maxVisibleRecords),
      );
      if (nextRecords.some((record) => record.status === "failed")) {
        setSubmitError("Some terminals did not accept the broadcast input.");
        return;
      }
      for (const record of nextRecords) {
        onAuditCommand(
          record.command,
          record.target.connectionId,
          execute ? "executed" : "inserted",
          selectedTargets.length,
        );
      }
      setSubmitError(null);
      if (execute) {
        setCommand("");
      }
    },
    [canBroadcast, command, onAuditCommand, selectedTargets],
  );

  const copyRecordCommand = useCallback((record: BroadcastRecord) => {
    void window.shellx.clipboard.writeText(record.command);
  }, []);

  return (
    <div className="bulk-executor-panel">
      <div className="sidebar-header bulk-header">
        <div>
          <p className="section-kicker">Bulk Executor</p>
          <h2>
            {selectedTargets.length > 0
              ? `${selectedTargets.length} live terminal${selectedTargets.length === 1 ? "" : "s"}`
              : "No terminals selected"}
          </h2>
        </div>
        <span
          className={`sidebar-state ${selectedTargets.length > 0 ? "connected" : ""}`}
        >
          <TerminalSquare size={14} />
          Broadcast
        </span>
      </div>

      <div className="bulk-body">
        <section className="bulk-section">
          <div className="bulk-summary-grid">
            <span>
              <strong>{connectedTargets.length}</strong> active
            </span>
            <span>
              <strong>{selectedTargets.length}</strong> selected
            </span>
            <span>
              <strong>{failedCount}</strong> failed
            </span>
          </div>

          <div className="bulk-section-header">
            <span>Live Servers</span>
            <div className="bulk-header-actions">
              <button
                type="button"
                onClick={selectActiveTarget}
                disabled={!activeTargetKey}
                title="Select the active tab's server"
              >
                Active
              </button>
              <button
                type="button"
                onClick={selectFilteredTargets}
                disabled={filteredTargets.length === 0}
              >
                All shown
              </button>
              <button
                type="button"
                onClick={clearSelectedTargets}
                disabled={selectedTargets.length === 0}
              >
                Clear
              </button>
            </div>
          </div>

          <label className="bulk-search">
            <Search size={14} />
            <input
              value={targetFilter}
              onChange={(event) => setTargetFilter(event.target.value)}
              placeholder="Filter open terminals..."
            />
          </label>

          <div className="bulk-target-list">
            {filteredTargets.length === 0 ? (
              <div className="snippet-empty">
                <AlertTriangle size={17} />
                <span>No connected terminal tabs match this view.</span>
              </div>
            ) : (
              filteredTargets.map((target) => {
                const selected = selectedTargetIds.has(target.serverKey);
                return (
                  <label
                    key={target.serverKey}
                    className={`bulk-target-row ${selected ? "is-selected" : ""}`}
                  >
                    <input
                      type="checkbox"
                      checked={selected}
                      onChange={() => toggleTarget(target.serverKey)}
                    />
                    <Server size={16} />
                    <span className="bulk-target-text">
                      <strong>{target.title || target.sessionName}</strong>
                      <small>
                        {target.username ? `${target.username}@` : ""}
                        {target.host}
                      </small>
                    </span>
                    <span className={`bulk-env-chip env-${target.environment}`}>
                      {target.environment}
                    </span>
                  </label>
                );
              })
            )}
          </div>
        </section>

        <section className="bulk-section">
          <div className="bulk-section-header">
            <span>Terminal Input</span>
            <small>{command.length}/20000</small>
          </div>
          <textarea
            className="bulk-command-input"
            value={command}
            onChange={(event) => setCommand(event.target.value)}
            placeholder="ls -lrt"
            rows={5}
            spellCheck={false}
            onKeyDown={(event) => {
              if ((event.ctrlKey || event.metaKey) && event.key === "Enter") {
                event.preventDefault();
                broadcastCommand(true);
              }
            }}
          />

          <div className={`bulk-review bulk-review-${assessment.level}`}>
            {assessment.level === "danger" ? (
              <ShieldAlert size={16} />
            ) : assessment.level === "warning" ? (
              <AlertTriangle size={16} />
            ) : (
              <CheckCircle2 size={16} />
            )}
            <span>
              <strong>{assessment.title}</strong>
              <small>{assessment.detail}</small>
            </span>
          </div>

          {requiresReview && (
            <label className="bulk-toggle-line">
              <input
                type="checkbox"
                checked={reviewAccepted}
                onChange={(event) => setReviewAccepted(event.target.checked)}
              />
              <span>
                <strong>Targets and command reviewed</strong>
                <small>
                  {selectedTargets.length} terminal
                  {selectedTargets.length === 1 ? "" : "s"} will receive
                  identical input.
                </small>
              </span>
            </label>
          )}

          {requiresRunToken && (
            <label className="bulk-run-token">
              <span>Confirm destructive command</span>
              <input
                value={runToken}
                onChange={(event) => setRunToken(event.target.value)}
                placeholder="RUN"
              />
            </label>
          )}

          {submitError && (
            <div className="form-error bulk-submit-error">
              <AlertTriangle size={16} />
              <span>{submitError}</span>
            </div>
          )}

          <div className="bulk-action-row">
            <button
              type="button"
              className="bulk-execute-button secondary"
              disabled={!canBroadcast}
              onClick={() => broadcastCommand(false)}
            >
              <ClipboardPaste size={15} />
              Paste to {selectedTargets.length || 0}
            </button>
            <button
              type="button"
              className="bulk-execute-button"
              disabled={!canBroadcast}
              onClick={() => broadcastCommand(true)}
            >
              <Play size={15} />
              Execute on {selectedTargets.length || 0}
            </button>
          </div>
        </section>

        <section className="bulk-section bulk-job-section">
          <div className="bulk-section-header">
            <span>Dispatch Log</span>
            <div className="bulk-header-actions">
              <small>{successfulCount} sent</small>
              <button
                type="button"
                onClick={clearRecords}
                disabled={records.length === 0}
              >
                Clear
              </button>
            </div>
          </div>

          {records.length === 0 ? (
            <div className="snippet-empty">
              <Clock size={17} />
              <span>Your bulk executed commands history will appear here.</span>
            </div>
          ) : (
            <div className="bulk-job-list">
              {records.map((record) => (
                <article
                  key={record.id}
                  className={`bulk-job-row status-${record.status === "sent" ? "completed" : "error"}`}
                >
                  <div className="bulk-job-main">
                    <span className="bulk-job-status">
                      {record.status === "sent" ? (
                        <CheckCircle2 size={13} />
                      ) : (
                        <XCircle size={13} />
                      )}
                      <strong>{record.status}</strong>
                    </span>
                    <span className="bulk-job-target">
                      {record.target.title || record.target.sessionName}
                    </span>
                    <code>{record.command}</code>
                    <small>
                      {record.target.username
                        ? `${record.target.username}@`
                        : ""}
                      {record.target.host}
                      {" | "}
                      {formatTime(record.sentAt)}
                      {" | "}
                      {record.bytes} bytes
                    </small>
                    {record.error && (
                      <span className="bulk-job-error">{record.error}</span>
                    )}
                  </div>
                  <div className="bulk-job-actions">
                    <button
                      type="button"
                      title="Copy command"
                      onClick={() => copyRecordCommand(record)}
                    >
                      <Copy size={13} />
                    </button>
                  </div>
                </article>
              ))}
            </div>
          )}
        </section>
      </div>
    </div>
  );
}

function buildTerminalPayload(command: string, execute: boolean): string {
  const normalized = command.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
  const terminalInput = normalized.replace(/\n/g, "\r");
  if (!execute) {
    return terminalInput;
  }
  return terminalInput.endsWith("\r") ? terminalInput : `${terminalInput}\r`;
}

function assessCommand(
  command: string,
  targets: BulkTerminalTarget[],
): CommandAssessment {
  const trimmed = command.trim();
  if (!trimmed) {
    return {
      level: "normal",
      title: "No input staged",
      detail: `${targets.length} terminal${targets.length === 1 ? "" : "s"} selected.`,
    };
  }

  const dangerousPatterns = [
    /\brm\s+(-[^\n;|&]*[rf]|[^\n;|&]*\/)/i,
    /\bdd\s+.*\bof=/i,
    /\bmkfs(\.|\s|-)/i,
    /\b(shutdown|reboot|poweroff)\b/i,
    /\binit\s+0\b/i,
    /\b(chmod|chown)\s+-R\b/i,
    /\bkubectl\s+delete\b/i,
    /\bdocker\s+(rm|rmi|prune)\b/i,
    /\b(drop\s+database|truncate\s+table)\b/i,
  ];
  const writePatterns = [
    /\bsudo\b/i,
    /\bsystemctl\b/i,
    /\bservice\s+\S+\s+(start|stop|restart|reload)\b/i,
    /\bkubectl\s+(apply|patch|scale|rollout|delete)\b/i,
    /\bdocker\s+(run|restart|stop|compose)\b/i,
    /\bsed\s+-i\b/i,
    /\btee\s+/i,
    /\b(mv|cp|truncate)\s+/i,
    /\bcrontab\s+/i,
  ];

  if (dangerousPatterns.some((pattern) => pattern.test(trimmed))) {
    return {
      level: "danger",
      title: "Destructive terminal input",
      detail:
        "This will be pasted into every selected live terminal after confirmation.",
    };
  }

  if (writePatterns.some((pattern) => pattern.test(trimmed))) {
    return {
      level: "warning",
      title: "State-changing terminal input",
      detail:
        "The input appears to change service, file, container, or cluster state.",
    };
  }

  if (
    targets.some((target) => target.environment === "prod") &&
    targets.length > 1
  ) {
    return {
      level: "warning",
      title: "Production broadcast",
      detail: "Read-only input is allowed after target review.",
    };
  }

  if (targets.length > 1) {
    return {
      level: "warning",
      title: "Multi-terminal broadcast",
      detail: "The same input will be sent to each selected open terminal.",
    };
  }

  return {
    level: "normal",
    title: "Single terminal input",
    detail:
      "The command will be sent through the same channel as normal typing.",
  };
}

function setsEqual(left: Set<string>, right: Set<string>): boolean {
  if (left.size !== right.size) {
    return false;
  }
  for (const value of left) {
    if (!right.has(value)) {
      return false;
    }
  }
  return true;
}

function formatTime(timestamp: number): string {
  return new Date(timestamp).toLocaleTimeString([], {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

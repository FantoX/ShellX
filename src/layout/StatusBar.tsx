import {
  PanelLeft,
  Radio,
  RefreshCw,
  Server,
  User,
  Zap,
} from "lucide-react";
import { asksForUsername, connectionLabel, isDesktop } from "../sessions/connection-kinds";
import type { TerminalTabState } from "../types";

interface StatusBarProps {
  activeTab?: TerminalTabState;
  sidebarVisible: boolean;
  autoReconnectEnabled: boolean;
  autoReconnectIntervalSeconds: number;
  onToggleSidebar: () => void;
  onToggleAutoReconnect: () => void;
}

export function StatusBar({
  activeTab,
  sidebarVisible,
  autoReconnectEnabled,
  autoReconnectIntervalSeconds,
  onToggleSidebar,
  onToggleAutoReconnect,
}: StatusBarProps): JSX.Element {
  const session = activeTab?.session;
  const local = activeTab?.localProfile;
  const status = activeTab?.status ?? "idle";
  const type = session?.connectionType;
  const user = session?.username || (asksForUsername(type) ? "ask at connect" : "");

  const statusLabel =
    status === "connected"
      ? "Connected"
      : status === "connecting"
        ? "Connecting"
        : status === "reconnecting"
          ? "Reconnecting"
          : status === "error"
            ? "Error"
            : "Idle";

  return (
    <footer className="status-bar">
      <div className="status-left">
        <button
          type="button"
          className={`status-pill ${sidebarVisible ? "is-active" : ""}`}
          onClick={onToggleSidebar}
          title="Toggle sidebar (Ctrl+B)"
          aria-pressed={sidebarVisible}
        >
          <PanelLeft size={14} />
          <span>Sidebar</span>
        </button>

        <div
          className={`status-pill is-static strong status-${status}`}
          title={local ? "Local shell status" : "Connection status"}
          aria-live="polite"
        >
          <Radio size={14} />
          <span>{local && status === "connected" ? "Local shell" : local && status === "disconnected" ? "Exited" : statusLabel}</span>
          <span style={{ opacity: 0.7 }}>
            : {session?.name ?? "no session"}
          </span>
        </div>

        {session && !local && user && (
          <div className="status-pill is-static" title={`${connectionLabel(type)} username`}>
            <User size={13} />
            <span>{user}</span>
          </div>
        )}

        {session && !local && (
          <div
            className={`status-pill is-static env-${session.environment}`}
            title="Environment"
          >
            <Server size={13} />
            <span>{session.environment.toUpperCase()}</span>
          </div>
        )}
      </div>

      <div className="status-right">
        {session && !local && type !== "serial" && !isDesktop(type) && (
          <div
            className={`status-pill is-static keepalive-status-pill ${session.keepAliveEnabled ? "is-active" : "is-off"}`}
            title={
              session.keepAliveEnabled
                ? `Keepalive ON - sending a heartbeat every ${session.keepAliveIntervalSeconds}s. Use the toolbar button to change.`
                : "Keepalive OFF. Use the toolbar button in the terminal pane to enable it."
            }
          >
            <Zap size={13} />
            <span>
              Keepalive{" "}
              {session.keepAliveEnabled
                ? `${session.keepAliveIntervalSeconds}s`
                : "Off"}
            </span>
          </div>
        )}

        <button
          type="button"
          className={`status-pill ${autoReconnectEnabled ? "is-active" : ""}`}
          onClick={onToggleAutoReconnect}
          title={
            autoReconnectEnabled
              ? `Silently retry disconnected saved sessions every ${autoReconnectIntervalSeconds} seconds`
              : "Silent auto reconnect is disabled"
          }
        >
          <RefreshCw size={13} />
          <span>
            Retry{" "}
            {autoReconnectEnabled ? `${autoReconnectIntervalSeconds}s` : "Off"}
          </span>
        </button>
      </div>
    </footer>
  );
}

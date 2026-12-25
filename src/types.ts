import type { ConnectionStatus, ConnectionType, EnvironmentName, LocalTerminalProfile, SessionProfile, SSHResourceMetrics } from './host/types';

export type ActivityId =
  | 'explorer'
  | 'sftp'
  | 'snippets'
  | 'tasks'
  | 'tunnels'
  | 'bulk'
  | 'logs'
  | 'scanner'
  | 'health'
  | 'ai'
  | 'settings';

interface TerminalTabBase {
  id: string;
  title: string;
  connectionId?: string;
  status: ConnectionStatus;
  createdAt: string;
  latencyMs?: number;
  previewOnly?: boolean;
  suppressConnectionNotice?: boolean;
  /** What the host said last about this connection. */
  notice?: string;
  resourceMetrics?: SSHResourceMetrics;
  workingDirectory?: string;
}

export type ReportTerminalDirectory = (
  connectionId: string, path: string, prompt?: { userHasTyped: boolean }
) => void;

export type TerminalTabState = TerminalTabBase & (
  | { session: SessionProfile; localProfile?: never }
  | { session: Omit<SessionProfile, 'connectionType'> & { connectionType: 'local' }; localProfile: LocalTerminalProfile }
);

export interface SessionFormResult {
  profile: SessionProfile;
  credentials: {
    password?: string;
    privateKeyPath?: string;
    passphrase?: string;
  };
  connectNow: boolean;
}

export interface SnippetCommand {
  id: string;
  scope: string;
  name: string;
  command: string;
  category: string;
}

export interface CommandUsage {
  command: string;
  count: number;
  lastUsedAt: string;
}

export type CommandAuditSource = 'terminal' | 'snippet' | 'ai' | 'bulk' | 'system';
export type CommandAuditAction = 'executed' | 'inserted';
export type CommandRiskLevel = 'normal' | 'warning' | 'danger';

export interface CommandAuditEntry {
  id: string;
  timestamp: string;
  command: string;
  source: CommandAuditSource;
  action: CommandAuditAction;
  riskLevel: CommandRiskLevel;
  tabId?: string;
  tabTitle?: string;
  connectionId?: string;
  sessionId?: string;
  sessionName?: string;
  host?: string;
  port?: number;
  username?: string;
  environment?: EnvironmentName;
  connectionType?: ConnectionType;
  targetCount?: number;
}

export interface SidebarGroup {
  name: string;
  environment: EnvironmentName;
  sessions: SessionProfile[];
}

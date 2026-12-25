import type { ActivityId, CommandAuditAction, CommandAuditEntry, CommandUsage, TerminalTabState } from '../types';
import type { SessionProfile, SshTunnel } from '../host/types';
import type { ConnectedServerTab } from '../terminal/server-targets';
import { SessionExplorer } from '../sessions/SessionExplorer';
import { SnippetsPanel } from '../panels/SnippetsPanel';
import { SettingsPanel } from '../panels/SettingsPanel';
import { BulkExecutorPanel } from '../panels/BulkExecutorPanel';
import { LogsPanel } from '../panels/LogsPanel';
import { HealthPanel } from '../panels/HealthPanel';
import { AIAssistantPanel } from '../panels/AIAssistantPanel';
import { TaskManagerPanel } from '../panels/TaskManagerPanel';
import { TunnelsPanel } from '../panels/TunnelsPanel';
import { SecurityScannerPanel } from '../panels/SecurityScannerPanel';
import type { ShellXSettings } from '../settings/settings-store';
import type { Dispatch, PointerEvent as ReactPointerEvent, SetStateAction } from 'react';
import { ChevronLeft, Clock } from 'lucide-react';
import type { VaultSecurityStatus } from '../host/types';

interface PrimarySidebarProps {
  width: number;
  onResize: (width: number) => void;
  onCollapse: () => void;
  activeActivity: ActivityId;
  sessions: SessionProfile[];
  activeSessionId?: string;
  recentSessionIds: string[];
  onOpenSession: (session: SessionProfile) => void;
  onEditSession: (session: SessionProfile) => void;
  onDeleteSession: (sessionId: string) => void;
  onToggleSessionFavorite: (sessionId: string) => void;
  onNewSession: () => void;
  onImportSessions: () => void;
  activeSessionName?: string;
  bulkSelectedServerKeys: string[];
  onBulkSelectedServerKeysChange: Dispatch<SetStateAction<string[]>>;
  activeConnectionReady: boolean;
  frequentCommands: CommandUsage[];
  customCommands: import('../types').SnippetCommand[];
  onAddCustomCommand: (name: string, command: string) => void;
  onInsertCommand: (command: string) => void;
  onRunCommand: (command: string, source?: 'snippet' | 'ai') => void;
  onCopyCommand: (command: string) => void;
  eventLog?: string[];
  commandAuditEntries: CommandAuditEntry[];
  onClearCommandAudit: () => void;
  onCopyCommandAuditCsv: (entries?: CommandAuditEntry[]) => void;
  onDownloadCommandAuditCsv: (entries?: CommandAuditEntry[]) => void;
  onAuditBulkCommand: (command: string, connectionId: string, action: CommandAuditAction, targetCount: number) => void;
  onAuditProcessSignal: (command: string, connectionId: string) => void;
  onAuditSecurityScan: (connectionIds: string[]) => void;
  onSaveTunnels: (sessionId: string, tunnels: SshTunnel[]) => Promise<void>;
  terminalTabs: TerminalTabState[];
  serverTabs: ConnectedServerTab[];
  activeTerminalTab?: TerminalTabState;
  activeTerminalContextLines: string[];
  settings: ShellXSettings;
  onSettingsChange: (settings: ShellXSettings) => void;
  securityStatus: VaultSecurityStatus;
  onAskForPasswordOnOpenChange: (askForPasswordOnOpen: boolean) => void;
  onSetMasterPassword: () => void;
  onLockVault: () => void;
  onResetAppData: () => void;
}

const minSidebarWidth = 200;
const maxSidebarWidth = 680;

const comingSoonFeatures: Record<string, { title: string; subtitle: string }> = {
  health: { title: 'Server Health', subtitle: 'Live SSH metrics' }
};

export function PrimarySidebar({
  width,
  onResize,
  onCollapse,
  activeActivity,
  sessions,
  activeSessionId,
  recentSessionIds,
  onOpenSession,
  onEditSession,
  onDeleteSession,
  onToggleSessionFavorite,
  onNewSession,
  onImportSessions,
  activeSessionName,
  bulkSelectedServerKeys,
  onBulkSelectedServerKeysChange,
  activeConnectionReady,
  frequentCommands,
  customCommands,
  onAddCustomCommand,
  onInsertCommand,
  onRunCommand,
  onCopyCommand,
  eventLog,
  commandAuditEntries,
  onClearCommandAudit,
  onCopyCommandAuditCsv,
  onDownloadCommandAuditCsv,
  onAuditBulkCommand,
  onAuditProcessSignal,
  onAuditSecurityScan,
  onSaveTunnels,
  terminalTabs,
  serverTabs,
  activeTerminalTab,
  activeTerminalContextLines,
  settings,
  onSettingsChange,
  securityStatus,
  onAskForPasswordOnOpenChange,
  onSetMasterPassword,
  onLockVault,
  onResetAppData
}: PrimarySidebarProps): JSX.Element {
  const startResize = (event: ReactPointerEvent<HTMLDivElement>): void => {
    event.currentTarget.setPointerCapture(event.pointerId);
    const startX = event.clientX;
    const startWidth = width;

    const move = (moveEvent: PointerEvent): void => {
      const nextWidth = startWidth + moveEvent.clientX - startX;
      onResize(Math.min(maxSidebarWidth, Math.max(minSidebarWidth, nextWidth)));
    };

    const stop = (): void => {
      window.removeEventListener('pointermove', move);
      window.removeEventListener('pointerup', stop);
    };

    window.addEventListener('pointermove', move);
    window.addEventListener('pointerup', stop);
  };

  const panelContent = (): JSX.Element => {
    if (activeActivity === 'explorer') {
      return (
        <SessionExplorer
          sessions={sessions}
          activeSessionId={activeSessionId}
          recentSessionIds={recentSessionIds}
          onOpenSession={onOpenSession}
          onEditSession={onEditSession}
          onDeleteSession={onDeleteSession}
          onToggleFavorite={onToggleSessionFavorite}
          onNewSession={onNewSession}
          onImportSessions={onImportSessions}
        />
      );
    }

    if (activeActivity === 'snippets') {
      return (
        <SnippetsPanel
          activeSessionName={activeSessionName}
          activeConnectionReady={activeConnectionReady}
          frequentCommands={frequentCommands}
          customCommands={customCommands}
          onAddCustomCommand={onAddCustomCommand}
          onInsertCommand={onInsertCommand}
          onRunCommand={onRunCommand}
          onCopyCommand={onCopyCommand}
        />
      );
    }

    if (activeActivity === 'bulk') {
      return (
        <BulkExecutorPanel
          serverTabs={serverTabs}
          activeTerminalTab={activeTerminalTab}
          selectedServerKeys={bulkSelectedServerKeys}
          onSelectedServerKeysChange={onBulkSelectedServerKeysChange}
          onAuditCommand={onAuditBulkCommand}
        />
      );
    }

    if (activeActivity === 'tasks') {
      return (
        <TaskManagerPanel
          terminalTabs={terminalTabs}
          activeTerminalTab={activeTerminalTab}
          onAuditProcessSignal={onAuditProcessSignal}
        />
      );
    }

    if (activeActivity === 'tunnels') {
      return <TunnelsPanel terminalTabs={terminalTabs} activeTerminalTab={activeTerminalTab} onSaveTunnels={onSaveTunnels} />;
    }

    if (activeActivity === 'settings') {
      return (
        <SettingsPanel
          settings={settings}
          onSettingsChange={onSettingsChange}
          securityStatus={securityStatus}
          onAskForPasswordOnOpenChange={onAskForPasswordOnOpenChange}
          onSetMasterPassword={onSetMasterPassword}
          onLockVault={onLockVault}
          onResetAppData={onResetAppData}
        />
      );
    }

    if (activeActivity === 'logs') {
      return (
        <LogsPanel
          eventLog={eventLog ?? []}
          commandAuditEntries={commandAuditEntries}
          onClearCommandAudit={onClearCommandAudit}
          onCopyCommandAuditCsv={onCopyCommandAuditCsv}
          onDownloadCommandAuditCsv={onDownloadCommandAuditCsv}
          settings={settings}
          onSettingsChange={onSettingsChange}
        />
      );
    }

    if (activeActivity === 'health') {
      return (
        <HealthPanel
          serverTabs={serverTabs}
        />
      );
    }

    if (activeActivity === 'scanner') {
      return (
        <SecurityScannerPanel
          serverTabs={serverTabs}
          activeTerminalTab={activeTerminalTab}
          onAuditScan={onAuditSecurityScan}
        />
      );
    }

    if (activeActivity === 'ai') {
      return (
        <AIAssistantPanel
          activeTab={activeTerminalTab}
          terminalContextLines={activeTerminalContextLines}
          onRunCommand={(command) => onRunCommand(command, 'ai')}
        />
      );
    }

    // All other features show "coming soon" state
    const info = comingSoonFeatures[activeActivity];
    if (info) {
      return (
        <div className="sidebar-empty-state" style={{ alignItems: 'center', paddingTop: '40px' }}>
          <div style={{
            width: '48px',
            height: '48px',
            borderRadius: '50%',
            background: 'var(--surface-container-high)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            marginBottom: '16px'
          }}>
            <Clock size={24} color="var(--outline)" />
          </div>
          <strong style={{ fontSize: '16px' }}>{info.title}</strong>
          <span style={{ textAlign: 'center', maxWidth: '200px' }}>{info.subtitle}</span>
        </div>
      );
    }

    return (
      <SessionExplorer
        sessions={sessions}
        activeSessionId={activeSessionId}
        recentSessionIds={recentSessionIds}
        onOpenSession={onOpenSession}
        onEditSession={onEditSession}
        onDeleteSession={onDeleteSession}
        onToggleFavorite={onToggleSessionFavorite}
        onNewSession={onNewSession}
        onImportSessions={onImportSessions}
      />
    );
  };

  return (
    <aside className="primary-sidebar" style={{ width }}>
      <div className="sidebar-collapse-handle" onClick={onCollapse} title="Collapse sidebar (Ctrl+B)">
        <ChevronLeft size={14} />
      </div>
      <div className="sidebar-resize-handle" onPointerDown={startResize} aria-label="Resize sidebar" />
      {panelContent()}
    </aside>
  );
}

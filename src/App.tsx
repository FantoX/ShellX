import { useCallback, useEffect, useEffectEvent, useMemo, useRef, useState, type CSSProperties } from 'react';
import { ActivityBar } from './layout/ActivityBar';
import { AboutDialog } from './layout/AboutDialog';
import { BottomPanel } from './layout/BottomPanel';
import { PrimarySidebar } from './layout/PrimarySidebar';
import { StatusBar } from './layout/StatusBar';
import { TitleBar } from './layout/TitleBar';
import { WindowControls } from './layout/WindowControls';
import { CommandPalette } from './command-palette/CommandPalette';
import { MasterPasswordGate } from './security/MasterPasswordGate';
import { SetPasswordDialog } from './security/SetPasswordDialog';
import { comesBack, connectionLabel, formatEndpoint, isDesktop } from './sessions/connection-kinds';
import { ImportSessions } from './sessions/ImportSessions';
import { SessionForm } from './sessions/SessionForm';
import { RuntimeCredentialsPrompt, type RuntimeCredentialsResult } from './sessions/RuntimeCredentialsPrompt';
import { TerminalWorkspace } from './terminal/TerminalWorkspace';
import { getConnectedServerTabs } from './terminal/server-targets';
import { TerminalHistory } from './terminal/terminal-history';
import { upsertCommandUsage } from './commands/command-library';
import { loadSettings, saveSettings, type ShellXSettings } from './settings/settings-store';
import {
  createCommandAuditEntry,
  downloadCommandAuditCsv,
  loadCommandAuditEntries,
  pruneCommandAuditEntries,
  saveCommandAuditEntries,
  serializeCommandAuditCsv,
  shouldAuditCommand
} from './audit/command-audit';
import type { ConnectRequest, SessionProfile, SSHResourceMetrics, SshTunnel, TerminalDataEvent, TerminalStatusEvent, VaultSecurityStatus } from './host/types';
import type { ActivityId, CommandAuditAction, CommandAuditSource, CommandAuditEntry, CommandUsage, ReportTerminalDirectory, SessionFormResult, TerminalTabState, SnippetCommand } from './types';
import type { TabMovePosition } from './terminal/TerminalTabBar';
import { SftpPanel, type SftpConnectionOption } from './panels/SftpPanel';
import { measureDesktop } from './desktop/desktop-picture';
import { useUpdates } from './updates/updates';
import { WelcomeSlides } from './welcome/WelcomeSlides';

const nowIso = (): string => new Date().toISOString();
const frequentCommandsStorageKey = 'shellx.frequentCommands';
const customCommandsStorageKey = 'shellx.customCommands';
const recentSessionIdsStorageKey = 'shellx.recentSessionIds';
const visibleActivityIdsStorageKey = 'shellx.visibleActivityIds';
// Activities that came later show up once in a saved choice of activities.
const addedActivities = [
  { id: 'scanner', key: 'shellx.visibleActivityIds.scanner.v1' },
  { id: 'tunnels', key: 'shellx.visibleActivityIds.tunnels.v1' }
] as const;
const terminalContextBufferLimit = 1200;
const terminalMetricsQuietWindowMs = 30_000;

const fixedActivityIds = new Set<ActivityId>(['explorer', 'settings']);
const configurableActivityOptions: Array<{ id: ActivityId; label: string }> = [
  { id: 'sftp', label: 'SFTP Browser' },
  { id: 'snippets', label: 'Command Snippets' },
  { id: 'tasks', label: 'Task Manager' },
  { id: 'tunnels', label: 'SSH Tunnels' },
  { id: 'bulk', label: 'Bulk Executor' },
  { id: 'logs', label: 'Logs & Audit' },
  { id: 'scanner', label: 'Security Scanner' },
  { id: 'health', label: 'Server Health' },
  { id: 'ai', label: 'AI Chat' }
];
const configurableActivityIds = new Set<ActivityId>(configurableActivityOptions.map((option) => option.id));

function isConfigurableActivityId(value: unknown): value is ActivityId {
  return typeof value === 'string' && configurableActivityIds.has(value as ActivityId);
}

function loadVisibleActivityIds(): ActivityId[] {
  const fallback = configurableActivityOptions.map((option) => option.id);
  try {
    const parsed = JSON.parse(localStorage.getItem(visibleActivityIdsStorageKey) ?? 'null');
    const added = addedActivities.filter(({ key }) => localStorage.getItem(key) !== '1');
    added.forEach(({ key }) => localStorage.setItem(key, '1'));
    if (!Array.isArray(parsed)) {
      return fallback;
    }
    // The first versions had the task manager under this name.
    const oldName = added.some(({ id }) => id === 'tunnels') ? 'tunnels' : undefined;
    const normalized = Array.from(new Set([
      ...parsed.map((value) => (value === oldName ? 'tasks' : value)).filter(isConfigurableActivityId),
      ...added.map(({ id }) => id)
    ]));
    if (added.length > 0) {
      localStorage.setItem(visibleActivityIdsStorageKey, JSON.stringify(normalized));
    }
    return normalized;
  } catch {
    try {
      addedActivities.forEach(({ key }) => localStorage.setItem(key, '1'));
    } catch {
      // Keep the default activity set when local storage is unavailable.
    }
    return fallback;
  }
}

interface ConnectSessionOptions {
  silent?: boolean;
  keepActiveTab?: boolean;
  status?: TerminalTabState['status'];
  workingDirectory?: string;
}

interface RuntimeCredentialPromptState {
  /** What was typed for one server must never appear in the question of another. */
  id: string;
  sessionName: string;
  connectionType: SessionProfile['connectionType'];
  host: string;
  port: number;
  authType: ConnectRequest['authType'];
  initialUsername: string;
  requireUsername: boolean;
  requirePassword: boolean;
}

const maxSilentReadyTimeoutMs = 5000;
const minSilentReadyTimeoutMs = 1500;
/** The host says this if a VNC server turns out to want a password. */
const vncNeedsPassword = 'This VNC server asks for a password.';
/** Trying again changes nothing, can lock an account, or asks the same question all the time. */
const finalRefusal = new RegExp('^(' + [
  'The (VNC )?server did not (accept the (user name|password)|let this user in)', 'SSH authentication rejected',
  'Connection cancelled\\. The (server key|certificate)', 'The server key for ', 'The server sent a different ',
  vncNeedsPassword.replace('.', '\\.'), 'The private key has a passphrase', 'The passphrase does not open', 'Cannot use the private key'
].join('|') + ')');

export function App(): JSX.Element {
  const [sessions, setSessions] = useState<SessionProfile[]>([]);
  const [activeActivity, setActiveActivity] = useState<ActivityId>('explorer');
  const [visibleOptionalActivityIds, setVisibleOptionalActivityIds] = useState<ActivityId[]>(loadVisibleActivityIds);
  const [sidebarVisible, setSidebarVisible] = useState(true);
  const [sidebarWidth, setSidebarWidth] = useState(310);
  const [bottomPanelVisible, setBottomPanelVisible] = useState(false);
  const [commandPaletteOpen, setCommandPaletteOpen] = useState(false);
  const [aboutDialogOpen, setAboutDialogOpen] = useState(false);
  const [sessionFormOpen, setSessionFormOpen] = useState(false);
  const [editingSession, setEditingSession] = useState<SessionProfile | undefined>();
  const [bottomPanelHeight, setBottomPanelHeight] = useState(190);
  const [tabs, setTabs] = useState<TerminalTabState[]>([]);
  const [activeTabId, setActiveTabId] = useState('');
  const [fontSize, setFontSize] = useState(14);
  const [settings, setSettings] = useState<ShellXSettings>(() => loadSettings());
  const { state: update, check: checkForUpdates, proceed: proceedWithUpdate } = useUpdates(settings.checkForUpdates);
  const [securityStatus, setSecurityStatus] = useState<VaultSecurityStatus>();
  const [securityBusy, setSecurityBusy] = useState(false);
  const [securityError, setSecurityError] = useState('');
  const [securityGateVersion, setSecurityGateVersion] = useState(0);
  // The first start shows the tour, then the master password, then the import.
  const [tourOpen, setTourOpen] = useState<boolean>();
  const [importOpen, setImportOpen] = useState<'first-start' | 'later'>();
  const [setPasswordOpen, setSetPasswordOpen] = useState(false);
  const [runtimeCredentialPrompt, setRuntimeCredentialPrompt] = useState<RuntimeCredentialPromptState | null>(null);
  const [frequentCommands, setFrequentCommands] = useState<CommandUsage[]>(loadFrequentCommands);
  const [customCommands, setCustomCommands] = useState<SnippetCommand[]>(loadCustomCommands);
  const [commandAuditEntries, setCommandAuditEntries] = useState<CommandAuditEntry[]>(() =>
    saveCommandAuditEntries(
      pruneCommandAuditEntries(loadCommandAuditEntries(), settings.auditSessionsPerServer, settings.auditSessionIdleMinutes)
    )
  );
  const [recentSessionIds, setRecentSessionIds] = useState<string[]>(loadRecentSessionIds);
  const [sftpSelectedConnectionIds, setSftpSelectedConnectionIds] = useState<string[]>([]);
  const [bulkSelectedServerKeys, setBulkSelectedServerKeys] = useState<string[]>([]);
  const [sftpBrowserPaths, setSftpBrowserPaths] = useState<Record<string, string>>({});
  const [terminalSftpOpen, setTerminalSftpOpen] = useState(false);
  const [terminalSftpWidth, setTerminalSftpWidth] = useState(50);
  const pendingDirectoryRestoresRef = useRef(new Map<string, string>());
  const sftpResizeBounds = useRef<DOMRect | null>(null);
  const [eventLog, setEventLog] = useState<string[]>([
    'ShellX ready. Create or connect a session to begin.'
  ]);
  const silentConnectionIdsRef = useRef(new Set<string>());
  const autoRetryingTabIdsRef = useRef(new Set<string>());
  /** The connection that a tab is meant to have, also while it still starts. */
  const tabConnectionsRef = useRef(new Map<string, string>());
  const runtimeCredentialResolverRef = useRef<((result: RuntimeCredentialsResult | null) => void) | null>(null);
  const metricsInFlightRef = useRef(new Set<string>());
  const pendingMetricUpdatesRef = useRef(new Map<string, { latencyMs?: number; resourceMetrics: SSHResourceMetrics | undefined }>());
  const metricFlushFrameRef = useRef<number | undefined>(undefined);
  const [terminalHistory] = useState(() => new TerminalHistory());
  const terminalContextRefreshTimerRef = useRef<number | undefined>(undefined);
  const activeActivityRef = useRef<ActivityId>('explorer');
  const activeContextConnectionIdRef = useRef<string | undefined>(undefined);
  const [terminalContextVersion, setTerminalContextVersion] = useState(0);

  const activeTab = useMemo(
    () => tabs.find((tab) => tab.id === activeTabId) ?? tabs[0],
    [activeTabId, tabs]
  );
  // Commands, logs and the other panels only know terminals of servers.
  const activeTerminalTab = activeTab?.localProfile || isDesktop(activeTab?.session.connectionType) ? undefined : activeTab;
  const terminalTabs = useMemo(
    () => tabs.filter((tab) => !tab.localProfile && !isDesktop(tab.session.connectionType)),
    [tabs]
  );
  const serverTabs = useMemo(() => getConnectedServerTabs(tabs), [tabs]);
  const bulkSelectedConnectionIds = useMemo(
    () => serverTabs.filter((tab) => bulkSelectedServerKeys.includes(tab.serverKey)).map((tab) => tab.connectionId),
    [bulkSelectedServerKeys, serverTabs]
  );
  const visibleActivityIdSet = useMemo(
    () => new Set<ActivityId>([...fixedActivityIds, ...visibleOptionalActivityIds]),
    [visibleOptionalActivityIds]
  );
  const viewActivityOptions = useMemo(
    () => [
      { id: 'explorer' as ActivityId, label: 'Sessions', visible: true, fixed: true },
      ...configurableActivityOptions.map((option) => ({
        ...option,
        visible: visibleActivityIdSet.has(option.id)
      }))
    ],
    [visibleActivityIdSet]
  );

  const activeSftpConnections = useMemo<SftpConnectionOption[]>(
    () =>
      tabs
        .filter((tab) => (tab.session.connectionType ?? 'ssh') === 'ssh' && tab.status === 'connected' && Boolean(tab.connectionId))
        .map((tab) => ({
          tabId: tab.id,
          connectionId: tab.connectionId as string,
          name: tab.title,
          host: tab.session.host,
          username: tab.session.username,
          environment: tab.session.environment,
          isActive: tab.id === activeTabId
        })),
    [activeTabId, tabs]
  );

  useEffect(() => {
    const availableIds = new Set(activeSftpConnections.map((connection) => connection.connectionId));
    setSftpSelectedConnectionIds((current) => {
      const retained = current.filter((connectionId) => availableIds.has(connectionId));
      return retained.length === current.length ? current : retained;
    });
    setSftpBrowserPaths((current) => {
      const retained = Object.fromEntries(Object.entries(current).filter(([connectionId]) => availableIds.has(connectionId)));
      return Object.keys(retained).length === Object.keys(current).length ? current : retained;
    });
  }, [activeSftpConnections]);

  const reportTerminalDirectory = useCallback<ReportTerminalDirectory>((connectionId, path, prompt) => {
    const pending = pendingDirectoryRestoresRef.current;
    const directory = pending.get(connectionId);
    if (directory) {
      if (!prompt) return;
      pending.delete(connectionId);
      if (!prompt.userHasTyped && directory !== path) {
        const target = directory.startsWith('/') ? quoteShellPath(directory) : '"$HOME"' + quoteShellPath(directory.slice(1));
        window.shellx.terminal.sendInput(connectionId, 'cd -- ' + target + '\r');
        return;
      }
    }
    setTabs((current) => {
      if (!current.some((tab) => tab.connectionId === connectionId && tab.workingDirectory !== path)) return current;
      return current.map((tab) => tab.connectionId === connectionId ? { ...tab, workingDirectory: path } : tab);
    });
  }, []);

  const activeTerminalContextLines = useMemo(() => {
    if (activeActivity !== 'ai' || !activeTab?.connectionId) {
      return [];
    }

    return terminalHistory.lines(activeTab.connectionId, terminalContextBufferLimit) ?? [];
  }, [activeActivity, activeTab?.connectionId, terminalContextVersion, terminalHistory]);

  const connectedMetricsKey = useMemo(
    () =>
      tabs
        .filter((tab) => tab.status === 'connected' && Boolean(tab.connectionId))
        .filter((tab) => (tab.session.connectionType ?? 'ssh') === 'ssh')
        .map((tab) => tab.connectionId as string)
        .sort()
        .join('|'),
    [tabs]
  );
  const sftpWorkspaceMode = sidebarVisible && activeActivity === 'sftp';
  const terminalSftpVisible = terminalSftpOpen && !sftpWorkspaceMode && Boolean(!activeTab || activeTerminalTab);
  const activeSftpConnectionId = activeSftpConnections.find((connection) => connection.tabId === activeTab?.id)?.connectionId;

  const resizeTerminalSftp = (width: number): void => {
    setTerminalSftpWidth(Math.min(72, Math.max(25, Math.round(width))));
  };

  const appendEvent = useCallback((message: string) => {
    setEventLog((current) => [message, ...current].slice(0, 40));
  }, []);

  useEffect(() => window.shellx.sftp.onProgress((event) => {
    if (event.type === 'upload' && event.status === 'error' && event.id.startsWith('open-with-')) {
      appendEvent(`Save-back failed for ${event.filename}. ${event.error || 'Could not upload changes.'} Save a local copy before disconnecting.`);
    }
  }), [appendEvent]);

  const scheduleMetricFlush = useCallback((): void => {
    if (metricFlushFrameRef.current !== undefined) {
      return;
    }

    metricFlushFrameRef.current = window.requestAnimationFrame(() => {
      metricFlushFrameRef.current = undefined;
      if (pendingMetricUpdatesRef.current.size === 0) {
        return;
      }

      const updates = new Map(pendingMetricUpdatesRef.current);
      pendingMetricUpdatesRef.current.clear();
      setTabs((current) =>
        current.map((tab) => {
          const connectionId = tab.connectionId;
          if (!connectionId) {
            return tab;
          }

          const update = updates.get(connectionId);
          if (!update) {
            return tab;
          }

          return {
            ...tab,
            latencyMs: update.latencyMs ?? tab.latencyMs,
            resourceMetrics: update.resourceMetrics
          };
        })
      );
    });
  }, []);

  const recordRecentSession = useCallback((sessionId: string) => {
    setRecentSessionIds((current) => {
      const updated = [sessionId, ...current.filter((id) => id !== sessionId)].slice(0, 24);
      localStorage.setItem(recentSessionIdsStorageKey, JSON.stringify(updated));
      return updated;
    });
  }, []);

  const updateSettings = useCallback((nextSettings: ShellXSettings) => {
    setSettings(nextSettings);
    saveSettings(nextSettings);
    setCommandAuditEntries((current) => {
      const updated = pruneCommandAuditEntries(
        current,
        nextSettings.auditSessionsPerServer,
        nextSettings.auditSessionIdleMinutes
      );
      return saveCommandAuditEntries(updated);
    });
  }, []);

  const updateTabKeepalive = useCallback(
    async (tabId: string, keepAliveEnabled: boolean, keepAliveIntervalSeconds?: number) => {
      const tab = tabs.find((candidate) => candidate.id === tabId);
      if (!tab || tab.localProfile) {
        return;
      }

      const nextSession: SessionProfile = {
        ...tab.session,
        keepAliveEnabled,
        keepAliveIntervalSeconds: keepAliveIntervalSeconds ?? tab.session.keepAliveIntervalSeconds
      };
      const normalizedInterval = Math.min(3600, Math.max(5, nextSession.keepAliveIntervalSeconds || 30));
      const nextSessionForSave = {
        ...nextSession,
        keepAliveIntervalSeconds: normalizedInterval
      };

      setTabs((current) =>
        current.map((candidate) =>
          candidate.id === tabId && !candidate.localProfile ? { ...candidate, session: nextSessionForSave } : candidate
        )
      );

      setSessions((current) =>
        current.map((session) =>
          session.id === nextSession.id
            ? {
                ...session,
                keepAliveEnabled: nextSessionForSave.keepAliveEnabled,
                keepAliveIntervalSeconds: nextSessionForSave.keepAliveIntervalSeconds
              }
            : session
        )
      );

      try {
        if (tab.connectionId) {
          await window.shellx.session.setKeepalive(tab.connectionId, keepAliveEnabled, normalizedInterval);
        }
        const savedSessions = await window.shellx.session.save({ profile: nextSessionForSave });
        setSessions(savedSessions);
        appendEvent(
          `${nextSessionForSave.name} keepalive ${
            nextSessionForSave.keepAliveEnabled ? `set to ${nextSessionForSave.keepAliveIntervalSeconds}s` : 'disabled'
          }.`
        );
      } catch (error) {
        appendEvent(error instanceof Error ? error.message : 'Could not update keepalive setting.');
      }
    },
    [appendEvent, tabs]
  );

  const toggleTabKeepalive = useCallback(
    (tabId: string) => {
      const tab = tabs.find((candidate) => candidate.id === tabId);
      if (!tab) {
        return;
      }
      void updateTabKeepalive(tabId, !tab.session.keepAliveEnabled);
    },
    [tabs, updateTabKeepalive]
  );

  const setTabKeepaliveInterval = useCallback(
    (tabId: string, intervalSeconds: number | null) => {
      const tab = tabs.find((candidate) => candidate.id === tabId);
      if (!tab) {
        return;
      }

      if (intervalSeconds === null) {
        void updateTabKeepalive(tabId, false);
        return;
      }

      void updateTabKeepalive(tabId, true, intervalSeconds);
    },
    [tabs, updateTabKeepalive]
  );

  const refreshSecurityStatus = useCallback(async () => {
    const status = await window.shellx.security.status();
    setSecurityStatus(status);
    return status;
  }, []);

  const setupMasterVault = useCallback(
    async (password: string | null, askForPasswordOnOpen: boolean) => {
      setSecurityBusy(true);
      setSecurityError('');
      try {
        const status = await window.shellx.security.setup({ password, askForPasswordOnOpen });
        setSecurityStatus(status);
        setImportOpen('first-start');
        appendEvent('ShellX secure vault initialized.');
      } catch (error) {
        setSecurityError(error instanceof Error ? error.message : 'Could not configure secure vault.');
      } finally {
        setSecurityBusy(false);
      }
    },
    [appendEvent]
  );

  const unlockMasterVault = useCallback(
    async (password: string) => {
      setSecurityBusy(true);
      setSecurityError('');
      try {
        const status = await window.shellx.security.unlock(password);
        setSecurityStatus(status);
        appendEvent('ShellX secure vault unlocked.');
      } catch (error) {
        setSecurityError(error instanceof Error ? error.message : 'Could not unlock secure vault.');
      } finally {
        setSecurityBusy(false);
      }
    },
    [appendEvent]
  );

  const resetAppData = useCallback(async () => {
    setSecurityBusy(true);
    setSecurityError('');
    try {
      for (const tab of tabs) {
        if (tab.connectionId && !tab.localProfile) {
          void window.shellx.session.disconnect(tab.connectionId);
        }
      }
      const status = await window.shellx.security.resetAppData();
      localStorage.clear();
      terminalHistory.clear();
      setTabs([]);
      setActiveTabId('');
      setTerminalSftpOpen(false);
      setSessions([]);
      setRecentSessionIds([]);
      setFrequentCommands([]);
      setCustomCommands([]);
      setSettings(loadSettings());
      setEventLog(['ShellX app data reset. Create a new secure vault to continue.']);
      setSecurityStatus(status);
      setSecurityGateVersion((version) => version + 1);
      setTourOpen(false);
    } catch (error) {
      setSecurityError(error instanceof Error ? error.message : 'Could not reset app data.');
    } finally {
      setSecurityBusy(false);
    }
  }, [tabs, terminalHistory]);

  const lockMasterVault = useCallback(async () => {
    const status = await window.shellx.security.lock();
    terminalHistory.clear();
    setTabs([]);
    setActiveTabId('');
    setTerminalSftpOpen(false);
    setSessions([]);
    setRecentSessionIds([]);
    setSecurityStatus(status);
    appendEvent('ShellX secure vault locked.');
  }, [appendEvent, terminalHistory]);

  const setAskForPasswordOnOpen = useCallback(
    async (askForPasswordOnOpen: boolean) => {
      try {
        const status = await window.shellx.security.setAskForPasswordOnOpen(askForPasswordOnOpen);
        setSecurityStatus(status);
        appendEvent(`Master password on app opening ${askForPasswordOnOpen ? 'enabled' : 'disabled'}.`);
      } catch (error) {
        appendEvent(error instanceof Error ? error.message : 'Could not update master password prompt setting.');
      }
    },
    [appendEvent]
  );

  const clearConnectionNoticeSuppression = useCallback((connectionId: string, delayMs = 1200) => {
    window.setTimeout(() => {
      setTabs((current) =>
        current.map((tab) =>
          tab.connectionId === connectionId ? { ...tab, suppressConnectionNotice: false } : tab
        )
      );
    }, delayMs);
  }, []);

  useEffect(() => {
    if (!visibleActivityIdSet.has(activeActivity)) {
      setActiveActivity('explorer');
      setSidebarVisible(true);
    }
  }, [activeActivity, visibleActivityIdSet]);

  const toggleActivityVisibility = useCallback(
    (activity: ActivityId) => {
      if (!isConfigurableActivityId(activity)) {
        return;
      }

      setVisibleOptionalActivityIds((current) => {
        const next = current.includes(activity)
          ? current.filter((activityId) => activityId !== activity)
          : [...current, activity];
        localStorage.setItem(visibleActivityIdsStorageKey, JSON.stringify(next));
        return next;
      });

      if (activeActivity === activity) {
        setActiveActivity('explorer');
        setSidebarVisible(true);
      }
    },
    [activeActivity]
  );

  const openActivity = useCallback((activity: ActivityId) => {
    setActiveActivity(visibleActivityIdSet.has(activity) ? activity : 'explorer');
    setSidebarVisible(true);
  }, [visibleActivityIdSet]);

  const toggleTerminalSftp = useCallback((tabId: string): void => {
    setActiveTabId(tabId);
    if (activeActivity === 'bulk') openActivity('explorer');
    setTerminalSftpOpen((open) => !open);
  }, [activeActivity, openActivity]);

  const toggleSidebar = useCallback(() => setSidebarVisible((visible) => !visible), []);
  const toggleBottomPanel = useCallback(() => setBottomPanelVisible((visible) => !visible), []);

  const selectActivity = useCallback(
    (activity: ActivityId) => {
      if (activity === activeActivity) {
        toggleSidebar();
        return;
      }

      setActiveActivity(visibleActivityIdSet.has(activity) ? activity : 'explorer');
      setSidebarVisible(true);
    },
    [activeActivity, toggleSidebar, visibleActivityIdSet]
  );

  const persistSession = useCallback(async (result: SessionFormResult) => {
    const savedSessions = await window.shellx.session.save({
      profile: result.profile,
      credentials: result.credentials
    });
    setSessions(savedSessions);
    return savedSessions.find((session) => session.id === result.profile.id) ?? result.profile;
  }, []);

  const toggleSessionFavorite = useCallback(
    (sessionId: string) => {
      const session = sessions.find((candidate) => candidate.id === sessionId);
      if (!session) {
        return;
      }

      const nextProfile = { ...session, favorite: !session.favorite };
      setSessions((current) =>
        current.map((candidate) => (candidate.id === sessionId ? { ...candidate, favorite: nextProfile.favorite } : candidate))
      );
      setTabs((current) =>
        current.map((tab) =>
          !tab.localProfile && tab.session.id === sessionId ? { ...tab, session: { ...tab.session, favorite: nextProfile.favorite } } : tab
        )
      );

      void window.shellx.session
        .save({ profile: nextProfile })
        .then((savedSessions) => {
          setSessions(savedSessions);
          appendEvent(`${nextProfile.name} ${nextProfile.favorite ? 'added to' : 'removed from'} favorites.`);
        })
        .catch((error) => {
          setSessions((current) =>
            current.map((candidate) => (candidate.id === sessionId ? { ...candidate, favorite: session.favorite } : candidate))
          );
          setTabs((current) =>
            current.map((tab) =>
              !tab.localProfile && tab.session.id === sessionId ? { ...tab, session: { ...tab.session, favorite: session.favorite } } : tab
            )
          );
          appendEvent(error instanceof Error ? error.message : 'Could not update favorite session.');
        });
    },
    [appendEvent, sessions]
  );

  const saveTunnels = useCallback(async (sessionId: string, tunnels: SshTunnel[]) => {
    const profile = sessions.find((session) => session.id === sessionId);
    if (!profile) throw new Error('This session is no longer saved.');
    setSessions(await window.shellx.session.save({ profile: { ...profile, tunnels } }));
    setTabs((current) => current.map((tab) =>
      !tab.localProfile && tab.session.id === sessionId ? { ...tab, session: { ...tab.session, tunnels } } : tab
    ));
  }, [sessions]);

  const requestRuntimeCredentials = useCallback((prompt: Omit<RuntimeCredentialPromptState, 'id'>) => (
    new Promise<RuntimeCredentialsResult | null>((resolve) => {
      runtimeCredentialResolverRef.current?.(null);
      runtimeCredentialResolverRef.current = resolve;
      setRuntimeCredentialPrompt({ ...prompt, id: crypto.randomUUID() });
    })
  ), []);

  const closeRuntimeCredentialPrompt = useCallback((result: RuntimeCredentialsResult | null) => {
    const resolver = runtimeCredentialResolverRef.current;
    runtimeCredentialResolverRef.current = null;
    setRuntimeCredentialPrompt(null);
    resolver?.(result);
  }, []);

  const resolveRuntimeConnectRequest = useCallback(
    async (request: ConnectRequest, options: ConnectSessionOptions): Promise<ConnectRequest | null> => {
      const normalizedUsername = request.username.trim();
      const isSsh = (request.connectionType ?? 'ssh') === 'ssh';
      const isRdp = request.connectionType === 'rdp';
      const runtimePassword = request.password && request.password.length > 0 ? request.password : undefined;
      const needsUsername = (isSsh || isRdp) && normalizedUsername.length === 0;
      const needsPassword = (isRdp || (isSsh && request.authType === 'password')) && !runtimePassword && !request.hasStoredCredentials;
      const needsPrivateKey = isSsh && request.authType === 'privateKey' && !request.privateKeyPath && !request.hasStoredCredentials;

      if (needsPrivateKey) {
        if (!options.silent) {
          appendEvent(`Connection blocked for ${request.name}: private key file is required for private-key authentication.`);
        }
        return null;
      }

      if (options.silent && (needsUsername || needsPassword)) {
        return null;
      }

      if (!needsUsername && !needsPassword) {
        return { ...request, username: normalizedUsername, password: runtimePassword };
      }

      const runtimeCredentials = await requestRuntimeCredentials({
        sessionName: request.name,
        connectionType: request.connectionType ?? 'ssh',
        host: request.host,
        port: request.port,
        authType: request.authType,
        initialUsername: normalizedUsername,
        requireUsername: needsUsername,
        requirePassword: needsPassword
      });

      if (!runtimeCredentials) {
        appendEvent(`Connection cancelled for ${request.name}. Runtime credentials were not saved.`);
        return null;
      }

      const nextUsername = needsUsername ? runtimeCredentials.username?.trim() ?? '' : normalizedUsername;
      const nextPassword = needsPassword ? runtimeCredentials.password : runtimePassword;

      if (!nextUsername) {
        appendEvent(`Connection cancelled for ${request.name}: username is required.`);
        return null;
      }

      if (needsPassword && !nextPassword) {
        appendEvent(`Connection cancelled for ${request.name}: password is required.`);
        return null;
      }

      return {
        ...request,
        username: nextUsername,
        password: nextPassword
      };
    },
    [appendEvent, requestRuntimeCredentials]
  );

  const connectSession = useCallback(
    async (request: ConnectRequest, existingTabId?: string, options: ConnectSessionOptions = {}) => {
      const resolvedRequest = await resolveRuntimeConnectRequest(request, options);
      if (!resolvedRequest) {
        return;
      }

      const connectionId = resolvedRequest.connectionId ?? crypto.randomUUID();
      if (options.silent) {
        silentConnectionIdsRef.current.add(connectionId);
      }
      const tabId = existingTabId ?? `${resolvedRequest.connectionType ?? 'ssh'}-${resolvedRequest.id}-${crypto.randomUUID()}`;
      const previousId = tabConnectionsRef.current.get(tabId);
      tabConnectionsRef.current.set(tabId, connectionId);
      const workingDirectory = (resolvedRequest.connectionType ?? 'ssh') === 'ssh' ? options.workingDirectory : undefined;
      if (workingDirectory) pendingDirectoryRestoresRef.current.set(connectionId, workingDirectory);
      const pendingTab: TerminalTabState = {
        id: tabId,
        title: resolvedRequest.name,
        session: toTabSession(resolvedRequest),
        connectionId,
        status: options.status ?? 'connecting',
        createdAt: nowIso(),
        workingDirectory,
        previewOnly: false,
        suppressConnectionNotice: Boolean(options.silent)
      };

      terminalHistory.open(tabId, pendingTab.session.id, connectionId);
      setTabs((current) => {
        const exists = current.some((tab) => tab.id === tabId);
        return exists
          ? current.map((tab) => (tab.id === tabId && !tab.localProfile ? { ...tab, ...pendingTab } : tab))
          : [...current, pendingTab];
      });
      if (!options.keepActiveTab) {
        setActiveTabId(tabId);
      }
      if (!options.silent) {
        appendEvent(`Connecting to ${resolvedRequest.name} (${connectionLabel(resolvedRequest.connectionType)} ${formatEndpoint(resolvedRequest)}).`);
      }

      const retryIntervalMs = Math.max(1000, settings.autoReconnectIntervalSeconds * 1000);
      const runtimeRequest: ConnectRequest = options.silent
        ? {
            ...resolvedRequest,
            readyTimeoutMs: Math.min(maxSilentReadyTimeoutMs, Math.max(minSilentReadyTimeoutMs, retryIntervalMs))
          }
        : resolvedRequest;

      try {
        // The one before, connected or still trying, would keep the ports of its tunnels, or the serial port.
        if (previousId && previousId !== connectionId) await window.shellx.session.disconnect(previousId);
        const desktopSize = isDesktop(resolvedRequest.connectionType) ? await measureDesktop(tabId) : undefined;
        if (tabConnectionsRef.current.get(tabId) !== connectionId) return;
        const connectStartedAt = performance.now();
        const result = await window.shellx.session.connect({
          ...runtimeRequest,
          connectionId,
          desktopSize,
          cols: 120,
          rows: 36
        });
        if (tabConnectionsRef.current.get(tabId) !== connectionId) {
          // The tab was closed or started another connection meanwhile.
          void window.shellx.session.disconnect(result.connectionId);
          return;
        }
        const latencyMs = result.latencyMs ?? Math.max(1, Math.round(performance.now() - connectStartedAt));
        recordRecentSession(resolvedRequest.id);
        setTabs((current) =>
          current.map((tab) =>
            tab.id === tabId && tab.connectionId === connectionId
              ? {
                  ...tab,
                  connectionId: result.connectionId,
                  status: 'connected',
                  latencyMs,
                  previewOnly: false,
                  suppressConnectionNotice: Boolean(options.silent)
                }
              : tab
          )
        );
        // The host reports "Connected" through onStatus.
      } catch (error) {
        pendingDirectoryRestoresRef.current.delete(connectionId);
        if (tabConnectionsRef.current.get(tabId) !== connectionId) return;
        const message = error instanceof Error ? error.message : 'Connection failed.';
        const quiet = options.silent && !finalRefusal.test(message);
        if (message === vncNeedsPassword && !options.silent) {
          const answer = await requestRuntimeCredentials({
            sessionName: resolvedRequest.name,
            connectionType: 'vnc',
            host: resolvedRequest.host,
            port: resolvedRequest.port,
            authType: 'password',
            initialUsername: '',
            requireUsername: false,
            requirePassword: true
          });
          if (answer?.password) {
            await connectSession({ ...request, password: answer.password }, tabId, options);
            return;
          }
        }
        setTabs((current) =>
          current.map((tab) =>
            tab.id === tabId && tab.connectionId === connectionId
              ? {
                  ...tab,
                  status: quiet ? 'disconnected' : 'error',
                  notice: message,
                  previewOnly: false,
                  suppressConnectionNotice: Boolean(options.silent)
                }
              : tab
          )
        );
        if (!quiet) {
          appendEvent(`Connection failed for ${resolvedRequest.name}: ${message}`);
        }
      } finally {
        if (options.silent) {
          window.setTimeout(() => silentConnectionIdsRef.current.delete(connectionId), 5000);
          clearConnectionNoticeSuppression(connectionId, 5000);
        }
      }
    },
    [appendEvent, clearConnectionNoticeSuppression, recordRecentSession, requestRuntimeCredentials, resolveRuntimeConnectRequest, settings.autoReconnectIntervalSeconds, terminalHistory]
  );

  const handleSessionFormSubmit = useCallback(
    async (result: SessionFormResult): Promise<string | undefined> => {
      try {
        const savedProfile = await persistSession(result);
        setSessionFormOpen(false);
        setEditingSession(undefined);

        if (result.connectNow) {
          void connectSession({ ...savedProfile, ...result.credentials });
        } else {
          appendEvent(`Saved session profile ${result.profile.name}.`);
        }
        return undefined;
      } catch (error) {
        const message = error instanceof Error ? error.message : 'Could not save session profile.';
        appendEvent(message);
        return message;
      }
    },
    [appendEvent, connectSession, persistSession]
  );

  const openLocalTerminal = useCallback(async (
    profile: NonNullable<TerminalTabState['localProfile']>, tabId = `local-${crypto.randomUUID()}`, activate = true
  ) => {
    const connectionId = crypto.randomUUID();
    const localTab: TerminalTabState = {
      id: tabId,
      title: profile.label,
      localProfile: profile,
      session: {
        id: tabId, name: profile.label, connectionType: 'local', host: '', port: 0, username: '',
        authType: 'password', groupName: 'Local', environment: 'custom',
        keepAliveEnabled: false, keepAliveIntervalSeconds: 30, loggingEnabled: false
      },
      connectionId,
      status: 'connecting',
      createdAt: nowIso()
    };
    terminalHistory.open(tabId, localTab.session.id, connectionId);
    setTabs((current) => current.some((tab) => tab.id === tabId)
      ? current.map((tab) => tab.id === tabId ? localTab : tab)
      : [...current, localTab]);
    if (activate) setActiveTabId(tabId);

    try {
      await window.shellx.terminal.startLocal({ profileId: profile.id, connectionId, cols: 120, rows: 36 });
    } catch (error) {
      const message = error instanceof Error ? error.message : 'Could not start the local terminal.';
      setTabs((current) => current.map((tab) => tab.connectionId === connectionId ? { ...tab, status: 'error' } : tab));
      appendEvent(`${profile.label}: ${message}`);
    }
  }, [appendEvent, terminalHistory]);

  const closeTab = useCallback(
    (tabId: string) => {
      tabConnectionsRef.current.delete(tabId);
      const closing = tabs.find((tab) => tab.id === tabId);
      if (closing?.connectionId) {
        pendingDirectoryRestoresRef.current.delete(closing.connectionId);
        if (closing.localProfile) {
          void window.shellx.terminal.stopLocal(closing.connectionId).catch((error: Error) => appendEvent(error.message));
        } else {
          void window.shellx.session.disconnect(closing.connectionId);
        }
        terminalHistory.close(closing.connectionId);
      }

      setTabs((current) => {
        const remaining = current.filter((tab) => tab.id !== tabId);
        if (remaining.length === 0) {
          return [];
        }
        if (tabId === activeTabId) {
          setActiveTabId(remaining[remaining.length - 1].id);
        }
        return remaining;
      });
    },
    [activeTabId, appendEvent, tabs, terminalHistory]
  );

  const moveTab = useCallback((draggedTabId: string, targetTabId: string, position: TabMovePosition) => {
    if (draggedTabId === targetTabId) {
      return;
    }

    setTabs((current) => {
      const draggedIndex = current.findIndex((tab) => tab.id === draggedTabId);
      const targetIndex = current.findIndex((tab) => tab.id === targetTabId);
      if (draggedIndex === -1 || targetIndex === -1) {
        return current;
      }

      const next = [...current];
      const [draggedTab] = next.splice(draggedIndex, 1);
      const targetIndexAfterRemoval = next.findIndex((tab) => tab.id === targetTabId);
      if (!draggedTab || targetIndexAfterRemoval === -1) {
        return current;
      }

      const insertIndex = position === 'after' ? targetIndexAfterRemoval + 1 : targetIndexAfterRemoval;
      next.splice(insertIndex, 0, draggedTab);
      return next;
    });
  }, []);

  const reconnectActiveTab = useCallback(
    async (tabId: string) => {
      const tab = tabs.find((t) => t.id === tabId);
      if (!tab) {
        return;
      }
      if (tab.localProfile) {
        if (tab.status !== 'disconnected' && tab.status !== 'error') return;
        await openLocalTerminal(tab.localProfile, tabId);
        return;
      }
      appendEvent(`Reconnecting to ${tab.session.name}...`);
      await connectSession(tab.session, tabId, { status: 'reconnecting', workingDirectory: tab.workingDirectory });
    },
    [appendEvent, connectSession, openLocalTerminal, tabs]
  );

  const copyTerminalTab = useCallback(
    (sourceTabId: string, keepActiveTab = false): string | undefined => {
      const sourceTab = tabs.find((tab) => tab.id === sourceTabId);
      if (!sourceTab) {
        return undefined;
      }
      if (sourceTab.localProfile) {
        const localTabId = `local-${crypto.randomUUID()}`;
        void openLocalTerminal(sourceTab.localProfile, localTabId, !keepActiveTab);
        return localTabId;
      }

      const newTabId = `${sourceTab.session.connectionType ?? 'ssh'}-${sourceTab.session.id}-${crypto.randomUUID()}`;
      void connectSession(sourceTab.session, newTabId, {
        keepActiveTab,
        workingDirectory: keepActiveTab ? undefined : sourceTab.workingDirectory
      });
      if (keepActiveTab) appendEvent(`Split terminal started from ${sourceTab.title}.`);
      return newTabId;
    },
    [appendEvent, connectSession, openLocalTerminal, tabs]
  );

  const getTerminalReplayText = useCallback(
    (tabId: string): string => {
      const tab = tabs.find((candidate) => candidate.id === tabId);
      if (!tab?.connectionId) {
        return '';
      }

      return terminalHistory.replay(tab.connectionId);
    },
    [tabs, terminalHistory]
  );

  const requestSessionConnection = useCallback(
    (session: SessionProfile) => {
      if (session.authType === 'password' || session.hasStoredCredentials) {
        void connectSession(session);
        return;
      }

      setEditingSession(session);
      setSessionFormOpen(true);
    },
    [connectSession]
  );

  const recordCommandUsage = useCallback((command: string) => {
    setFrequentCommands((current) => upsertCommandUsage(current, command));
  }, []);

  const recordCommandAudit = useCallback((
    command: string,
    tab: TerminalTabState | undefined,
    source: CommandAuditSource,
    action: CommandAuditAction,
    targetCount?: number
  ) => {
    const trimmed = command.trim();
    if (!trimmed || tab?.localProfile) {
      return;
    }
    const entry = createCommandAuditEntry({
      command: trimmed,
      tab,
      source,
      action,
      targetCount
    });
    if (!entry) {
      return;
    }
    setCommandAuditEntries((current) => {
      const updated = pruneCommandAuditEntries(
        [entry, ...current],
        settings.auditSessionsPerServer,
        settings.auditSessionIdleMinutes
      );
      return saveCommandAuditEntries(updated);
    });
  }, [settings.auditSessionIdleMinutes, settings.auditSessionsPerServer]);

  const recordTerminalSubmittedCommand = useCallback((command: string, tab: TerminalTabState) => {
    if (tab.localProfile || !shouldAuditCommand(command)) {
      return;
    }
    recordCommandUsage(command);
    recordCommandAudit(command, tab, 'terminal', 'executed');
  }, [recordCommandAudit, recordCommandUsage]);

  const recordBulkAuditCommand = useCallback((
    command: string,
    connectionId: string,
    action: CommandAuditAction,
    targetCount: number
  ) => {
    if (!shouldAuditCommand(command)) {
      return;
    }
    const targetTab = tabs.find((tab) => tab.connectionId === connectionId);
    recordCommandAudit(command, targetTab, 'bulk', action, targetCount);
    if (action === 'executed') {
      recordCommandUsage(command);
    }
  }, [recordCommandAudit, recordCommandUsage, tabs]);

  const recordProcessSignalAudit = useCallback((command: string, connectionId: string) => {
    const targetTab = tabs.find((tab) => tab.connectionId === connectionId);
    recordCommandAudit(command, targetTab, 'system', 'executed');
  }, [recordCommandAudit, tabs]);

  const recordSecurityScanAudit = useCallback((connectionIds: string[]) => {
    for (const connectionId of new Set(connectionIds)) {
      const targetTab = tabs.find((tab) => tab.connectionId === connectionId);
      recordCommandAudit(
        'Security Scanner: inspect ports and vulnerability indicators',
        targetTab,
        'system',
        'executed',
        connectionIds.length,
      );
    }
  }, [recordCommandAudit, tabs]);

  const clearCommandAudit = useCallback(async () => {
    if (!(await window.shellx.dialog.confirm('Clear all saved ShellX command audit entries from this device?'))) {
      return;
    }
    setCommandAuditEntries([]);
    saveCommandAuditEntries([]);
    appendEvent('Command audit log cleared.');
  }, [appendEvent]);

  const copyCommandAuditCsv = useCallback((entries: CommandAuditEntry[] = commandAuditEntries) => {
    const csv = serializeCommandAuditCsv(entries);
    void window.shellx.clipboard
      .writeText(csv)
      .then(() => appendEvent(`Copied ${entries.length} command audit row${entries.length === 1 ? '' : 's'} as CSV.`))
      .catch(() => appendEvent('Could not copy command audit CSV.'));
  }, [appendEvent, commandAuditEntries]);

  const downloadCommandAudit = useCallback((entries: CommandAuditEntry[] = commandAuditEntries) => {
    downloadCommandAuditCsv(entries);
    appendEvent(`Exported ${entries.length} command audit row${entries.length === 1 ? '' : 's'} as CSV.`);
  }, [appendEvent, commandAuditEntries]);

  const handleAddCustomCommand = useCallback((name: string, command: string) => {
    setCustomCommands((current) => {
      const updated = [
        ...current,
        {
          id: `custom-${Date.now()}`,
          scope: 'Custom',
          name,
          command,
          category: 'Custom'
        }
      ];
      localStorage.setItem(customCommandsStorageKey, JSON.stringify(updated));
      return updated;
    });
  }, []);

  const sendCommandToActiveTerminal = useCallback(
    (command: string, runNow: boolean, source: CommandAuditSource = 'snippet') => {
      if (!activeTerminalTab?.connectionId || activeTerminalTab.status !== 'connected') {
        appendEvent('Select a connected remote tab to run a server command.');
        return;
      }

      if (!shouldAuditCommand(command)) {
        appendEvent('Ignored ShellX audit export text; it was not added to command audit history.');
        return;
      }
      window.shellx.terminal.sendInput(activeTerminalTab.connectionId, runNow ? `${command}\r` : command);
      recordCommandAudit(command, activeTerminalTab, source, runNow ? 'executed' : 'inserted');
      if (runNow) {
        recordCommandUsage(command);
      }
      appendEvent(`${runNow ? 'Ran' : 'Inserted'} command on ${activeTerminalTab.title}.`);
    },
    [activeTerminalTab, appendEvent, recordCommandAudit, recordCommandUsage]
  );

  const copyCommandToClipboard = useCallback(
    (command: string) => {
      void window.shellx.clipboard
        .writeText(command)
        .then(() => appendEvent('Copied command to clipboard.'))
        .catch(() => appendEvent('Could not copy command to clipboard.'));
    },
    [appendEvent]
  );

  const insertSftpPath = useCallback((connection: SftpConnectionOption, path: string): void => {
    const tab = tabs.find((candidate) => candidate.id === connection.tabId &&
      candidate.connectionId === connection.connectionId && candidate.status === 'connected');
    if (!tab) throw new Error('The SSH terminal for this file is no longer connected.');
    if (/[\u0000-\u001f\u007f-\u009f]/.test(path)) {
      throw new Error('This path contains control characters. Copy it to the clipboard instead.');
    }

    const quotedPath = /^[\w./-]+$/.test(path) ? path : quoteShellPath(path);
    if (sftpWorkspaceMode || activeActivity === 'bulk') openActivity('explorer');
    setActiveTabId(tab.id);
    window.shellx.terminal.sendInput(connection.connectionId, quotedPath);
  }, [activeActivity, openActivity, sftpWorkspaceMode, tabs]);

  const getTerminalLogText = useCallback(
    (tabId: string): string => {
      const tab = tabs.find((candidate) => candidate.id === tabId);
      if (!tab?.connectionId) {
        return '';
      }

      const body = terminalHistory.lines(tab.connectionId);
      if (!body) {
        return '';
      }

      return [
        `ShellX terminal log`,
        `Session: ${tab.title}`,
        ...(tab.localProfile ? ['Local terminal'] : [
          `Endpoint: ${formatEndpoint(tab.session)}`,
          `User: ${tab.session.username || 'runtime'}`
        ]),
        `Captured: ${new Date().toISOString()}`,
        '',
        ...body
      ].join('\n');
    },
    [tabs, terminalHistory]
  );

  const copyTabLabelToClipboard = useCallback(
    (tabId: string) => {
      const tab = tabs.find((candidate) => candidate.id === tabId);
      if (!tab) {
        return;
      }

      const label = tab.localProfile ? tab.title : `${tab.title} ${formatEndpoint(tab.session)} - ${tab.session.username || 'runtime'}`;
      void window.shellx.clipboard
        .writeText(label)
        .then(() => appendEvent(`Copied tab label for ${tab.title}.`))
        .catch(() => appendEvent(`Could not copy tab label for ${tab.title}.`));
    },
    [appendEvent, tabs]
  );

  const copyTerminalLogToClipboard = useCallback(
    (tabId: string) => {
      const tab = tabs.find((candidate) => candidate.id === tabId);
      const logText = getTerminalLogText(tabId);
      if (!tab || !logText.trim()) {
        appendEvent('No terminal log is available for that tab yet.');
        return;
      }

      void window.shellx.clipboard
        .writeText(logText)
        .then(() => appendEvent(`Copied terminal log for ${tab.title}.`))
        .catch(() => appendEvent(`Could not copy terminal log for ${tab.title}.`));
    },
    [appendEvent, getTerminalLogText, tabs]
  );

  const saveTerminalLog = useCallback(
    async (tabId: string) => {
      const tab = tabs.find((candidate) => candidate.id === tabId);
      const logText = getTerminalLogText(tabId);
      if (!tab || !logText.trim()) {
        appendEvent('No terminal log is available for that tab yet.');
        return;
      }

      const filePath = await window.shellx.dialog.showSaveDialog({
        title: `Save terminal log - ${tab.title}`,
        defaultPath: `${sanitizeFilename(tab.title)}-${new Date().toISOString().replace(/[:.]/g, '-')}.log`,
        filters: [
          { name: 'Log files', extensions: ['log', 'txt'] },
          { name: 'All files', extensions: ['*'] }
        ]
      });

      if (!filePath) {
        return;
      }

      const result = await window.shellx.shell.writeTextFile(filePath, logText);
      appendEvent(result.success ? `Saved terminal log for ${tab.title}.` : result.error ?? `Could not save terminal log for ${tab.title}.`);
    },
    [appendEvent, getTerminalLogText, tabs]
  );

  useEffect(() => {
    void refreshSecurityStatus().catch((error) => {
      setSecurityError(error instanceof Error ? error.message : 'Could not read secure vault status.');
    });
  }, [refreshSecurityStatus]);

  useEffect(() => {
    if (!securityStatus?.unlocked) {
      return undefined;
    }

    let alive = true;
    window.shellx.session
      .list()
      .then((savedSessions) => {
        if (!alive) {
          return;
        }
        setSessions(savedSessions);
        appendEvent(`Loaded ${savedSessions.length} saved session profile${savedSessions.length === 1 ? '' : 's'}.`);
      })
      .catch((error) => {
        const message = error instanceof Error ? error.message : 'Could not load saved sessions.';
        appendEvent(message);
      });

    return () => {
      alive = false;
    };
  }, [appendEvent, securityStatus?.unlocked]);

  useEffect(() => {
    localStorage.setItem(frequentCommandsStorageKey, JSON.stringify(frequentCommands));
  }, [frequentCommands]);

  useEffect(() => {
    const connectionIds = connectedMetricsKey.split('|').filter(Boolean);
    if (connectionIds.length === 0) {
      return undefined;
    }

    let cancelled = false;
    const pollMetrics = (): void => {
      const now = Date.now();
      for (const connectionId of connectionIds) {
        if (metricsInFlightRef.current.has(connectionId)) {
          continue;
        }
        const lastTerminalDataAt = terminalHistory.lastDataAt(connectionId);
        if (now - lastTerminalDataAt < terminalMetricsQuietWindowMs) {
          continue;
        }
        metricsInFlightRef.current.add(connectionId);
        const metricsStartedAt = performance.now();
        void window.shellx.session
          .metrics(connectionId)
          .then((metrics: SSHResourceMetrics) => {
            if (cancelled) {
              return;
            }
            const latencyMs = Math.max(1, Math.round(performance.now() - metricsStartedAt));
            pendingMetricUpdatesRef.current.set(connectionId, { latencyMs, resourceMetrics: metrics });
            scheduleMetricFlush();
          })
          .catch(() => {
            if (cancelled) {
              return;
            }
            pendingMetricUpdatesRef.current.set(connectionId, { resourceMetrics: undefined });
            scheduleMetricFlush();
          })
          .finally(() => {
            metricsInFlightRef.current.delete(connectionId);
          });
      }
    };

    pollMetrics();
    const timer = window.setInterval(pollMetrics, 2000);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [connectedMetricsKey, scheduleMetricFlush, terminalHistory]);

  useEffect(() => {
    return () => {
      if (metricFlushFrameRef.current !== undefined) {
        window.cancelAnimationFrame(metricFlushFrameRef.current);
        metricFlushFrameRef.current = undefined;
      }
      pendingMetricUpdatesRef.current.clear();
    };
  }, []);

  const retryDisconnectedTabs = useEffectEvent(() => {
    for (const tab of tabs) {
      if (tab.localProfile || tab.status !== 'disconnected' || !comesBack(tab.session) || autoRetryingTabIdsRef.current.has(tab.id)) {
        continue;
      }

      autoRetryingTabIdsRef.current.add(tab.id);
      void connectSession(tab.session, tab.id, {
        silent: true,
        keepActiveTab: true,
        status: 'reconnecting',
        workingDirectory: tab.workingDirectory
      }).finally(() => {
        autoRetryingTabIdsRef.current.delete(tab.id);
      });
    }
  });

  const hasDisconnectedTabs = tabs.some((tab) => tab.status === 'disconnected' && !tab.localProfile && comesBack(tab.session));
  useEffect(() => {
    if (!settings.autoReconnectEnabled || !hasDisconnectedTabs) return;

    // Health updates can arrive more often than the retry interval.
    const retryIntervalMs = Math.max(1, settings.autoReconnectIntervalSeconds) * 1000;
    const retryTimer = window.setInterval(() => retryDisconnectedTabs(), retryIntervalMs);
    return () => window.clearInterval(retryTimer);
  }, [hasDisconnectedTabs, settings.autoReconnectEnabled, settings.autoReconnectIntervalSeconds]);

  useEffect(() => {
    const unsubscribeStatus = window.shellx.terminal.onStatus((event: TerminalStatusEvent) => {
      if (event.status === 'disconnected' || event.status === 'error') {
        pendingDirectoryRestoresRef.current.delete(event.connectionId);
      }
      const isSilent = silentConnectionIdsRef.current.has(event.connectionId);
      const refused = finalRefusal.test(event.message ?? '');
      const nextStatus = isSilent && event.status === 'error' && !refused ? 'disconnected' : event.status;
      setTabs((current) =>
        current.map((tab) =>
          tab.connectionId === event.connectionId
            ? {
                ...tab,
                status: nextStatus,
                notice: event.message ?? tab.notice,
                suppressConnectionNotice: tab.suppressConnectionNotice || isSilent
              }
            : tab
        )
      );
      if (event.message && !isSilent) {
        appendEvent(event.message);
      }
      if (event.status === 'connected') {
        silentConnectionIdsRef.current.delete(event.connectionId);
        if (isSilent) {
          clearConnectionNoticeSuppression(event.connectionId);
        }
      } else if (event.status === 'error') {
        window.setTimeout(() => silentConnectionIdsRef.current.delete(event.connectionId), 5000);
      }
    });

    const unsubscribeError = window.shellx.terminal.onError((event) => {
      const isSilent = event.connectionId ? silentConnectionIdsRef.current.has(event.connectionId) : false;
      if (!isSilent) {
        appendEvent(event.message);
      }
    });

    return () => {
      unsubscribeStatus();
      unsubscribeError();
    };
  }, [appendEvent, clearConnectionNoticeSuppression]);

  useEffect(() => {
    activeActivityRef.current = activeActivity;
  }, [activeActivity]);

  useEffect(() => {
    activeContextConnectionIdRef.current = activeTab?.connectionId;
  }, [activeTab?.connectionId]);

  useEffect(() => {
    const unsubscribeData = window.shellx.terminal.onData((event: TerminalDataEvent) => {
      if (!terminalHistory.append(event.connectionId, event.data)) return;

      if (
        activeActivityRef.current === 'ai' &&
        event.connectionId === activeContextConnectionIdRef.current &&
        terminalContextRefreshTimerRef.current === undefined
      ) {
        terminalContextRefreshTimerRef.current = window.setTimeout(() => {
          terminalContextRefreshTimerRef.current = undefined;
          setTerminalContextVersion((version) => version + 1);
        }, 250);
      }
    });

    return () => {
      unsubscribeData();
      if (terminalContextRefreshTimerRef.current !== undefined) {
        window.clearTimeout(terminalContextRefreshTimerRef.current);
        terminalContextRefreshTimerRef.current = undefined;
      }
    };
  }, [terminalHistory]);

  useEffect(() => {
    const onCycleTerminalTab = (event: KeyboardEvent): void => {
      if (!(event.ctrlKey || event.metaKey) || event.key !== 'Tab') {
        return;
      }
      // A remote desktop has tabs of its own.
      if (event.target instanceof Element && event.target.closest('.desktop-view')) {
        return;
      }

      event.preventDefault();
      event.stopPropagation();
      if (tabs.length < 2) {
        return;
      }

      const step = event.shiftKey ? -1 : 1;
      setActiveTabId((current) => {
        const currentIndex = Math.max(0, tabs.findIndex((tab) => tab.id === current));
        return tabs[(currentIndex + step + tabs.length) % tabs.length].id;
      });
    };

    const onKeyDown = (event: KeyboardEvent): void => {
      const commandKey = event.ctrlKey || event.metaKey;

      if (commandKey && event.shiftKey && event.key.toLowerCase() === 'p') {
        event.preventDefault();
        setCommandPaletteOpen(true);
      }
      if (commandKey && event.key.toLowerCase() === 'n') {
        event.preventDefault();
        setEditingSession(undefined);
        setSessionFormOpen(true);
      }
      if (commandKey && event.key.toLowerCase() === 'w') {
        event.preventDefault();
        if (activeTabId) {
          closeTab(activeTabId);
        }
      }
      if (commandKey && event.key.toLowerCase() === 'b') {
        event.preventDefault();
        toggleSidebar();
      }
      if (commandKey && event.key === '`') {
        event.preventDefault();
        toggleBottomPanel();
      }
      if (commandKey && event.shiftKey && event.key.toLowerCase() === 'e') {
        event.preventDefault();
        openActivity('explorer');
      }
      if (commandKey && event.shiftKey && event.key.toLowerCase() === 's') {
        event.preventDefault();
        if (visibleActivityIdSet.has('snippets')) {
          openActivity('snippets');
        }
      }
      if (commandKey && event.shiftKey && event.key.toLowerCase() === 't') {
        event.preventDefault();
        if (visibleActivityIdSet.has('tasks')) {
          openActivity('tasks');
        }
      }
      if (commandKey && event.shiftKey && event.key.toLowerCase() === 'h') {
        event.preventDefault();
        if (visibleActivityIdSet.has('health')) {
          openActivity('health');
        }
      }
      if (commandKey && event.shiftKey && event.key.toLowerCase() === 'm') {
        event.preventDefault();
        if (visibleActivityIdSet.has('scanner')) {
          openActivity('scanner');
        }
      }
      if (commandKey && event.shiftKey && event.key.toLowerCase() === 'a') {
        event.preventDefault();
        if (visibleActivityIdSet.has('ai')) {
          openActivity('ai');
        }
      }
      if (commandKey && event.shiftKey && event.key.toLowerCase() === 'l') {
        event.preventDefault();
        if (visibleActivityIdSet.has('logs')) {
          openActivity('logs');
          setBottomPanelVisible(true);
        }
      }
      // Zoom in: Ctrl+= (not Ctrl++ since = and + are on same key)
      if (commandKey && (event.key === '=' || event.key === '+')) {
        event.preventDefault();
        setFontSize((s) => Math.min(32, s + 1));
      }
      // Zoom out: Ctrl+-
      if (commandKey && event.key === '-') {
        event.preventDefault();
        setFontSize((s) => Math.max(8, s - 1));
      }
      // Reset zoom: Ctrl+0
      if (commandKey && event.key === '0') {
        event.preventDefault();
        setFontSize(14);
      }
    };

    // Capture the tab shortcut before xterm handles it as terminal input.
    window.addEventListener('keydown', onCycleTerminalTab, true);
    window.addEventListener('keydown', onKeyDown);
    return () => {
      window.removeEventListener('keydown', onCycleTerminalTab, true);
      window.removeEventListener('keydown', onKeyDown);
    };
  }, [activeTabId, closeTab, openActivity, tabs, toggleBottomPanel, toggleSidebar, visibleActivityIdSet]);

  const commands = useMemo(() => {
    const activityCommands = [
      visibleActivityIdSet.has('snippets')
        ? {
            id: 'open-snippets',
            label: 'Open Command Snippets',
            shortcut: 'Ctrl+Shift+S',
            action: () => openActivity('snippets')
          }
        : undefined,
      visibleActivityIdSet.has('tasks')
        ? {
            id: 'open-task-manager',
            label: 'Open Task Manager',
            shortcut: 'Ctrl+Shift+T',
            action: () => openActivity('tasks')
          }
        : undefined,
      visibleActivityIdSet.has('tunnels')
        ? {
            id: 'open-tunnels',
            label: 'Open SSH Tunnels',
            shortcut: '',
            action: () => openActivity('tunnels')
          }
        : undefined,
      visibleActivityIdSet.has('ai')
        ? {
            id: 'open-ai',
            label: 'Open AI Assistant',
            shortcut: 'Ctrl+Shift+A',
            action: () => openActivity('ai')
          }
        : undefined,
      visibleActivityIdSet.has('health')
        ? {
            id: 'open-health',
            label: 'Open Server Health',
            shortcut: 'Ctrl+Shift+H',
            action: () => openActivity('health')
          }
        : undefined,
      visibleActivityIdSet.has('scanner')
        ? {
            id: 'open-security-scanner',
            label: 'Open Security Scanner',
            shortcut: 'Ctrl+Shift+M',
            action: () => openActivity('scanner')
          }
        : undefined,
      visibleActivityIdSet.has('logs')
        ? {
            id: 'open-logs',
            label: 'Open Logs & Audit',
            shortcut: 'Ctrl+Shift+L',
            action: () => openActivity('logs')
          }
        : undefined,
      visibleActivityIdSet.has('bulk')
        ? {
            id: 'open-bulk',
            label: 'Open Bulk Executor',
            shortcut: '',
            action: () => openActivity('bulk')
          }
        : undefined,
      visibleActivityIdSet.has('sftp')
        ? {
            id: 'open-sftp',
            label: 'Open SFTP Browser',
            shortcut: '',
            action: () => openActivity('sftp')
          }
        : undefined
    ].filter((command): command is { id: string; label: string; shortcut: string; action: () => void } => Boolean(command));

    return [
      {
        id: 'new-session',
        label: 'Create New Session',
        shortcut: 'Ctrl+N',
        action: () => {
          setEditingSession(undefined);
          setSessionFormOpen(true);
        }
      },
      {
        id: 'import-sessions',
        label: 'Import from MobaXterm or PuTTY',
        shortcut: '',
        action: () => setImportOpen('later')
      },
      {
        id: 'toggle-sidebar',
        label: 'Toggle Sidebar',
        shortcut: 'Ctrl+B',
        action: toggleSidebar
      },
      {
        id: 'toggle-bottom',
        label: 'Toggle Bottom Panel',
        shortcut: 'Ctrl+`',
        action: toggleBottomPanel
      },
      ...activityCommands,
      {
        id: 'open-settings',
        label: 'Open Settings',
        shortcut: '',
        action: () => openActivity('settings')
      },
      {
        id: 'open-tour',
        label: 'Show ShellX Tour',
        shortcut: '',
        action: () => setTourOpen(true)
      },
      {
        id: 'open-about',
        label: 'Open About ShellX',
        shortcut: '',
        action: () => setAboutDialogOpen(true)
      },
      {
        id: 'check-updates',
        label: 'Check for Updates',
        shortcut: '',
        action: () => {
          setAboutDialogOpen(true);
          void checkForUpdates();
        }
      },
      {
        id: 'reconnect',
        label: 'Reconnect Current Session',
        shortcut: '',
        action: () => {
          if (activeTabId) {
            void reconnectActiveTab(activeTabId);
          }
        }
      }
    ];
  }, [activeTabId, checkForUpdates, openActivity, reconnectActiveTab, toggleBottomPanel, toggleSidebar, visibleActivityIdSet]);

  const runUpdate = async (): Promise<void> => {
    if (
      update.found?.ready &&
      tabs.length > 0 &&
      !(await window.shellx.dialog.confirm('Restart ShellX to install the update? This closes all connections, transfers and local terminals.'))
    ) {
      return;
    }
    // About shows what went wrong.
    if (!(await proceedWithUpdate())) setAboutDialogOpen(true);
  };

  const importSessions = importOpen && (
    <ImportSessions
      firstStart={importOpen === 'first-start'}
      settings={settings}
      onImported={(savedSessions, count) => {
        setSessions(savedSessions);
        setImportOpen(undefined);
        appendEvent(`Imported ${count} connection${count === 1 ? '' : 's'}.`);
      }}
      onClose={() => setImportOpen(undefined)}
    />
  );

  if (!securityStatus?.unlocked || importOpen === 'first-start') {
    return (
      <div className="app-shell">
        <header className="title-bar vault-title-bar">
          <WindowControls />
        </header>
        {securityStatus?.unlocked ? (
          importSessions
        ) : securityStatus?.configured === false && (tourOpen ?? true) ? (
          <WelcomeSlides firstStart onClose={() => setTourOpen(false)} />
        ) : (
          <MasterPasswordGate
            key={securityGateVersion}
            status={securityStatus}
            error={securityError}
            busy={securityBusy}
            onSetup={setupMasterVault}
            onUnlock={unlockMasterVault}
            onResetAppData={resetAppData}
          />
        )}
      </div>
    );
  }

  return (
    <div className="app-shell">
      <TitleBar
        onOpenPalette={() => setCommandPaletteOpen(true)}
        onNewSession={() => {
          setEditingSession(undefined);
          setSessionFormOpen(true);
        }}
        onOpenSettings={() => openActivity('settings')}
        onOpenAbout={() => setAboutDialogOpen(true)}
        update={update}
        onUpdate={() => void runUpdate()}
        sidebarVisible={sidebarVisible}
        bottomPanelVisible={bottomPanelVisible}
        onToggleSidebar={toggleSidebar}
        onToggleBottomPanel={toggleBottomPanel}
        viewActivityOptions={viewActivityOptions}
        onToggleActivityVisibility={toggleActivityVisibility}
      />
      <ActivityBar activeActivity={activeActivity} visibleActivityIds={visibleActivityIdSet} onSelectActivity={selectActivity} />
      <div
        className={`app-body ${sidebarVisible && !sftpWorkspaceMode ? '' : 'sidebar-collapsed'}`}
        style={sidebarVisible && !sftpWorkspaceMode ? { gridTemplateColumns: `${sidebarWidth}px 1fr` } : undefined}
      >
        {sidebarVisible && !sftpWorkspaceMode && (
          <PrimarySidebar
            width={sidebarWidth}
            onResize={setSidebarWidth}
            onCollapse={() => setSidebarVisible(false)}
            activeActivity={activeActivity}
            sessions={sessions}
            activeSessionId={activeTab?.session.id}
            recentSessionIds={recentSessionIds}
            activeSessionName={activeTab?.title}
            bulkSelectedServerKeys={bulkSelectedServerKeys}
            onBulkSelectedServerKeysChange={setBulkSelectedServerKeys}
            activeConnectionReady={Boolean(activeTerminalTab?.connectionId && activeTerminalTab.status === 'connected')}
            frequentCommands={frequentCommands}
            customCommands={customCommands}
            onAddCustomCommand={handleAddCustomCommand}
            onInsertCommand={(command) => sendCommandToActiveTerminal(command, false, 'snippet')}
            onRunCommand={(command, source = 'snippet') => sendCommandToActiveTerminal(command, true, source)}
            onCopyCommand={copyCommandToClipboard}
            onOpenSession={requestSessionConnection}
            onEditSession={(session) => {
              setEditingSession(session);
              setSessionFormOpen(true);
            }}
            onToggleSessionFavorite={toggleSessionFavorite}
            onDeleteSession={(sessionId) => {
              void window.shellx.session.remove(sessionId).then((savedSessions) => {
                setSessions(savedSessions);
                setRecentSessionIds((current) => {
                  const updated = current.filter((id) => id !== sessionId);
                  localStorage.setItem(recentSessionIdsStorageKey, JSON.stringify(updated));
                  return updated;
                });
                // Without its tab, nobody could end a connection any more.
                for (const tab of tabs.filter((candidate) => candidate.session.id === sessionId)) closeTab(tab.id);
                terminalHistory.closeSession(sessionId);
                appendEvent(`Removed session profile ${sessionId}.`);
              });
            }}
            onNewSession={() => {
              setEditingSession(undefined);
              setSessionFormOpen(true);
            }}
            onImportSessions={() => setImportOpen('later')}
            eventLog={eventLog}
            commandAuditEntries={commandAuditEntries}
            onClearCommandAudit={clearCommandAudit}
            onCopyCommandAuditCsv={copyCommandAuditCsv}
            onDownloadCommandAuditCsv={downloadCommandAudit}
            onAuditBulkCommand={recordBulkAuditCommand}
            onAuditProcessSignal={recordProcessSignalAudit}
            onAuditSecurityScan={recordSecurityScanAudit}
            onSaveTunnels={saveTunnels}
            terminalTabs={terminalTabs}
            serverTabs={serverTabs}
            activeTerminalTab={activeTerminalTab}
            activeTerminalContextLines={activeTerminalTab ? activeTerminalContextLines : []}
            settings={settings}
            onSettingsChange={updateSettings}
            securityStatus={securityStatus}
            onAskForPasswordOnOpenChange={setAskForPasswordOnOpen}
            onSetMasterPassword={() => setSetPasswordOpen(true)}
            onLockVault={lockMasterVault}
            onResetAppData={resetAppData}
          />
        )}
        <main className="workspace-region">
          <div
            className={`terminal-and-sftp ${terminalSftpVisible ? 'is-docked' : ''} ${sftpWorkspaceMode ? 'is-sftp-workbench' : ''}`}
            style={{ '--terminal-sftp-width': `${terminalSftpWidth}%` } as CSSProperties}
          >
            <TerminalWorkspace
              tabs={tabs}
              activeTabId={activeTabId}
              isWorkspaceVisible={!sftpWorkspaceMode}
              isBulkMode={activeActivity === 'bulk'}
              bulkSelectedConnectionIds={bulkSelectedConnectionIds}
              fontSize={fontSize}
              onFontSizeChange={setFontSize}
              sftpOpen={terminalSftpVisible}
              onTerminalDirectory={reportTerminalDirectory}
              onToggleSftp={toggleTerminalSftp}
              onActivateTab={setActiveTabId}
              onCloseTab={closeTab}
              onMoveTab={moveTab}
              onNewTab={() => setSessionFormOpen(true)}
              onNewLocalTab={(profile) => void openLocalTerminal(profile)}
              onReconnect={(tabId) => void reconnectActiveTab(tabId)}
              onDuplicateTab={copyTerminalTab}
              onCopyTabLabel={copyTabLabelToClipboard}
              onCopyTabLog={copyTerminalLogToClipboard}
              onSaveTabLog={(tabId) => void saveTerminalLog(tabId)}
              onCreateSplitTab={(tabId) => copyTerminalTab(tabId, true)}
              getTerminalReplayText={getTerminalReplayText}
              onToggleKeepalive={toggleTabKeepalive}
              onSetKeepaliveInterval={setTabKeepaliveInterval}
              onCommandSubmitted={recordTerminalSubmittedCommand}
            />
            {terminalSftpVisible && (
              <div
                className="terminal-sftp-divider"
                role="separator"
                aria-label="Resize SFTP pane"
                aria-controls="workspace-sftp"
                aria-orientation="vertical"
                aria-valuemin={25}
                aria-valuemax={72}
                aria-valuenow={terminalSftpWidth}
                tabIndex={0}
                title="Drag to resize the SFTP pane"
                onPointerDown={(event) => {
                  if (event.button !== 0) return;
                  sftpResizeBounds.current = event.currentTarget.parentElement?.getBoundingClientRect() ?? null;
                  event.currentTarget.setPointerCapture(event.pointerId);
                  event.preventDefault();
                }}
                onPointerMove={(event) => {
                  const bounds = sftpResizeBounds.current;
                  if (bounds && event.currentTarget.hasPointerCapture(event.pointerId)) {
                    resizeTerminalSftp(100 * (bounds.right - event.clientX) / bounds.width);
                  }
                }}
                onLostPointerCapture={() => { sftpResizeBounds.current = null; }}
                onKeyDown={(event) => {
                  if (event.key !== 'ArrowLeft' && event.key !== 'ArrowRight') return;
                  event.preventDefault();
                  resizeTerminalSftp(terminalSftpWidth + (event.key === 'ArrowLeft' ? 5 : -5));
                }}
              />
            )}
            <div id="workspace-sftp" className="workspace-sftp" hidden={!terminalSftpVisible && !sftpWorkspaceMode}>
              <SftpPanel
                mode={sftpWorkspaceMode ? 'workbench' : terminalSftpVisible ? 'docked' : 'hidden'}
                connections={activeSftpConnections}
                activeConnectionId={activeSftpConnectionId}
                selectedConnectionIds={sftpSelectedConnectionIds}
                onSelectedConnectionIdsChange={setSftpSelectedConnectionIds}
                browserPaths={sftpBrowserPaths}
                onBrowserPathsChange={setSftpBrowserPaths}
                terminalPath={activeSftpConnectionId ? activeTab?.workingDirectory : undefined}
                onSelectTerminal={setActiveTabId}
                onCloseDock={() => setTerminalSftpOpen(false)}
                onInsertPath={insertSftpPath}
                onTransferError={appendEvent}
              />
            </div>
          </div>
          {bottomPanelVisible && (
            <BottomPanel
              activeActivity={activeActivity}
              eventLog={eventLog}
              height={bottomPanelHeight}
              onResize={setBottomPanelHeight}
              onCollapse={() => setBottomPanelVisible(false)}
            />
          )}
        </main>
      </div>
      <StatusBar
        activeTab={activeTab}
        sidebarVisible={sidebarVisible}
        autoReconnectEnabled={settings.autoReconnectEnabled}
        autoReconnectIntervalSeconds={settings.autoReconnectIntervalSeconds}
        onToggleSidebar={toggleSidebar}
        onToggleAutoReconnect={() => updateSettings({ ...settings, autoReconnectEnabled: !settings.autoReconnectEnabled })}
      />
      {commandPaletteOpen && (
        <CommandPalette commands={commands} onClose={() => setCommandPaletteOpen(false)} />
      )}
      {aboutDialogOpen && (
        <AboutDialog
          update={update}
          onUpdate={() => void runUpdate()}
          onCheckForUpdates={() => void checkForUpdates()}
          onClose={() => setAboutDialogOpen(false)}
        />
      )}
      {sessionFormOpen && (
        <SessionForm
          initialSession={editingSession}
          onSubmit={handleSessionFormSubmit}
          onClose={() => {
            setSessionFormOpen(false);
            setEditingSession(undefined);
          }}
        />
      )}
      {importSessions}
      {setPasswordOpen && (
        <SetPasswordDialog
          canUseAutoUnlock={securityStatus.canUseAutoUnlock}
          onDone={(status) => {
            setSecurityStatus(status);
            setSetPasswordOpen(false);
            appendEvent('Master password set.');
          }}
          onClose={() => setSetPasswordOpen(false)}
        />
      )}
      {tourOpen && <WelcomeSlides firstStart={false} onClose={() => setTourOpen(false)} />}
      {runtimeCredentialPrompt && (
        <RuntimeCredentialsPrompt
          key={runtimeCredentialPrompt.id}
          {...runtimeCredentialPrompt}
          onSubmit={(result) => closeRuntimeCredentialPrompt(result)}
          onCancel={() => closeRuntimeCredentialPrompt(null)}
        />
      )}
    </div>
  );
}

function loadFrequentCommands(): CommandUsage[] {
  try {
    const raw = localStorage.getItem(frequentCommandsStorageKey);
    if (!raw) {
      return [];
    }

    const parsed = JSON.parse(raw) as unknown;
    if (!Array.isArray(parsed)) {
      return [];
    }

    const cleaned = parsed
      .filter(isStoredCommandUsage)
      .filter((entry) => shouldAuditCommand(entry.command))
      .sort((left, right) => right.count - left.count || right.lastUsedAt.localeCompare(left.lastUsedAt))
      .slice(0, 10);
    if (cleaned.length !== parsed.length) {
      localStorage.setItem(frequentCommandsStorageKey, JSON.stringify(cleaned));
    }
    return cleaned;
  } catch {
    return [];
  }
}

function isStoredCommandUsage(value: unknown): value is CommandUsage {
  return (
    typeof value === 'object' &&
    value !== null &&
    typeof (value as CommandUsage).command === 'string' &&
    typeof (value as CommandUsage).count === 'number' &&
    typeof (value as CommandUsage).lastUsedAt === 'string'
  );
}

function loadCustomCommands(): SnippetCommand[] {
  try {
    const raw = localStorage.getItem(customCommandsStorageKey);
    if (!raw) {
      return [];
    }
    const parsed = JSON.parse(raw) as unknown;
    if (!Array.isArray(parsed)) {
      return [];
    }
    return parsed.filter(isStoredSnippetCommand);
  } catch {
    return [];
  }
}

function loadRecentSessionIds(): string[] {
  try {
    const raw = localStorage.getItem(recentSessionIdsStorageKey);
    if (!raw) {
      return [];
    }

    const parsed = JSON.parse(raw) as unknown;
    if (!Array.isArray(parsed)) {
      return [];
    }

    return parsed.filter((value): value is string => typeof value === 'string').slice(0, 24);
  } catch {
    return [];
  }
}

function isStoredSnippetCommand(value: unknown): value is SnippetCommand {
  return (
    typeof value === 'object' &&
    value !== null &&
    typeof (value as SnippetCommand).id === 'string' &&
    typeof (value as SnippetCommand).scope === 'string' &&
    typeof (value as SnippetCommand).name === 'string' &&
    typeof (value as SnippetCommand).command === 'string' &&
    typeof (value as SnippetCommand).category === 'string'
  );
}

function toTabSession(request: ConnectRequest): SessionProfile {
  const {
    connectionId: _connectionId,
    password: _password,
    privateKeyPath: _privateKeyPath,
    passphrase: _passphrase,
    cols: _cols,
    rows: _rows,
    readyTimeoutMs: _readyTimeoutMs,
    desktopSize: _desktopSize,
    ...session
  } = request;

  return session;
}

function quoteShellPath(path: string): string {
  return "'" + path.replace(/'/g, "'\\''") + "'";
}

function sanitizeFilename(value: string): string {
  return value.replace(/[<>:"/\\|?*\u0000-\u001F]/g, '_').replace(/\s+/g, '-').slice(0, 80) || 'shellx-terminal';
}

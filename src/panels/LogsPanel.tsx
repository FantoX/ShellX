import { useEffect, useMemo, useRef, useState } from 'react';
import {
  ActivitySquare,
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  ClipboardCopy,
  Copy,
  Download,
  Filter,
  Layers3,
  Repeat2,
  Search,
  Server,
  Settings2,
  Shield,
  Trash2,
  XCircle
} from 'lucide-react';
import {
  buildCommandAuditServerGroups,
  compactCommandAuditEntries,
  type CommandAuditServerGroup,
  type CommandAuditSession
} from '../audit/command-audit';
import type { ShellXSettings } from '../settings/settings-store';
import type { CommandAuditEntry, CommandAuditSource, CommandRiskLevel } from '../types';

type LogsView = 'sessions' | 'activity';
type AuditFilter = 'all' | 'executed' | 'inserted' | CommandRiskLevel | CommandAuditSource | 'prod';

interface LogsPanelProps {
  eventLog: string[];
  commandAuditEntries: CommandAuditEntry[];
  onClearCommandAudit: () => void;
  onCopyCommandAuditCsv: (entries?: CommandAuditEntry[]) => void;
  onDownloadCommandAuditCsv: (entries?: CommandAuditEntry[]) => void;
  settings: ShellXSettings;
  onSettingsChange: (settings: ShellXSettings) => void;
}

const auditFilters: Array<{ id: AuditFilter; label: string }> = [
  { id: 'all', label: 'All' },
  { id: 'executed', label: 'Executed' },
  { id: 'inserted', label: 'Inserted' },
  { id: 'prod', label: 'Prod' },
  { id: 'danger', label: 'Danger' },
  { id: 'warning', label: 'Warning' },
  { id: 'terminal', label: 'Terminal' },
  { id: 'bulk', label: 'Bulk' },
  { id: 'snippet', label: 'Snippets' },
  { id: 'ai', label: 'AI' }
];

const retentionOptions = [5, 10, 20, 30, 50, 100];
const idleOptions = [15, 30, 60, 120, 240];

export function LogsPanel({
  eventLog,
  commandAuditEntries,
  onClearCommandAudit,
  onCopyCommandAuditCsv,
  onDownloadCommandAuditCsv,
  settings,
  onSettingsChange
}: LogsPanelProps): JSX.Element {
  const [view, setView] = useState<LogsView>('sessions');
  const [filter, setFilter] = useState<AuditFilter>('all');
  const [search, setSearch] = useState('');
  const [policyOpen, setPolicyOpen] = useState(false);
  const [expandedServers, setExpandedServers] = useState<Set<string>>(new Set());
  const [expandedSessions, setExpandedSessions] = useState<Set<string>>(new Set());
  const initialExpansionSetRef = useRef(false);

  const serverGroups = useMemo(
    () => buildCommandAuditServerGroups(commandAuditEntries, settings.auditSessionIdleMinutes),
    [commandAuditEntries, settings.auditSessionIdleMinutes]
  );

  const filteredServers = useMemo(
    () => filterServerGroups(serverGroups, filter, search),
    [filter, search, serverGroups]
  );

  const filteredEntries = useMemo(
    () => filteredServers.flatMap((server) => server.sessions.flatMap((session) => session.entries)),
    [filteredServers]
  );

  const filteredActivity = useMemo(() => {
    const query = search.trim().toLowerCase();
    return eventLog.filter((line) => !query || line.toLowerCase().includes(query));
  }, [eventLog, search]);

  const counts = useMemo(() => {
    const sessions = serverGroups.reduce((total, server) => total + server.sessions.length, 0);
    const executed = commandAuditEntries.filter((entry) => entry.action === 'executed').length;
    const flagged = commandAuditEntries.filter((entry) => entry.riskLevel !== 'normal').length;
    return { servers: serverGroups.length, sessions, executed, flagged };
  }, [commandAuditEntries, serverGroups]);

  const queryActive = search.trim().length > 0 || filter !== 'all';

  useEffect(() => {
    const latestServer = serverGroups[0];
    if (initialExpansionSetRef.current || !latestServer) {
      return;
    }
    initialExpansionSetRef.current = true;
    setExpandedServers(new Set([latestServer.key]));
    if (latestServer.sessions[0]) {
      setExpandedSessions(new Set([latestServer.sessions[0].id]));
    }
  }, [serverGroups]);

  const toggleExpanded = (
    key: string,
    update: React.Dispatch<React.SetStateAction<Set<string>>>
  ): void => {
    update((current) => {
      const next = new Set(current);
      if (next.has(key)) {
        next.delete(key);
      } else {
        next.add(key);
      }
      return next;
    });
  };

  const updateAuditSetting = (
    key: 'auditSessionsPerServer' | 'auditSessionIdleMinutes',
    value: number
  ): void => {
    onSettingsChange({ ...settings, [key]: value });
  };

  return (
    <aside className="logs-audit-panel">
      <div className="sidebar-header logs-audit-header">
        <div>
          <p className="section-kicker">Logs & Audit</p>
          <h2>{view === 'sessions' ? 'Server sessions' : 'Activity trail'}</h2>
        </div>
        <span className={`sidebar-state ${counts.executed > 0 ? 'connected' : ''}`}>
          <Shield size={14} />
          {counts.executed} executed
        </span>
      </div>

      <div className="logs-audit-body">
        <section className="logs-audit-summary">
          <span><strong>{counts.servers}</strong> servers</span>
          <span><strong>{counts.sessions}</strong> sessions</span>
          <span><strong>{counts.flagged}</strong> flagged</span>
        </section>

        <div className="logs-audit-tabs" role="tablist" aria-label="Logs view">
          <button className={view === 'sessions' ? 'is-active' : ''} onClick={() => setView('sessions')}>
            <Layers3 size={14} />
            Sessions
          </button>
          <button className={view === 'activity' ? 'is-active' : ''} onClick={() => setView('activity')}>
            <ActivitySquare size={14} />
            Activity
          </button>
        </div>

        <label className="logs-audit-search">
          <Search size={14} />
          <input
            value={search}
            onChange={(event) => setSearch(event.target.value)}
            placeholder={view === 'sessions' ? 'Search server, session, terminal, command...' : 'Search activity...'}
          />
        </label>

        {view === 'sessions' ? (
          <>
            <button type="button" className={`audit-policy-toggle ${policyOpen ? 'is-active' : ''}`} onClick={() => setPolicyOpen((open) => !open)}>
              <Settings2 size={13} />
              Session retention
              <span>{settings.auditSessionsPerServer} per server / {settings.auditSessionIdleMinutes}m gap</span>
              {policyOpen ? <ChevronDown size={13} /> : <ChevronRight size={13} />}
            </button>

            {policyOpen && (
              <section className="audit-policy-card">
                <label>
                  <span>Sessions kept per server</span>
                  <select
                    value={settings.auditSessionsPerServer}
                    onChange={(event) => updateAuditSetting('auditSessionsPerServer', Number(event.target.value))}
                  >
                    {retentionOptions.map((value) => <option key={value} value={value}>Last {value} sessions</option>)}
                  </select>
                </label>
                <label>
                  <span>Start a new session after</span>
                  <select
                    value={settings.auditSessionIdleMinutes}
                    onChange={(event) => updateAuditSetting('auditSessionIdleMinutes', Number(event.target.value))}
                  >
                    {idleOptions.map((value) => <option key={value} value={value}>{formatIdleOption(value)}</option>)}
                  </select>
                </label>
                <p>Commands from every terminal opened for the same saved server are merged into one time-ordered activity session. Lowering retention removes older sessions immediately.</p>
              </section>
            )}

            <div className="logs-audit-filter-strip">
              <Filter size={13} />
              {auditFilters.map((item) => (
                <button
                  key={item.id}
                  className={filter === item.id ? 'is-active' : ''}
                  onClick={() => setFilter(item.id)}
                >
                  {item.label}
                </button>
              ))}
            </div>

            <div className="logs-audit-actions">
              <button type="button" onClick={() => onCopyCommandAuditCsv(commandAuditEntries)} disabled={commandAuditEntries.length === 0}>
                <ClipboardCopy size={13} />
                Copy all
              </button>
              <button type="button" onClick={() => onDownloadCommandAuditCsv(filteredEntries)} disabled={filteredEntries.length === 0}>
                <Download size={13} />
                Export view
              </button>
              <button type="button" className="danger" onClick={onClearCommandAudit} disabled={commandAuditEntries.length === 0}>
                <Trash2 size={13} />
                Clear
              </button>
            </div>

            <section className="audit-server-list">
              {filteredServers.length === 0 ? (
                <div className="snippet-empty">
                  <Shield size={18} />
                  <span>No server logging sessions match this view.</span>
                </div>
              ) : filteredServers.map((server) => {
                const serverOpen = queryActive || expandedServers.has(server.key);
                return (
                  <ServerAuditGroup
                    key={server.key}
                    server={server}
                    open={serverOpen}
                    queryActive={queryActive}
                    expandedSessions={expandedSessions}
                    onToggle={() => toggleExpanded(server.key, setExpandedServers)}
                    onToggleSession={(sessionId) => toggleExpanded(sessionId, setExpandedSessions)}
                    onCopyCommandAuditCsv={onCopyCommandAuditCsv}
                    onDownloadCommandAuditCsv={onDownloadCommandAuditCsv}
                  />
                );
              })}
            </section>
          </>
        ) : (
          <section className="logs-audit-list">
            {filteredActivity.length === 0 ? (
              <div className="snippet-empty">
                <ActivitySquare size={18} />
                <span>No activity entries match this view.</span>
              </div>
            ) : filteredActivity.map((line, index) => (
              <article key={`${line}-${index}`} className="audit-activity-row">
                <ActivitySquare size={14} />
                <span>{line}</span>
              </article>
            ))}
          </section>
        )}
      </div>
    </aside>
  );
}

function ServerAuditGroup({
  server,
  open,
  queryActive,
  expandedSessions,
  onToggle,
  onToggleSession,
  onCopyCommandAuditCsv,
  onDownloadCommandAuditCsv
}: {
  server: CommandAuditServerGroup;
  open: boolean;
  queryActive: boolean;
  expandedSessions: Set<string>;
  onToggle: () => void;
  onToggleSession: (sessionId: string) => void;
  onCopyCommandAuditCsv: (entries?: CommandAuditEntry[]) => void;
  onDownloadCommandAuditCsv: (entries?: CommandAuditEntry[]) => void;
}): JSX.Element {
  return (
    <article className={`audit-server-group ${open ? 'is-open' : ''}`}>
      <button type="button" className="audit-server-head" onClick={onToggle}>
        <span className="audit-server-icon"><Server size={15} /></span>
        <span className="audit-server-identity">
          <strong>{server.sessionName}</strong>
          <small>{formatServerTarget(server)}</small>
        </span>
        <span className="audit-server-count">{server.sessions.length} sessions</span>
        {open ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
      </button>
      <div className="audit-server-meta">
        <span>{server.entryCount} events</span>
        <span>Last {formatRelativeTime(server.lastActivityAt)}</span>
        {server.environment && <span className={`audit-env env-${server.environment}`}>{server.environment}</span>}
        {server.flaggedCount > 0 && <span className="risk-warning">{server.flaggedCount} flagged</span>}
      </div>

      {open && (
        <div className="audit-session-list">
          {server.sessions.map((session) => (
            <AuditSessionCard
              key={session.id}
              session={session}
              open={queryActive || expandedSessions.has(session.id)}
              onToggle={() => onToggleSession(session.id)}
              onCopyCommandAuditCsv={onCopyCommandAuditCsv}
              onDownloadCommandAuditCsv={onDownloadCommandAuditCsv}
            />
          ))}
        </div>
      )}
    </article>
  );
}

function AuditSessionCard({
  session,
  open,
  onToggle,
  onCopyCommandAuditCsv,
  onDownloadCommandAuditCsv
}: {
  session: CommandAuditSession;
  open: boolean;
  onToggle: () => void;
  onCopyCommandAuditCsv: (entries?: CommandAuditEntry[]) => void;
  onDownloadCommandAuditCsv: (entries?: CommandAuditEntry[]) => void;
}): JSX.Element {
  const compactEntries = compactCommandAuditEntries(session.entries);

  return (
    <article className={`audit-session-card risk-${session.highestRisk} ${open ? 'is-open' : ''}`}>
      <div className="audit-session-head">
        <button type="button" onClick={onToggle}>
          {open ? <ChevronDown size={13} /> : <ChevronRight size={13} />}
          <span>
            <strong>{formatSessionTitle(session)}</strong>
            <small>{formatSessionRange(session)} · {session.terminalCount} terminal{session.terminalCount === 1 ? '' : 's'}</small>
          </span>
        </button>
        <div>
          <button type="button" title="Copy this session as CSV" aria-label="Copy this session as CSV" onClick={() => onCopyCommandAuditCsv(session.entries)}>
            <ClipboardCopy size={12} />
          </button>
          <button type="button" title="Export this session as CSV" aria-label="Export this session as CSV" onClick={() => onDownloadCommandAuditCsv(session.entries)}>
            <Download size={12} />
          </button>
        </div>
      </div>
      <div className="audit-session-stats">
        <span>{session.executedCount} executed</span>
        {session.insertedCount > 0 && <span>{session.insertedCount} inserted</span>}
        {session.flaggedCount > 0 && <span className={`risk-${session.highestRisk}`}>{session.flaggedCount} flagged</span>}
      </div>

      {open && (
        <div className="audit-session-timeline">
          {compactEntries.map((compact) => (
            <article key={compact.id} className={`audit-timeline-entry risk-${compact.entry.riskLevel}`}>
              <div className="audit-timeline-marker">
                {compact.entry.riskLevel === 'danger'
                  ? <XCircle size={13} />
                  : compact.entry.riskLevel === 'warning'
                    ? <AlertTriangle size={13} />
                    : <CheckCircle2 size={13} />}
              </div>
              <div className="audit-timeline-content">
                <div className="audit-timeline-head">
                  <span>{formatTime(compact.lastTimestamp)}</span>
                  {compact.repeatCount > 1 && <span className="audit-repeat-chip"><Repeat2 size={10} /> {compact.repeatCount} runs</span>}
                  <button type="button" title="Copy command" aria-label="Copy command" onClick={() => void window.shellx.clipboard.writeText(compact.entry.command)}>
                    <Copy size={12} />
                  </button>
                </div>
                <code>{compact.entry.command}</code>
                <div className="audit-command-meta">
                  <span>{compact.entry.action}</span>
                  <span>{compact.entry.source}</span>
                  {compact.terminalCount > 1
                    ? <span>{compact.terminalCount} terminals</span>
                    : compact.terminalLabels.length > 0 && <span>{compact.terminalLabels.join(', ')}</span>}
                  {compact.entry.targetCount && compact.entry.targetCount > 1 ? <span>{compact.entry.targetCount} targets</span> : null}
                </div>
              </div>
            </article>
          ))}
        </div>
      )}
    </article>
  );
}

function filterServerGroups(
  groups: CommandAuditServerGroup[],
  filter: AuditFilter,
  search: string
): CommandAuditServerGroup[] {
  const query = search.trim().toLowerCase();
  return groups.flatMap((server) => {
    const serverMatches = !query || [
      server.sessionName,
      server.host,
      server.username,
      server.environment,
      server.connectionType
    ].filter(Boolean).join(' ').toLowerCase().includes(query);

    const sessions = server.sessions.flatMap((session) => {
      const sessionMatches = !query || [
        formatDateTime(session.startedAt),
        formatDateTime(session.endedAt),
        ...session.terminalLabels
      ].join(' ').toLowerCase().includes(query);
      const entries = session.entries.filter((entry) =>
        matchesAuditFilter(entry, filter) &&
        (serverMatches || sessionMatches || matchesAuditSearch(entry, query))
      );
      return entries.length > 0 ? [{
        ...session,
        entries,
        terminalLabels: uniqueTerminalLabels(entries),
        terminalCount: countTerminalInstances(entries),
        executedCount: entries.filter((entry) => entry.action === 'executed').length,
        insertedCount: entries.filter((entry) => entry.action === 'inserted').length,
        flaggedCount: entries.filter((entry) => entry.riskLevel !== 'normal').length,
        highestRisk: getHighestRisk(entries)
      }] : [];
    });

    if (sessions.length === 0) {
      return [];
    }

    return [{
      ...server,
      sessions,
      entryCount: sessions.reduce((total, session) => total + session.entries.length, 0),
      flaggedCount: sessions.reduce((total, session) => total + session.entries.filter((entry) => entry.riskLevel !== 'normal').length, 0)
    }];
  });
}

function matchesAuditFilter(entry: CommandAuditEntry, filter: AuditFilter): boolean {
  return filter === 'all' ||
    entry.action === filter ||
    entry.source === filter ||
    entry.riskLevel === filter ||
    (filter === 'prod' && entry.environment === 'prod');
}

function matchesAuditSearch(entry: CommandAuditEntry, query: string): boolean {
  if (!query) {
    return true;
  }
  return [
    entry.command,
    entry.sessionName,
    entry.tabTitle,
    entry.host,
    entry.username,
    entry.environment,
    entry.source,
    entry.action,
    entry.riskLevel
  ].filter(Boolean).join(' ').toLowerCase().includes(query);
}

function uniqueTerminalLabels(entries: CommandAuditEntry[]): string[] {
  return Array.from(new Set(entries.map((entry) => entry.tabTitle).filter((value): value is string => Boolean(value))));
}

function countTerminalInstances(entries: CommandAuditEntry[]): number {
  return Math.max(1, new Set(entries.map((entry) => entry.tabId ?? entry.connectionId ?? entry.tabTitle).filter(Boolean)).size);
}

function getHighestRisk(entries: CommandAuditEntry[]): CommandRiskLevel {
  if (entries.some((entry) => entry.riskLevel === 'danger')) {
    return 'danger';
  }
  return entries.some((entry) => entry.riskLevel === 'warning') ? 'warning' : 'normal';
}

function formatServerTarget(server: CommandAuditServerGroup): string {
  const target = `${server.username ? `${server.username}@` : ''}${server.host ?? 'unassigned'}`;
  return server.port ? `${target}:${server.port}` : target;
}

function formatSessionTitle(session: CommandAuditSession): string {
  const date = new Date(session.startedAt);
  if (Number.isNaN(date.getTime())) {
    return session.startedAt;
  }
  return date.toLocaleString([], { month: 'short', day: '2-digit', year: 'numeric', hour: '2-digit', minute: '2-digit' });
}

function formatSessionRange(session: CommandAuditSession): string {
  const durationMs = Math.max(0, new Date(session.endedAt).getTime() - new Date(session.startedAt).getTime());
  if (durationMs < 60_000) {
    return 'Under 1 minute';
  }
  const minutes = Math.round(durationMs / 60_000);
  if (minutes < 60) {
    return `${minutes} minutes`;
  }
  const hours = Math.floor(minutes / 60);
  const remainingMinutes = minutes % 60;
  return `${hours}h ${remainingMinutes}m`;
}

function formatIdleOption(minutes: number): string {
  if (minutes < 60) {
    return `${minutes} minutes idle`;
  }
  return `${minutes / 60} hour${minutes === 60 ? '' : 's'} idle`;
}

function formatTime(value: string): string {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

function formatRelativeTime(value: string): string {
  const timestamp = new Date(value).getTime();
  if (!Number.isFinite(timestamp)) {
    return value;
  }
  const minutes = Math.max(0, Math.floor((Date.now() - timestamp) / 60_000));
  if (minutes < 1) return 'just now';
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  return `${Math.floor(hours / 24)}d ago`;
}

function formatDateTime(value: string): string {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) {
    return value;
  }
  return date.toLocaleString([], {
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit'
  });
}

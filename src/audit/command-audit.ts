import type { CommandAuditAction, CommandAuditEntry, CommandAuditSource, CommandRiskLevel, TerminalTabState } from '../types';

const commandAuditStorageKey = 'shellx.commandAudit.v1';
const commandAuditLimit = 12000;

export interface CommandAuditSession {
  id: string;
  serverKey: string;
  startedAt: string;
  endedAt: string;
  entries: CommandAuditEntry[];
  terminalLabels: string[];
  terminalCount: number;
  executedCount: number;
  insertedCount: number;
  flaggedCount: number;
  highestRisk: CommandRiskLevel;
}

export interface CommandAuditServerGroup {
  key: string;
  sessionId?: string;
  sessionName: string;
  host?: string;
  port?: number;
  username?: string;
  environment?: CommandAuditEntry['environment'];
  connectionType?: CommandAuditEntry['connectionType'];
  sessions: CommandAuditSession[];
  entryCount: number;
  flaggedCount: number;
  lastActivityAt: string;
}

export interface CompactCommandAuditEntry {
  id: string;
  entry: CommandAuditEntry;
  entries: CommandAuditEntry[];
  repeatCount: number;
  firstTimestamp: string;
  lastTimestamp: string;
  terminalLabels: string[];
  terminalCount: number;
}

interface CommandAuditDraft {
  command: string;
  source: CommandAuditSource;
  action: CommandAuditAction;
  tab?: TerminalTabState;
  targetCount?: number;
}

export function loadCommandAuditEntries(): CommandAuditEntry[] {
  try {
    const raw = localStorage.getItem(commandAuditStorageKey);
    if (!raw) {
      return [];
    }
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) {
      return [];
    }
    const cleaned = parsed
      .filter(isCommandAuditEntry)
      .map((entry) => ({ ...entry, command: normalizeAuditCommand(entry.command) ?? entry.command }))
      .slice(0, commandAuditLimit);
    return saveCommandAuditEntries(cleaned);
  } catch {
    return [];
  }
}

export function saveCommandAuditEntries(entries: CommandAuditEntry[]): CommandAuditEntry[] {
  let retained = entries.slice(0, commandAuditLimit);
  while (retained.length > 0) {
    try {
      localStorage.setItem(commandAuditStorageKey, JSON.stringify(retained));
      return retained;
    } catch {
      retained = retained.slice(0, Math.floor(retained.length * 0.75));
    }
  }
  localStorage.removeItem(commandAuditStorageKey);
  return [];
}

export function buildCommandAuditServerGroups(
  entries: CommandAuditEntry[],
  idleMinutes: number
): CommandAuditServerGroup[] {
  const idleMs = Math.max(1, idleMinutes) * 60_000;
  const entriesByServer = new Map<string, CommandAuditEntry[]>();

  for (const entry of entries) {
    const key = getCommandAuditServerKey(entry);
    const current = entriesByServer.get(key) ?? [];
    current.push(entry);
    entriesByServer.set(key, current);
  }

  const groups = Array.from(entriesByServer, ([key, serverEntries]) => {
    const sessions = splitAuditSessions(serverEntries, idleMs)
      .map((session) => createAuditSession(key, session))
      .sort((left, right) => toTimestamp(right.endedAt) - toTimestamp(left.endedAt));
    const latestEntry = [...serverEntries].sort(compareAuditEntriesDescending)[0];

    return {
      key,
      sessionId: latestEntry?.sessionId,
      sessionName: latestEntry?.sessionName ?? latestEntry?.tabTitle ?? formatFallbackServerName(latestEntry),
      host: latestEntry?.host,
      port: latestEntry?.port,
      username: latestEntry?.username,
      environment: latestEntry?.environment,
      connectionType: latestEntry?.connectionType,
      sessions,
      entryCount: serverEntries.length,
      flaggedCount: serverEntries.filter((entry) => entry.riskLevel !== 'normal').length,
      lastActivityAt: sessions[0]?.endedAt ?? latestEntry?.timestamp ?? new Date(0).toISOString()
    } satisfies CommandAuditServerGroup;
  });

  return groups.sort((left, right) => toTimestamp(right.lastActivityAt) - toTimestamp(left.lastActivityAt));
}

function splitAuditSessions(entries: CommandAuditEntry[], idleMs: number): CommandAuditEntry[][] {
  const chronological = [...entries].sort(compareAuditEntriesAscending);
  const sessions: CommandAuditEntry[][] = [];
  for (const entry of chronological) {
    const session = sessions[sessions.length - 1];
    const previous = session?.[session.length - 1];
    if (!previous || toTimestamp(entry.timestamp) - toTimestamp(previous.timestamp) > idleMs) {
      sessions.push([entry]);
    } else {
      session.push(entry);
    }
  }
  return sessions;
}

export function compactCommandAuditEntries(entries: CommandAuditEntry[]): CompactCommandAuditEntry[] {
  const compacted: CompactCommandAuditEntry[] = [];
  const newestFirst = [...entries].sort(compareAuditEntriesDescending);

  for (const entry of newestFirst) {
    const previous = compacted[compacted.length - 1];
    const withinRepeatWindow = previous
      ? Math.abs(toTimestamp(previous.lastTimestamp) - toTimestamp(entry.timestamp)) <= 90_000
      : false;
    const sameCommandRun = Boolean(
      previous &&
      withinRepeatWindow &&
      previous.entry.command === entry.command &&
      previous.entry.action === entry.action &&
      previous.entry.source === entry.source &&
      previous.entry.riskLevel === entry.riskLevel
    );

    if (sameCommandRun && previous) {
      previous.entries.push(entry);
      previous.repeatCount += 1;
      previous.firstTimestamp = entry.timestamp;
      previous.terminalLabels = uniqueTerminalLabels(previous.entries);
      previous.terminalCount = countTerminalInstances(previous.entries);
      continue;
    }

    compacted.push({
      id: entry.id,
      entry,
      entries: [entry],
      repeatCount: 1,
      firstTimestamp: entry.timestamp,
      lastTimestamp: entry.timestamp,
      terminalLabels: uniqueTerminalLabels([entry]),
      terminalCount: countTerminalInstances([entry])
    });
  }

  return compacted;
}

export function pruneCommandAuditEntries(
  entries: CommandAuditEntry[],
  sessionsPerServer: number,
  idleMinutes: number
): CommandAuditEntry[] {
  const retained = buildCommandAuditServerGroups(entries, idleMinutes)
    .flatMap((server) => server.sessions.slice(0, Math.max(1, sessionsPerServer)))
    .flatMap((session) => session.entries)
    .sort(compareAuditEntriesDescending)
    .slice(0, commandAuditLimit);
  return retained;
}

export function getCommandAuditServerKey(entry: CommandAuditEntry): string {
  if (entry.sessionId) {
    return `saved:${entry.sessionId}`;
  }
  if (entry.host) {
    return `target:${entry.connectionType ?? 'unknown'}:${entry.username ?? ''}@${entry.host}:${entry.port ?? ''}`;
  }
  if (entry.connectionId) {
    return `connection:${entry.connectionId}`;
  }
  return 'local:unassigned';
}

export function createCommandAuditEntry(draft: CommandAuditDraft): CommandAuditEntry | null {
  const command = normalizeAuditCommand(draft.command);
  const tab = draft.tab;
  if (!command || tab?.localProfile) {
    return null;
  }

  return {
    id: crypto.randomUUID(),
    timestamp: new Date().toISOString(),
    command,
    source: draft.source,
    action: draft.action,
    riskLevel: classifyCommandRisk(command),
    tabId: tab?.id,
    tabTitle: tab?.title,
    connectionId: tab?.connectionId,
    sessionId: tab?.session.id,
    sessionName: tab?.session.name,
    host: tab?.session.host,
    port: tab?.session.port,
    username: tab?.session.username,
    environment: tab?.session.environment,
    connectionType: tab?.session.connectionType,
    targetCount: draft.targetCount
  };
}

export function shouldAuditCommand(command: string): boolean {
  return normalizeAuditCommand(command) !== null;
}

export function classifyCommandRisk(command: string): CommandRiskLevel {
  const trimmed = command.trim();
  if (!trimmed) {
    return 'normal';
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
    /\b(drop\s+database|truncate\s+table)\b/i
  ];
  if (dangerousPatterns.some((pattern) => pattern.test(trimmed))) {
    return 'danger';
  }

  const warningPatterns = [
    /\bsudo\b/i,
    /\bsystemctl\b/i,
    /\bservice\s+\S+\s+(start|stop|restart|reload)\b/i,
    /\bkubectl\s+(apply|patch|scale|rollout|delete)\b/i,
    /\bdocker\s+(run|restart|stop|compose)\b/i,
    /\bsed\s+-i\b/i,
    /\btee\s+/i,
    /\b(mv|cp|truncate)\s+/i,
    /\bcrontab\s+/i
  ];
  return warningPatterns.some((pattern) => pattern.test(trimmed)) ? 'warning' : 'normal';
}

export function serializeCommandAuditCsv(entries: CommandAuditEntry[]): string {
  const headers = [
    'timestamp',
    'action',
    'source',
    'risk',
    'session',
    'host',
    'port',
    'username',
    'environment',
    'connection_type',
    'target_count',
    'command'
  ];
  const rows = entries.map((entry) => [
    entry.timestamp,
    entry.action,
    entry.source,
    entry.riskLevel,
    entry.sessionName ?? '',
    entry.host ?? '',
    entry.port ?? '',
    entry.username ?? '',
    entry.environment ?? '',
    entry.connectionType ?? '',
    entry.targetCount ?? '',
    entry.command
  ]);
  return [headers, ...rows].map((row) => row.map(csvCell).join(',')).join('\r\n');
}

export function downloadCommandAuditCsv(entries: CommandAuditEntry[]): void {
  const csv = serializeCommandAuditCsv(entries);
  const blob = new Blob([csv], { type: 'text/csv;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = `shellx-command-audit-${new Date().toISOString().replace(/[:.]/g, '-')}.csv`;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}

function csvCell(value: unknown): string {
  const text = String(value ?? '');
  if (/[",\r\n]/.test(text)) {
    return `"${text.replace(/"/g, '""')}"`;
  }
  return text;
}

function isCommandAuditEntry(value: unknown): value is CommandAuditEntry {
  if (!value || typeof value !== 'object') {
    return false;
  }
  const candidate = value as Partial<CommandAuditEntry>;
  return (
    typeof candidate.id === 'string' &&
    typeof candidate.timestamp === 'string' &&
    typeof candidate.command === 'string' &&
    shouldAuditCommand(candidate.command) &&
    (candidate.action === 'executed' || candidate.action === 'inserted') &&
    ['terminal', 'snippet', 'ai', 'bulk', 'system'].includes(String(candidate.source)) &&
    ['normal', 'warning', 'danger'].includes(String(candidate.riskLevel))
  );
}

export function normalizeAuditCommand(command: string): string | null {
  const trimmed = command.trim();
  if (!trimmed || trimmed.length > 20000) {
    return null;
  }
  if (isAuditExportPayload(trimmed)) {
    return null;
  }
  return redactAuditSecrets(trimmed);
}

function isAuditExportPayload(command: string): boolean {
  const normalized = command.replace(/\s+/g, ' ').trim();
  if (/^timestamp,action,source,risk,session,host,port,username,environment,connection_type,target_count,command$/i.test(normalized)) {
    return true;
  }

  if (/^\d{4}-\d{2}-\d{2}T[^,\s]+,(executed|inserted),(terminal|snippet|ai|bulk|system),(normal|warning|danger),/i.test(normalized)) {
    return true;
  }

  return false;
}

function redactAuditSecrets(command: string): string {
  return command
    .replace(/\b(authorization\s*:\s*(?:bearer|basic))\s+(['"]?)[^\s'"]+\2/gi, '$1 $2[REDACTED]$2')
    .replace(/\b((?:x-)?api-key|x-auth-token)\s*:\s*(['"]?)[^\s'"]+\2/gi, '$1: $2[REDACTED]$2')
    .replace(/(^|\s)(--?[a-z0-9_-]*(?:password|passwd|token|api[-_]?key|secret|access[-_]?key))(\s+|=)(['"]?)[^\s'"]+\4/gi, '$1$2$3$4[REDACTED]$4')
    .replace(/\b([a-z0-9_]*(?:password|passwd|token|api[-_]?key|secret|access[-_]?key))\s*=\s*(['"]?)[^\s'"]+\2/gi, '$1=$2[REDACTED]$2')
    .replace(/(^|\s)(-u|--user)(\s+|=)(['"]?)([^:\s'"]+):[^\s'"]+\4/gi, '$1$2$3$4$5:[REDACTED]$4')
    .replace(/(https?:\/\/[^:\s/@]+):[^@\s/]+@/gi, '$1:[REDACTED]@');
}

function createAuditSession(serverKey: string, entries: CommandAuditEntry[]): CommandAuditSession {
  const newestFirst = [...entries].sort(compareAuditEntriesDescending);
  const oldest = newestFirst[newestFirst.length - 1];
  const newest = newestFirst[0];
  return {
    id: `${serverKey}:${oldest.timestamp}`,
    serverKey,
    startedAt: oldest.timestamp,
    endedAt: newest.timestamp,
    entries: newestFirst,
    terminalLabels: uniqueTerminalLabels(entries),
    terminalCount: countTerminalInstances(entries),
    executedCount: entries.filter((entry) => entry.action === 'executed').length,
    insertedCount: entries.filter((entry) => entry.action === 'inserted').length,
    flaggedCount: entries.filter((entry) => entry.riskLevel !== 'normal').length,
    highestRisk: getHighestRisk(entries)
  };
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

function formatFallbackServerName(entry: CommandAuditEntry | undefined): string {
  if (!entry) {
    return 'Unassigned commands';
  }
  return entry.host ?? entry.connectionId ?? 'Unassigned commands';
}

function compareAuditEntriesAscending(left: CommandAuditEntry, right: CommandAuditEntry): number {
  return toTimestamp(left.timestamp) - toTimestamp(right.timestamp);
}

function compareAuditEntriesDescending(left: CommandAuditEntry, right: CommandAuditEntry): number {
  return toTimestamp(right.timestamp) - toTimestamp(left.timestamp);
}

function toTimestamp(value: string): number {
  const parsed = new Date(value).getTime();
  return Number.isFinite(parsed) ? parsed : 0;
}

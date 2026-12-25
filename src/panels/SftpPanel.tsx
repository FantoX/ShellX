import { Fragment, useCallback, useEffect, useMemo, useRef, useState, type Dispatch, type SetStateAction } from 'react';
import { ArrowDownToLine, ArrowUpDown, Check, ChevronDown, ChevronUp, Copy, Download, Edit2, ExternalLink, File, FileArchive, FileAudio, FileCode, FileDiff, FileImage, FileLock, FileSpreadsheet, FileText, FileVideo, Folder, FolderOpen, FolderUp, Info, Network, Plus, RefreshCw, Search, Send, ShieldCheck, SquareTerminal, Trash2, Upload, X, AlertCircle, Zap } from 'lucide-react';
import type { FileAccessMethod, SFTPDirectoryResult as SftpDirectoryResult, SFTPItem, SFTPProgressEvent, SFTPRelayConflictPolicy, SFTPRelayTransferRequest } from '../host/types';
import { LocalTransferRows, useLocalSftpTransfers, type LocalTransferDraft } from './SftpLocalTransfers';
import { SftpFileDialog, type SftpFileDialogKind } from './SftpFileDialogs';
import { SftpFileMenu } from './SftpFileMenu';

interface ContextMenuState {
  visible: boolean;
  x: number;
  y: number;
  item: SFTPItem | null;
  trigger?: HTMLElement;
}

interface RenameDialogState {
  visible: boolean;
  item: SFTPItem | null;
  newName: string;
}

interface CreateDraftState {
  type: 'file' | 'directory';
  name: string;
  error?: string;
}

interface AppOption {
  label: string;
  value: string;
  icon?: string;
}

interface RelayTransferQueueItem {
  id: string;
  filename: string;
  sourceLabel: string;
  destinationLabel: string;
  destinationDirectory: string;
  destinationPath?: string;
  status: 'pending' | 'active' | 'conflict';
  relayMode?: 'direct' | 'relay';
  relayPhase?: SFTPProgressEvent['relayPhase'];
  routeMessage?: string;
  fallbackReason?: string;
  progress: number;
  filesTransferred?: number;
  totalFiles?: number;
  transferredBytes?: number;
  totalBytes?: number;
  speedBytesPerSecond?: number;
}

type RelayTransferDraft = Omit<SFTPRelayTransferRequest, 'transferId' | 'conflictPolicy'>;

type SftpSortColumn = 'name' | 'type' | 'size' | 'modified' | 'accessed' | 'created' | 'permissions' | 'owner';
type SortDirection = 'asc' | 'desc';

interface SftpColumnDefinition {
  key: SftpSortColumn;
  label: string;
  title: string;
  width: number;
  minWidth: number;
  align?: 'right';
}

const SFTP_RESIZE_THRESHOLD_PX = 5;
const SFTP_DRAG_MIME = 'application/x-shellx-sftp-item';
const SFTP_DIRECTORY_CACHE_TTL_MS = 30_000;


const sftpDirectoryCache = new Map<string, { result: SftpDirectoryResult; fetchedAt: number }>();
const sftpDirectoryRequests = new Map<string, Promise<SftpDirectoryResult>>();
const sftpDirectoryVersions = new Map<string, number>();

function getSftpDirectoryCacheKey(connectionId: string, path: string): string {
  return `${connectionId}\u0000${path}`;
}

function getCachedSftpDirectory(connectionId: string, path: string): { result: SftpDirectoryResult; isFresh: boolean } | undefined {
  const cached = sftpDirectoryCache.get(getSftpDirectoryCacheKey(connectionId, path));
  if (!cached) {
    return undefined;
  }

  return {
    result: cached.result,
    isFresh: Date.now() - cached.fetchedAt <= SFTP_DIRECTORY_CACHE_TTL_MS
  };
}

function cacheSftpDirectory(connectionId: string, requestedPath: string, result: SftpDirectoryResult): void {
  const cached = { result, fetchedAt: Date.now() };
  sftpDirectoryCache.set(getSftpDirectoryCacheKey(connectionId, requestedPath), cached);
  sftpDirectoryCache.set(getSftpDirectoryCacheKey(connectionId, result.path), cached);
}

function invalidateSftpDirectoryCache(connectionId: string): void {
  const prefix = `${connectionId}\u0000`;
  for (const key of sftpDirectoryCache.keys()) {
    if (key.startsWith(prefix)) {
      sftpDirectoryCache.delete(key);
    }
  }
  for (const key of sftpDirectoryRequests.keys()) {
    if (key.startsWith(prefix)) {
      sftpDirectoryRequests.delete(key);
    }
  }
  sftpDirectoryVersions.set(connectionId, (sftpDirectoryVersions.get(connectionId) ?? 0) + 1);
}

function listSftpDirectory(connectionId: string, path: string): Promise<SftpDirectoryResult> {
  const cacheKey = getSftpDirectoryCacheKey(connectionId, path);
  const inflight = sftpDirectoryRequests.get(cacheKey);
  if (inflight) {
    return inflight;
  }

  const requestVersion = sftpDirectoryVersions.get(connectionId) ?? 0;
  const request = window.shellx.sftp.list(connectionId, path)
    .then((result) => {
      if ((sftpDirectoryVersions.get(connectionId) ?? 0) === requestVersion) {
        cacheSftpDirectory(connectionId, path, result);
      }
      return result;
    })
    .finally(() => {
      sftpDirectoryRequests.delete(cacheKey);
    });
  sftpDirectoryRequests.set(cacheKey, request);
  return request;
}

const SFTP_COLUMNS: SftpColumnDefinition[] = [
  { key: 'name', label: 'Name', title: 'Sort by name', width: 420, minWidth: 160 },
  { key: 'size', label: 'Size', title: 'Sort by size', width: 96, minWidth: 76, align: 'right' },
  { key: 'modified', label: 'Modified', title: 'Sort by last modified time', width: 156, minWidth: 120 },
  { key: 'permissions', label: 'Perms', title: 'Sort by permissions', width: 128, minWidth: 104 },
  { key: 'owner', label: 'Owner', title: 'Sort by owner/group', width: 190, minWidth: 120 }
];

const APP_ASSOCIATIONS_KEY = 'shellx.fileAppAssociations';

const DEFAULT_APP_ASSOCIATIONS: Record<string, string[]> = {
  py: ['code', 'notepad++'],
  js: ['code'],
  ts: ['code'],
  json: ['code'],
  yaml: ['code'],
  yml: ['code'],
  txt: ['notepad', 'code', 'notepad++'],
  log: ['notepad++', 'code', 'notepad'],
  conf: ['code', 'notepad++', 'notepad'],
  ini: ['code', 'notepad++', 'notepad'],
  sh: ['code', 'notepad++'],
  bash: ['code', 'notepad++'],
  sql: ['code', 'notepad++'],
  md: ['code', 'typora'],
  css: ['code'],
  html: ['code'],
  xml: ['code', 'notepad++'],
  go: ['code'],
  rs: ['code'],
  java: ['code'],
  c: ['code'],
  cpp: ['code'],
  h: ['code'],
  pdf: ['default'],
  zip: ['default'],
  tar: ['default'],
  gz: ['default'],
  png: ['default'],
  jpg: ['default'],
  jpeg: ['default'],
  gif: ['default'],
};

function getAppAssociations(): Record<string, string[]> {
  try {
    const raw = localStorage.getItem(APP_ASSOCIATIONS_KEY);
    if (raw) {
      return { ...DEFAULT_APP_ASSOCIATIONS, ...JSON.parse(raw) };
    }
  } catch { /* ignore */ }
  return DEFAULT_APP_ASSOCIATIONS;
}

function getExtension(filename: string): string {
  const parts = filename.split('.');
  return parts.length > 1 ? parts.pop()!.toLowerCase() : '';
}

type SftpFileVisualKind =
  | 'directory'
  | 'symlink'
  | 'code'
  | 'config'
  | 'data'
  | 'spreadsheet'
  | 'document'
  | 'pdf'
  | 'archive'
  | 'image'
  | 'audio'
  | 'video'
  | 'secure'
  | 'text'
  | 'file';

function getSftpFileVisualKind(item: Pick<SFTPItem, 'name' | 'type' | 'permissions'>): SftpFileVisualKind {
  if (item.type === 'directory') {
    return 'directory';
  }

  if (item.type === 'symlink') {
    return 'symlink';
  }

  const lowerName = item.name.toLowerCase();
  const extension = getExtension(lowerName);

  if (/\.(tar\.gz|tar\.bz2|tar\.xz)$/i.test(lowerName) || ['zip', 'tar', 'gz', 'tgz', 'bz2', 'xz', 'rar', '7z', 'deb', 'rpm', 'jar', 'war'].includes(extension)) {
    return 'archive';
  }

  if (['png', 'jpg', 'jpeg', 'gif', 'webp', 'bmp', 'svg', 'ico', 'tif', 'tiff'].includes(extension)) {
    return 'image';
  }

  if (['mp3', 'wav', 'flac', 'aac', 'ogg', 'm4a'].includes(extension)) {
    return 'audio';
  }

  if (['mp4', 'mkv', 'mov', 'avi', 'webm', 'm4v'].includes(extension)) {
    return 'video';
  }

  if (['csv', 'tsv', 'xls', 'xlsx', 'xlsm', 'xlsb', 'ods', 'numbers'].includes(extension)) {
    return 'spreadsheet';
  }

  if (['doc', 'docx', 'odt', 'rtf', 'pages'].includes(extension)) {
    return 'document';
  }

  if (extension === 'pdf') {
    return 'pdf';
  }

  if (['db', 'sqlite', 'sqlite3', 'parquet', 'avro'].includes(extension)) {
    return 'data';
  }

  if (['key', 'pem', 'crt', 'cer', 'p12', 'pfx', 'pub'].includes(extension) || lowerName.includes('authorized_keys')) {
    return 'secure';
  }

  if (['json', 'yaml', 'yml', 'toml', 'ini', 'conf', 'cfg', 'env', 'properties', 'service'].includes(extension)) {
    return 'config';
  }

  if (['py', 'js', 'jsx', 'ts', 'tsx', 'sh', 'bash', 'zsh', 'sql', 'html', 'css', 'scss', 'xml', 'go', 'rs', 'java', 'c', 'cc', 'cpp', 'h', 'hpp', 'php', 'rb', 'pl', 'lua'].includes(extension)) {
    return 'code';
  }

  if (['txt', 'log', 'md', 'rst'].includes(extension) || ['readme', 'license', 'changelog'].includes(lowerName)) {
    return 'text';
  }

  if (item.permissions.includes('x')) {
    return 'code';
  }

  return 'file';
}

function renderSftpFileIcon(item: Pick<SFTPItem, 'name' | 'type' | 'permissions'>): JSX.Element {
  const visualKind = getSftpFileVisualKind(item);
  const className = `sftp-file-icon is-${visualKind}`;

  switch (visualKind) {
    case 'directory':
      return <span className={className}><Folder size={15} /></span>;
    case 'symlink':
      return <span className={className}><ExternalLink size={15} /></span>;
    case 'code':
    case 'config':
      return <span className={className}><FileCode size={15} /></span>;
    case 'data':
    case 'spreadsheet':
      return <span className={className}><FileSpreadsheet size={15} /></span>;
    case 'document':
    case 'pdf':
      return <span className={className}><FileText size={15} /></span>;
    case 'archive':
      return <span className={className}><FileArchive size={15} /></span>;
    case 'image':
      return <span className={className}><FileImage size={15} /></span>;
    case 'audio':
      return <span className={className}><FileAudio size={15} /></span>;
    case 'video':
      return <span className={className}><FileVideo size={15} /></span>;
    case 'secure':
      return <span className={className}><FileLock size={15} /></span>;
    case 'text':
      return <span className={className}><FileText size={15} /></span>;
    case 'file':
    default:
      return <span className={className}><File size={15} /></span>;
  }
}

function getSuggestedApps(filename: string): AppOption[] {
  const ext = getExtension(filename);
  const associations = getAppAssociations();
  const apps = associations[ext] || [];
  const options: AppOption[] = [];

  if (apps.includes('default')) {
    options.push({ label: 'System default app', value: 'default' });
  } else {
    options.push({ label: 'Open with system default', value: 'default' });
  }

  if (apps.includes('code')) {
    options.push({ label: 'VS Code', value: 'code' });
  }
  if (apps.includes('notepad++')) {
    options.push({ label: 'Notepad++', value: 'notepad++' });
  }
  if (apps.includes('notepad')) {
    options.push({ label: 'Notepad', value: 'notepad' });
  }
  if (apps.includes('typora')) {
    options.push({ label: 'Typora', value: 'typora' });
  }

  options.push({ label: 'Browse for app...', value: '__browse__' });

  return options;
}

function sortSftpItems(items: SFTPItem[], column: SftpSortColumn, direction: SortDirection): SFTPItem[] {
  const directionMultiplier = direction === 'asc' ? 1 : -1;
  return [...items].sort((left, right) => {
    if (column !== 'type' && left.type !== right.type) {
      if (left.type === 'directory') return -1;
      if (right.type === 'directory') return 1;
    }

    const comparison = compareSftpItems(left, right, column);
    if (comparison !== 0) {
      return comparison * directionMultiplier;
    }

    return left.name.localeCompare(right.name, undefined, { numeric: true, sensitivity: 'base' });
  });
}

function compareSftpItems(left: SFTPItem, right: SFTPItem, column: SftpSortColumn): number {
  switch (column) {
    case 'type':
      return left.type.localeCompare(right.type) || left.name.localeCompare(right.name, undefined, { numeric: true, sensitivity: 'base' });
    case 'size':
      return left.size - right.size;
    case 'modified':
      return (left.modifyTime || 0) - (right.modifyTime || 0);
    case 'accessed':
      return (left.accessTime || 0) - (right.accessTime || 0);
    case 'created':
      return (left.createdTime || 0) - (right.createdTime || 0);
    case 'permissions':
      return left.permissions.localeCompare(right.permissions);
    case 'owner':
      return `${left.owner}:${left.group}`.localeCompare(`${right.owner}:${right.group}`);
    case 'name':
    default:
      return left.name.localeCompare(right.name, undefined, { numeric: true, sensitivity: 'base' });
  }
}

function clampPaneSplit(value: number): number {
  return Math.min(74, Math.max(26, value));
}

function clampSftpPaneHeight(value: number): number {
  return Math.min(980, Math.max(300, value));
}

function formatTransferBytes(bytes?: number): string {
  if (!bytes || bytes <= 0) {
    return '0 B';
  }

  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let value = bytes;
  let index = 0;
  while (value >= 1024 && index < units.length - 1) {
    value /= 1024;
    index += 1;
  }
  return `${value.toFixed(index === 0 || value >= 10 ? 0 : 1)} ${units[index]}`;
}

function formatTransferEta(totalBytes?: number, transferredBytes?: number, speedBytesPerSecond?: number): string {
  if (!totalBytes || !transferredBytes || !speedBytesPerSecond || speedBytesPerSecond <= 0 || transferredBytes >= totalBytes) {
    return '';
  }

  const remainingSeconds = Math.ceil((totalBytes - transferredBytes) / speedBytesPerSecond);
  if (remainingSeconds < 60) {
    return `${remainingSeconds}s left`;
  }

  const minutes = Math.floor(remainingSeconds / 60);
  const seconds = remainingSeconds % 60;
  if (minutes < 60) {
    return `${minutes}m ${seconds}s left`;
  }

  const hours = Math.floor(minutes / 60);
  return `${hours}h ${minutes % 60}m left`;
}

export interface SftpConnectionOption {
  tabId: string;
  connectionId: string;
  name: string;
  host: string;
  username: string;
  environment: string;
  isActive: boolean;
}

interface SftpPanelProps {
  mode: 'workbench' | 'docked' | 'hidden';
  connections: SftpConnectionOption[];
  activeConnectionId?: string;
  terminalPath?: string;
  onSelectTerminal: (tabId: string) => void;
  onCloseDock: () => void;
  onInsertPath: (connection: SftpConnectionOption, path: string) => void;
  onTransferError: (message: string) => void;
  selectedConnectionIds: string[];
  onSelectedConnectionIdsChange: Dispatch<SetStateAction<string[]>>;
  browserPaths: Record<string, string>;
  onBrowserPathsChange: Dispatch<SetStateAction<Record<string, string>>>;
}

interface SftpBrowserPaneProps {
  connection: SftpConnectionOption;
  connections: SftpConnectionOption[];
  browserPaths: Record<string, string>;
  terminalPath?: string;
  onPathChange: (connectionId: string, path: string) => void;
  onStartRelayTransfer: (requests: RelayTransferDraft[]) => void;
  onQueueLocalTransfer: (draft: LocalTransferDraft) => void;
  onInsertPath: (connection: SftpConnectionOption, path: string) => void;
  height?: number;
  heightResizable?: boolean;
  onHeightResize?: (connectionId: string, height: number) => void;
}

export function SftpPanel({
  mode,
  connections,
  activeConnectionId,
  terminalPath,
  onSelectTerminal,
  onCloseDock,
  onInsertPath,
  onTransferError,
  selectedConnectionIds,
  onSelectedConnectionIdsChange,
  browserPaths,
  onBrowserPathsChange
}: SftpPanelProps): JSX.Element {
  const wide = mode === 'workbench';
  const docked = mode === 'docked';
  const [followTerminalPath, setFollowTerminalPath] = useState(false);
  const [relayQueue, setRelayQueue] = useState<RelayTransferQueueItem[]>([]);
  const [pendingRelay, setPendingRelay] = useState<SFTPRelayTransferRequest[]>([]);
  const cancelledRelayIds = useRef(new Set<string>());
  const localTransfers = useLocalSftpTransfers(onTransferError);
  const [browserColumnSplit, setBrowserColumnSplit] = useState(50);
  const [browserPaneHeights, setBrowserPaneHeights] = useState<Record<string, number>>({});
  const browserListRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!wide) return;

    onSelectedConnectionIdsChange((current) => {
      const availableIds = new Set(connections.map((connection) => connection.connectionId));
      const retained = current.filter((connectionId) => availableIds.has(connectionId));
      if (retained.length > 0 && retained.length === current.length) {
        return current;
      }
      if (retained.length > 0) {
        return retained;
      }

      const preferredConnection = connections.find((connection) => connection.connectionId === activeConnectionId) ?? connections[0];
      return preferredConnection ? [preferredConnection.connectionId] : [];
    });
  }, [activeConnectionId, connections, onSelectedConnectionIdsChange, wide]);

  const toggleConnection = (connectionId: string): void => {
    onSelectedConnectionIdsChange((current) => {
      if (current.includes(connectionId)) {
        return current.filter((id) => id !== connectionId);
      }
      return [...current, connectionId];
    });
  };

  const selectedConnections = connections.filter((connection) => docked
    ? connection.connectionId === activeConnectionId
    : selectedConnectionIds.includes(connection.connectionId));
  const selectedCount = selectedConnections.length;
  const showColumnResizeDivider = wide && selectedCount > 1 && selectedCount % 2 === 0;
  const showRowResizeDivider = wide && selectedCount > 2;
  const browserListClassName = [
    'sftp-browser-list',
    wide ? 'is-wide' : '',
    selectedCount === 1 ? 'is-single is-count-1' : '',
    selectedCount === 2 ? 'is-count-2' : '',
    selectedCount === 3 ? 'is-count-3' : '',
    selectedCount === 4 ? 'is-count-4' : '',
    selectedCount > 4 ? 'is-many' : '',
    selectedCount > 1 ? 'is-multi' : ''
  ].filter(Boolean).join(' ');

  const updateBrowserPath = useCallback((connectionId: string, path: string): void => {
    onBrowserPathsChange((current) => (current[connectionId] === path ? current : { ...current, [connectionId]: path }));
  }, [onBrowserPathsChange]);

  const browserGridStyle = useMemo(
    () => ({
      '--sftp-grid-left': `${browserColumnSplit}%`
    }) as React.CSSProperties,
    [browserColumnSplit]
  );

  const startBrowserGridResize = useCallback((event: React.PointerEvent<HTMLDivElement>): void => {
    const browserListElement = browserListRef.current;
    if (!browserListElement) {
      return;
    }

    event.preventDefault();
    event.stopPropagation();
    document.body.classList.add('sftp-pane-resizing');

    const updateSplit = (clientX: number): void => {
      const rect = browserListElement.getBoundingClientRect();
      const next = ((clientX - rect.left) / Math.max(1, rect.width)) * 100;
      setBrowserColumnSplit(clampPaneSplit(next));
    };

    const onMove = (moveEvent: PointerEvent): void => {
      updateSplit(moveEvent.clientX);
    };

    const onUp = (): void => {
      window.removeEventListener('pointermove', onMove);
      window.removeEventListener('pointerup', onUp);
      document.body.classList.remove('sftp-pane-resizing');
    };

    window.addEventListener('pointermove', onMove);
    window.addEventListener('pointerup', onUp, { once: true });
  }, []);

  const resizeBrowserPaneHeight = useCallback((connectionId: string, height: number): void => {
    setBrowserPaneHeights((current) => ({ ...current, [connectionId]: clampSftpPaneHeight(height) }));
  }, []);

  const startBrowserRowResize = useCallback((event: React.PointerEvent<HTMLDivElement>, rowStartIndex: number): void => {
    const rowConnectionIds = selectedConnections
      .slice(rowStartIndex, rowStartIndex + 2)
      .map((connection) => connection.connectionId);
    if (rowConnectionIds.length === 0) {
      return;
    }

    event.preventDefault();
    event.stopPropagation();

    const startY = event.clientY;
    const startHeight = Math.max(
      ...rowConnectionIds.map((connectionId) => browserPaneHeights[connectionId] ?? 430)
    );
    document.body.classList.add('sftp-pane-height-resizing');

    const onMove = (moveEvent: PointerEvent): void => {
      const nextHeight = clampSftpPaneHeight(startHeight + moveEvent.clientY - startY);
      setBrowserPaneHeights((current) => {
        const next = { ...current };
        for (const connectionId of rowConnectionIds) {
          next[connectionId] = nextHeight;
        }
        return next;
      });
    };

    const onUp = (): void => {
      window.removeEventListener('pointermove', onMove);
      window.removeEventListener('pointerup', onUp);
      document.body.classList.remove('sftp-pane-height-resizing');
    };

    window.addEventListener('pointermove', onMove);
    window.addEventListener('pointerup', onUp, { once: true });
  }, [browserPaneHeights, selectedConnections]);

  useEffect(() => {
    const unsubscribe = window.shellx.sftp.onProgress((event) => {
      if (event.status === 'completed') {
        invalidateSftpDirectoryCache(event.destinationConnectionId ?? event.connectionId);
      }
      if (event.type !== 'relay' || event.status === 'completed' || event.status === 'error') {
        return;
      }

      setRelayQueue((queue) => {
        const index = queue.findIndex((transfer) => transfer.id === event.id);
        if (index === -1) {
          return queue;
        }
        const next = [...queue];
        const total = event.overallTotalBytes || event.totalBytes || 0;
        const transferred = event.overallTransferredBytes || event.transferredBytes || 0;
        next[index] = {
          ...next[index],
          destinationPath: event.destinationPath,
          status: 'active',
          progress: total > 0 ? Math.min(100, Math.round((transferred / total) * 100)) : next[index].progress,
          filesTransferred: event.filesTransferred,
          totalFiles: event.totalFiles,
          transferredBytes: transferred,
          totalBytes: total,
          speedBytesPerSecond: event.bytesPerSecond,
          relayMode: event.relayMode,
          relayPhase: event.relayPhase,
          routeMessage: event.routeMessage ?? next[index].routeMessage,
          fallbackReason: event.fallbackReason ?? next[index].fallbackReason
        };
        return next;
      });
    });

    return unsubscribe;
  }, []);

  const showRelayConflicts = (requests: SFTPRelayTransferRequest[]): void => {
    if (requests.length === 0) return;
    const ids = new Set(requests.map((request) => request.transferId));
    setRelayQueue((queue) => queue.map((item) => ids.has(item.id)
      ? { ...item, status: 'conflict', routeMessage: 'Waiting for a conflict decision.' } : item));
    setPendingRelay((current) => [...current, ...requests]);
  };

  const runRelayTransfer = (request: SFTPRelayTransferRequest): void => {
    const id = request.transferId;
    void window.shellx.sftp.relay(request).then((result) => {
      if (result === 'conflict') {
        if (!cancelledRelayIds.current.has(id)) showRelayConflicts([request]);
      } else {
        setRelayQueue((queue) => queue.filter((item) => item.id !== id));
      }
    }).catch((error: unknown) => {
      if (!cancelledRelayIds.current.has(id)) {
        const message = error instanceof Error ? error.message : 'Server transfer failed.';
        onTransferError(`SFTP transfer failed for ${request.sourceName} (${request.destinationLabel ?? 'Target'}). ${message}`);
      }
      setRelayQueue((queue) => queue.filter((item) => item.id !== id));
    }).finally(() => cancelledRelayIds.current.delete(id));
  };

  const startRelayTransfers = (drafts: RelayTransferDraft[]): void => {
    const requests: SFTPRelayTransferRequest[] = drafts.map((draft) => ({ ...draft, transferId: crypto.randomUUID(), conflictPolicy: 'ask' }));

    setRelayQueue((queue) => [
      ...queue,
      ...requests.map((request) => ({
        id: request.transferId,
        filename: request.sourceName,
        sourceLabel: request.sourceLabel ?? 'Source',
        destinationLabel: request.destinationLabel ?? 'Target',
        destinationDirectory: request.destinationDirectory,
        status: 'pending' as const,
        relayPhase: 'queued' as const,
        routeMessage: 'Checking the destination.',
        progress: 0
      }))
    ]);
    if (requests.length < 2) {
      requests.forEach(runRelayTransfer);
      return;
    }
    // Check the shared destination once so one multi-item drop gets one conflict decision.
    const destination = requests[0];
    void window.shellx.sftp.list(destination.destinationConnectionId, destination.destinationDirectory)
      .then((listing) => new Set(listing.items.map((item) => item.name)), () => new Set<string>())
      .then((existingNames) => {
        const conflicts = requests.filter((request) => {
          if (cancelledRelayIds.current.delete(request.transferId)) return false;
          if (existingNames.has(request.sourceName)) return true;
          runRelayTransfer(request);
          return false;
        });
        showRelayConflicts(conflicts);
      });
  };

  const resolveRelayConflicts = (policy?: SFTPRelayConflictPolicy): void => {
    const decidedIds = new Set(pendingRelay.map((request) => request.transferId));
    setPendingRelay((current) => current.filter((request) => !decidedIds.has(request.transferId)));
    setRelayQueue((queue) => policy
      ? queue.map((item) => decidedIds.has(item.id) ? { ...item, status: 'pending', routeMessage: 'Preparing transfer.' } : item)
      : queue.filter((item) => !decidedIds.has(item.id)));
    if (policy) pendingRelay.forEach((request) => runRelayTransfer({ ...request, conflictPolicy: policy }));
  };

  const cancelRelayTransfer = (transferId: string): void => {
    cancelledRelayIds.current.add(transferId);
    void window.shellx.sftp.cancelRelay(transferId).catch(() => undefined);
    setRelayQueue((queue) => queue.filter((transfer) => transfer.id !== transferId));
  };

  if (mode === 'hidden') return <></>;

  return (
    <section className={`sftp-workbench ${docked ? 'is-docked' : 'is-wide'}`} aria-label={docked ? 'Terminal SFTP' : 'SFTP Browser'}>
      <div className="sftp-workbench-content">
        {docked ? (
          <div className="sftp-dock-header">
            <label htmlFor="sftp-dock-server">SFTP</label>
            <select
              id="sftp-dock-server"
              aria-label="SFTP server"
              value={activeConnectionId ?? ''}
              onChange={(event) => {
                const connection = connections.find((item) => item.connectionId === event.target.value);
                if (connection) onSelectTerminal(connection.tabId);
              }}
            >
              {!activeConnectionId && <option value="" disabled>{connections.length ? 'Select a connected server' : 'No connected servers'}</option>}
              {connections.map((connection) => (
                <option key={connection.connectionId} value={connection.connectionId}>{connection.name} ({connection.host})</option>
              ))}
            </select>
            <button type="button" className="icon-button" onClick={onCloseDock} aria-label="Close SFTP pane" title="Close SFTP pane">
              <X size={15} aria-hidden="true" />
            </button>
          </div>
        ) : (
          <>
            <div className="sidebar-header sftp-workbench-header">
              <div>
                <p className="section-kicker">SFTP</p>
                <h2>{selectedConnections.length > 0 ? `${selectedConnections.length} browser${selectedConnections.length === 1 ? '' : 's'} active` : 'Select active sessions'}</h2>
              </div>
              <span className={`sidebar-state ${connections.length > 0 ? 'connected' : ''}`}>
                {connections.length}
                <span> live</span>
              </span>
            </div>

            {connections.length > 0 ? (
              <div className="sftp-session-picker" aria-label="Active SFTP sessions">
                {connections.map((connection) => (
                  <button
                    key={connection.connectionId}
                    className={`sftp-session-option ${selectedConnectionIds.includes(connection.connectionId) ? 'is-selected' : ''}`}
                    onClick={() => toggleConnection(connection.connectionId)}
                    title={`${connection.username}@${connection.host}`}
                  >
                    <span className="sftp-session-check">
                      {selectedConnectionIds.includes(connection.connectionId) ? <Check size={11} /> : null}
                    </span>
                    <span>
                      <strong>{connection.name}</strong>
                      <small>{connection.host}</small>
                    </span>
                  </button>
                ))}
              </div>
            ) : (
              <div className="sidebar-empty-state">
                <strong>No active SSH sessions</strong>
                <span>Connect one or more SSH tabs to browse files over SFTP.</span>
              </div>
            )}
          </>
        )}
        {docked && !activeConnectionId && (
          <div className="sidebar-empty-state">
            <strong>SFTP needs a connected SSH tab</strong>
            <span>Switch to a connected SSH tab or choose a server above.</span>
          </div>
        )}

        {selectedConnections.length > 0 && (
          <div ref={browserListRef} className={browserListClassName} style={browserGridStyle}>
            {selectedConnections.map((connection, index) => {
              const shouldShowRowDivider = showRowResizeDivider && index % 2 === 1 && index < selectedCount - 1;
              return (
                <Fragment key={connection.connectionId}>
                  <SftpBrowserPane
                    connection={connection}
                    connections={connections}
                    browserPaths={browserPaths}
                    terminalPath={docked && followTerminalPath ? terminalPath : undefined}
                    onPathChange={updateBrowserPath}
                    onStartRelayTransfer={startRelayTransfers}
                    onQueueLocalTransfer={localTransfers.enqueue}
                    onInsertPath={onInsertPath}
                    height={
                      selectedCount === 2
                        ? browserPaneHeights[connection.connectionId]
                        : selectedCount > 2
                          ? browserPaneHeights[connection.connectionId] ?? 430
                          : undefined
                    }
                    heightResizable={wide && selectedCount > 1}
                    onHeightResize={resizeBrowserPaneHeight}
                  />
                  {shouldShowRowDivider && (
                    <div
                      className="sftp-pane-resize-divider is-row"
                      onPointerDown={(event) => startBrowserRowResize(event, index - 1)}
                      role="separator"
                      aria-orientation="horizontal"
                      aria-label="Resize SFTP browser row height"
                      title="Drag to resize the SFTP browser row above"
                    />
                  )}
                </Fragment>
              );
            })}
            {showColumnResizeDivider && (
              <div
                className="sftp-pane-resize-divider is-column"
                onPointerDown={startBrowserGridResize}
                role="separator"
                aria-orientation="vertical"
                aria-label="Resize SFTP browser columns"
                title="Drag to resize SFTP browser columns"
              />
            )}
          </div>
        )}
      </div>
      {(relayQueue.length > 0 || localTransfers.queue.length > 0) && (
        <SftpTransferPanel
          transfers={relayQueue}
          localTransfers={localTransfers}
          onCancel={cancelRelayTransfer}
        />
      )}
      {docked && (
        <div className="sftp-dock-footer">
          <label>
            <input
              type="checkbox"
              checked={followTerminalPath}
              onChange={(event) => setFollowTerminalPath(event.target.checked)}
            />
            Follow terminal path
          </label>
          {followTerminalPath && !terminalPath && (
            <span role="status">Waiting for a directory from the shell</span>
          )}
        </div>
      )}
      {pendingRelay.length > 0 && (
        <div className="sftp-relay-dialog-backdrop" role="presentation">
          <div
            className="sftp-relay-dialog"
            role="dialog"
            aria-modal="true"
            aria-labelledby="sftp-conflict-title"
            onKeyDown={(event) => {
              if (event.key === 'Escape') resolveRelayConflicts();
            }}
          >
            <div className="sftp-relay-dialog-title">
              <span className="sftp-relay-dialog-icon"><AlertCircle size={18} /></span>
              <h3 id="sftp-conflict-title">Destination already contains {pendingRelay.length === 1 ? 'this item' : 'these items'}</h3>
            </div>
            <ul className="sftp-conflict-list">
              {pendingRelay.map((request) => (
                <li key={request.transferId}>
                  <strong>{request.sourceName}</strong> ? {request.destinationLabel ?? 'Destination'} ? {request.destinationDirectory}
                </li>
              ))}
            </ul>
            <p className="sftp-relay-dialog-note">Choose a new name for the incoming copy, overwrite the existing item, or cancel.</p>
            <div className="sftp-relay-dialog-actions">
              <button type="button" className="primary" onClick={() => resolveRelayConflicts('rename')}>Send and rename copies</button>
              <button type="button" onClick={() => resolveRelayConflicts('overwrite')}>Overwrite</button>
              <button type="button" className="ghost" autoFocus onClick={() => resolveRelayConflicts()}>Cancel</button>
            </div>
          </div>
        </div>
      )}
    </section>
  );
}

function SftpTransferPanel({
  transfers,
  localTransfers,
  onCancel
}: {
  transfers: RelayTransferQueueItem[];
  localTransfers: ReturnType<typeof useLocalSftpTransfers>;
  onCancel: (transferId: string) => void;
}): JSX.Element {
  const localQueue = localTransfers.queue;
  const canPauseLocal = localQueue.some((transfer) => transfer.status !== 'paused');
  const canResumeLocal = localQueue.some((transfer) => transfer.status === 'paused');

  return (
    <section className="sftp-relay-panel" aria-label="SFTP transfers">
      <div className="sftp-relay-panel-header">
        <div className="sftp-relay-panel-title">
          <span className="sftp-relay-panel-icon"><Network size={15} /></span>
          <span>
            <strong>Transfers</strong>
          </span>
        </div>
        <div className="sftp-relay-panel-summary">
          {transfers.length + localQueue.length} in queue
        </div>
      </div>
      <div className="sftp-relay-list">
        <LocalTransferRows transfers={localTransfers} formatBytes={formatTransferBytes} formatEta={formatTransferEta} />
        {transfers.map(renderRelayTransfer)}
      </div>
      {(canPauseLocal || canResumeLocal) && (
        <div className="sftp-relay-panel-actions">
          <div className="sftp-transfer-actions">
            {canPauseLocal && <button type="button" onClick={() => localQueue.forEach(localTransfers.pause)}>Pause local transfers</button>}
            {canResumeLocal && <button type="button" onClick={() => localQueue.filter((item) => item.status === 'paused').forEach(localTransfers.resume)}>Resume local transfers</button>}
          </div>
        </div>
      )}
    </section>
  );

  function renderRelayTransfer(transfer: RelayTransferQueueItem): JSX.Element {
    const isNegotiating = transfer.relayPhase === 'queued' || transfer.relayPhase === 'probing' || transfer.relayPhase === 'authorizing';
    const routeKind = isNegotiating ? 'negotiating' : transfer.relayMode === 'direct' ? 'direct' : 'relay';
    const routeLabel = routeKind === 'direct' ? 'Direct LAN' : routeKind === 'relay' ? 'Secure relay' : 'Selecting route';
    const eta = formatTransferEta(transfer.totalBytes, transfer.transferredBytes, transfer.speedBytesPerSecond);
    const indeterminate = transfer.status === 'active' && transfer.progress === 0 && transfer.relayPhase !== 'fallback';
    const status = transfer.status === 'conflict' ? 'Name conflict' : transfer.status === 'pending' ? 'Queued' : `${transfer.progress}%`;
    const details = [
      `${formatTransferBytes(transfer.transferredBytes)} / ${formatTransferBytes(transfer.totalBytes)}`,
      (transfer.totalFiles ?? 0) > 1 ? `${transfer.filesTransferred ?? 0}/${transfer.totalFiles} files` : '',
      transfer.speedBytesPerSecond ? `${formatTransferBytes(transfer.speedBytesPerSecond)}/s` : '',
      eta
    ].filter(Boolean).join(' · ');
    return (
      <div key={transfer.id} className={`sftp-relay-row is-${transfer.status} route-${routeKind}`}>
        <strong className="sftp-relay-row-name" title={`${transfer.filename}\n${transfer.destinationPath ?? transfer.destinationDirectory}`}>{transfer.filename}</strong>
        <div className="sftp-relay-route">
          <span className="sftp-relay-endpoint" title={transfer.sourceLabel}>{transfer.sourceLabel}</span>
          <span className={`sftp-route-badge is-${routeKind}`} title={transfer.fallbackReason ?? transfer.routeMessage}>
            {routeKind === 'direct' ? <Zap size={11} /> : routeKind === 'relay' ? <ShieldCheck size={11} /> : <Network size={11} />}
            {routeLabel}
          </span>
          <span className="sftp-relay-endpoint is-destination" title={transfer.destinationLabel}>{transfer.destinationLabel}</span>
        </div>
        <div className="sftp-relay-row-meta">
          <small title={details}>{details}</small>
          <span>{status}</span>
        </div>
        {(transfer.status === 'active' || transfer.status === 'pending') && (
          <button className="sftp-relay-cancel" type="button" onClick={() => onCancel(transfer.id)} title="Cancel server transfer" aria-label={`Cancel ${transfer.filename}`}>
            <X size={13} />
          </button>
        )}
        <div className={`progress-track ${indeterminate ? 'is-indeterminate' : ''}`} role="progressbar" aria-label={transfer.filename} aria-valuenow={indeterminate ? undefined : transfer.progress}>
          <span style={indeterminate ? undefined : { width: `${transfer.progress}%` }} />
        </div>
      </div>
    );
  }
}

function SftpBrowserPane({
  connection,
  connections,
  browserPaths,
  terminalPath,
  onPathChange,
  onStartRelayTransfer,
  onQueueLocalTransfer,
  onInsertPath,
  height,
  heightResizable = false,
  onHeightResize
}: SftpBrowserPaneProps): JSX.Element {
  const activeConnectionId = connection.connectionId;
  const paneRef = useRef<HTMLElement>(null);
  const initialPath = useRef(browserPaths[activeConnectionId] ?? '.');
  const currentPathRef = useRef(initialPath.current);
  const [currentPath, setCurrentPath] = useState(initialPath.current);
  const [items, setItems] = useState<SFTPItem[]>([]);
  const [accessMethod, setAccessMethod] = useState<FileAccessMethod>();
  const [sortColumn, setSortColumn] = useState<SftpSortColumn>('name');
  const [sortDirection, setSortDirection] = useState<SortDirection>('asc');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [selectedItems, setSelectedItems] = useState<Set<string>>(new Set());
  const [lastSelectedIndex, setLastSelectedIndex] = useState<number>(-1);
  const [contextMenu, setContextMenu] = useState<ContextMenuState>({ visible: false, x: 0, y: 0, item: null });
  const [renameDialog, setRenameDialog] = useState<RenameDialogState>({ visible: false, item: null, newName: '' });
  const [confirmDelete, setConfirmDelete] = useState<SFTPItem | null>(null);
  const [fileDialog, setFileDialog] = useState<{ kind: SftpFileDialogKind; item: SFTPItem; path: string } | null>(null);
  const [openWithDialog, setOpenWithDialog] = useState<{ item: SFTPItem; remotePath: string } | null>(null);
  const [openWithLoading, setOpenWithLoading] = useState(false);
  const [openWithError, setOpenWithError] = useState<string | null>(null);
  const [copiedPath, setCopiedPath] = useState<string | null>(null);
  const [searchQuery, setSearchQuery] = useState('');
  const [pathEditing, setPathEditing] = useState(false);
  const [pathDraft, setPathDraft] = useState('');
  const [createMenuOpen, setCreateMenuOpen] = useState(false);
  const [createDraft, setCreateDraft] = useState<CreateDraftState | null>(null);
  const lastFollowedPath = useRef<string | undefined>(undefined);
  const [columnWidths, setColumnWidths] = useState<Record<SftpSortColumn, number>>(() =>
    SFTP_COLUMNS.reduce((widths, column) => ({ ...widths, [column.key]: column.width }), {} as Record<SftpSortColumn, number>)
  );
  const createMenuRef = useRef<HTMLDivElement>(null);
  const fetchRequestIdRef = useRef(0);
  const listingDirectoryRef = useRef(false);
  const resizeStateRef = useRef<{ column: SftpSortColumn; startX: number; startWidth: number; didResize: boolean } | null>(null);
  const headerPressRef = useRef<{ column: SftpSortColumn; startX: number; startY: number; moved: boolean } | null>(null);
  const suppressNextSortRef = useRef(false);
  const suppressCreateBlurRef = useRef(false);
  const suppressPathBlurRef = useRef(false);

  const paneStyle = useMemo(
    () => heightResizable && height ? ({ '--sftp-pane-height': `${height}px` }) as React.CSSProperties : undefined,
    [height, heightResizable]
  );

  const startColumnResize = useCallback((e: React.PointerEvent, column: SftpSortColumn) => {
    e.preventDefault();
    e.stopPropagation();
    headerPressRef.current = null;
    const fallbackWidth = SFTP_COLUMNS.find((definition) => definition.key === column)?.width ?? 100;
    resizeStateRef.current = {
      column,
      startX: e.clientX,
      startWidth: columnWidths[column] ?? fallbackWidth,
      didResize: false
    };
    document.body.classList.add('sftp-column-resizing');
  }, [columnWidths]);

  const startPaneHeightResize = useCallback((event: React.PointerEvent<HTMLDivElement>): void => {
    if (!heightResizable || !onHeightResize) {
      return;
    }

    event.preventDefault();
    event.stopPropagation();

    const startY = event.clientY;
    const startHeight = paneRef.current?.getBoundingClientRect().height ?? height ?? 430;
    document.body.classList.add('sftp-pane-height-resizing');

    const onMove = (moveEvent: PointerEvent): void => {
      onHeightResize(activeConnectionId, startHeight + moveEvent.clientY - startY);
    };

    const onUp = (): void => {
      window.removeEventListener('pointermove', onMove);
      window.removeEventListener('pointerup', onUp);
      document.body.classList.remove('sftp-pane-height-resizing');
    };

    window.addEventListener('pointermove', onMove);
    window.addEventListener('pointerup', onUp, { once: true });
  }, [activeConnectionId, height, heightResizable, onHeightResize]);

  useEffect(() => {
    const onMove = (e: PointerEvent) => {
      if (!resizeStateRef.current) return;
      const { column, startX, startWidth } = resizeStateRef.current;
      const delta = e.clientX - startX;
      if (!resizeStateRef.current.didResize && Math.abs(delta) < SFTP_RESIZE_THRESHOLD_PX) {
        return;
      }

      resizeStateRef.current.didResize = true;
      const definition = SFTP_COLUMNS.find((candidate) => candidate.key === column);
      const newWidth = Math.max(definition?.minWidth ?? 60, startWidth + delta);
      setColumnWidths((previous) => ({ ...previous, [column]: newWidth }));
    };
    const onUp = () => {
      if (resizeStateRef.current) {
        if (resizeStateRef.current.didResize) {
          suppressNextSortRef.current = true;
          window.setTimeout(() => {
            suppressNextSortRef.current = false;
          }, 0);
        }
        resizeStateRef.current = null;
        document.body.classList.remove('sftp-column-resizing');
      }
    };
    window.addEventListener('pointermove', onMove);
    window.addEventListener('pointerup', onUp);
    return () => {
      window.removeEventListener('pointermove', onMove);
      window.removeEventListener('pointerup', onUp);
      document.body.classList.remove('sftp-column-resizing');
    };
  }, []);

  const applyDirectory = useCallback((result: SftpDirectoryResult): void => {
    if (currentPathRef.current !== result.path) {
      // A response already in flight can land after a file action was opened.
      setContextMenu({ visible: false, x: 0, y: 0, item: null });
      setConfirmDelete(null);
      setRenameDialog({ visible: false, item: null, newName: '' });
      setCreateDraft(null);
      setCreateMenuOpen(false);
      currentPathRef.current = result.path;
    }
    setItems(result.items);
    setAccessMethod(result.accessMethod);
    setCurrentPath(result.path);
    onPathChange(activeConnectionId, result.path);
    setSelectedItems(new Set());
  }, [activeConnectionId, onPathChange]);

  const fetchDirectory = useCallback(async (path: string, options: { force?: boolean } = {}) => {
    if (!activeConnectionId) return;

    const requestId = fetchRequestIdRef.current + 1;
    fetchRequestIdRef.current = requestId;
    const cached = options.force ? undefined : getCachedSftpDirectory(activeConnectionId, path);
    listingDirectoryRef.current = true;

    if (cached) {
      applyDirectory(cached.result);
      if (cached.isFresh) {
        listingDirectoryRef.current = false;
        setError(null);
        setLoading(false);
        return;
      }
    }

    setLoading(true);
    setError(null);
    try {
      const result = await listSftpDirectory(activeConnectionId, path);
      if (fetchRequestIdRef.current !== requestId) {
        return;
      }

      applyDirectory(result);
    } catch (err: any) {
      if (fetchRequestIdRef.current === requestId) {
        setError(err.message || 'Failed to list directory');
      }
    } finally {
      if (fetchRequestIdRef.current === requestId) {
        listingDirectoryRef.current = false;
        setLoading(false);
      }
    }
  }, [activeConnectionId, applyDirectory]);

  useEffect(() => {
    return () => {
      fetchRequestIdRef.current += 1;
    };
  }, []);

  const sortedItems = useMemo(
    () => sortSftpItems(items, sortColumn, sortDirection),
    [items, sortColumn, sortDirection]
  );

  const normalizedSearchQuery = searchQuery.trim().toLowerCase();

  const visibleItems = useMemo(() => {
    if (!normalizedSearchQuery) {
      return sortedItems;
    }

    return sortedItems.filter((item) => item.name.toLowerCase().includes(normalizedSearchQuery));
  }, [normalizedSearchQuery, sortedItems]);

  const selectedFileNames = useMemo(
    () => [...selectedItems].filter((name) => {
      const item = items.find((candidate) => candidate.name === name);
      return item && item.type !== 'directory';
    }),
    [items, selectedItems]
  );

  const updateSort = (column: SftpSortColumn): void => {
    if (sortColumn === column) {
      setSortDirection((d) => (d === 'asc' ? 'desc' : 'asc'));
    } else {
      setSortColumn(column);
      setSortDirection(
        column === 'size' || column === 'modified' || column === 'accessed' || column === 'created' ? 'desc' : 'asc'
      );
    }
  };

  useEffect(() => {
    void fetchDirectory(initialPath.current);
  }, [fetchDirectory]);

  // Keep the target directory stable while the user edits or confirms a file action.
  const interactingWithFile = Boolean(pathEditing || createDraft || createMenuOpen || contextMenu.visible ||
    confirmDelete || renameDialog.visible || openWithDialog || fileDialog);
  useEffect(() => {
    if (!terminalPath) {
      lastFollowedPath.current = undefined;
      return;
    }

    if (!interactingWithFile && lastFollowedPath.current !== terminalPath) {
      lastFollowedPath.current = terminalPath;
      if (terminalPath !== currentPath || listingDirectoryRef.current) void fetchDirectory(terminalPath);
    }
  }, [currentPath, fetchDirectory, interactingWithFile, terminalPath]);

  useEffect(() => {
    setSelectedItems(new Set());
    setLastSelectedIndex(-1);
  }, [searchQuery]);

  useEffect(() => {
    return window.shellx.sftp.onProgress((event) => {
      const destinationId = event.type === 'relay' ? event.destinationConnectionId : event.connectionId;
      if (event.status === 'completed' && destinationId === activeConnectionId) {
        invalidateSftpDirectoryCache(activeConnectionId);
        if (!listingDirectoryRef.current) void fetchDirectory(currentPath, { force: true });
      }
    });
  }, [currentPath, fetchDirectory, activeConnectionId]);

  const handleItemClick = (e: React.MouseEvent, itemName: string, index: number) => {
    if (e.ctrlKey || e.metaKey) {
      setSelectedItems((prev) => {
        const next = new Set(prev);
        if (next.has(itemName)) {
          next.delete(itemName);
        } else {
          next.add(itemName);
        }
        return next;
      });
      setLastSelectedIndex(index);
    } else if (e.shiftKey && lastSelectedIndex >= 0) {
      const start = Math.min(lastSelectedIndex, index);
      const end = Math.max(lastSelectedIndex, index);
      const range = visibleItems.slice(start, end + 1).map((i) => i.name);
      setSelectedItems(new Set(range));
    } else {
      setSelectedItems(new Set([itemName]));
      setLastSelectedIndex(index);
    }
  };

  const handleNavigateUp = () => {
    if (currentPath === '.' || currentPath === '/') return;
    const parts = currentPath.split('/').filter(Boolean);
    parts.pop();
    const newPath = parts.length === 0 ? '/' : '/' + parts.join('/');
    void fetchDirectory(newPath);
  };

  const handleItemDoubleClick = (item: SFTPItem) => {
    if (item.type === 'directory' || item.type === 'symlink') {
      void fetchDirectory(getRemotePath(item.name));
    }
  };

  const getRemotePath = (itemName: string): string => {
    return currentPath === '.' || currentPath === '/' ? `/${itemName}` : `${currentPath}/${itemName}`;
  };

  const getChildPath = (itemName: string): string => {
    return currentPath === '.' || currentPath === '/' ? `/${itemName}` : `${currentPath.replace(/\/$/, '')}/${itemName}`;
  };

  const relayTargets = connections.filter((candidate) => candidate.connectionId !== activeConnectionId);

  const startRelayTransfer = (item: SFTPItem, target: SftpConnectionOption, destinationDirectory?: string): void => {
    const targetDirectory = destinationDirectory ?? browserPaths[target.connectionId] ?? '.';
    const itemsToRelay = selectedItems.has(item.name)
      ? items.filter((candidate) => selectedItems.has(candidate.name))
      : [item];
    onStartRelayTransfer(
      itemsToRelay.map((candidate) => ({
        sourceConnectionId: activeConnectionId,
        destinationConnectionId: target.connectionId,
        sourcePath: getRemotePath(candidate.name),
        destinationDirectory: targetDirectory,
        sourceName: candidate.name,
        itemType: candidate.type,
        preserveTimestamps: true,
        preservePermissions: true,
        preferDirect: true,
        bufferSizeBytes: 1024 * 1024,
        sourceLabel: connection.name,
        destinationLabel: target.name
      }))
    );
    closeContextMenu();
  };

  const handleDragStart = (event: React.DragEvent<HTMLButtonElement>, item: SFTPItem): void => {
    event.dataTransfer.effectAllowed = 'copy';
    const draggedItems = selectedItems.has(item.name)
      ? items.filter((candidate) => selectedItems.has(candidate.name))
      : [item];
    event.dataTransfer.setData(SFTP_DRAG_MIME, JSON.stringify(
      draggedItems.map((candidate) => ({
        sourceConnectionId: activeConnectionId,
        sourcePath: getRemotePath(candidate.name),
        sourceName: candidate.name,
        itemType: candidate.type,
        sourceLabel: connection.name
      }))
    ));
  };

  const handleDrop = (event: React.DragEvent<HTMLDivElement>): void => {
    const raw = event.dataTransfer.getData(SFTP_DRAG_MIME);
    if (!raw) {
      return;
    }
    event.preventDefault();
    try {
      const parsed = JSON.parse(raw) as {
        sourceConnectionId: string;
        sourcePath: string;
        sourceName: string;
        itemType: SFTPItem['type'];
        sourceLabel?: string;
      } | Array<{
        sourceConnectionId: string;
        sourcePath: string;
        sourceName: string;
        itemType: SFTPItem['type'];
        sourceLabel?: string;
      }>;
      const payloads = Array.isArray(parsed) ? parsed : [parsed];
      const transferablePayloads = payloads.filter(
        (payload) => payload.sourceConnectionId && payload.sourceConnectionId !== activeConnectionId
      );
      if (transferablePayloads.length === 0) {
        return;
      }
      onStartRelayTransfer(
        transferablePayloads.map((payload) => ({
          sourceConnectionId: payload.sourceConnectionId,
          destinationConnectionId: activeConnectionId,
          sourcePath: payload.sourcePath,
          destinationDirectory: currentPath,
          sourceName: payload.sourceName,
          itemType: payload.itemType,
          preserveTimestamps: true,
          preservePermissions: true,
          preferDirect: true,
          bufferSizeBytes: 1024 * 1024,
          sourceLabel: payload.sourceLabel,
          destinationLabel: connection.name
        }))
      );
    } catch {
      setError('Could not read dragged SFTP item.');
    }
  };

  const validateNewItemName = (name: string): string | null => {
    const trimmed = name.trim();
    if (!trimmed) {
      return 'Enter a name.';
    }
    if (trimmed === '.' || trimmed === '..') {
      return 'Use a real file or folder name.';
    }
    if (/[\\/]/.test(trimmed)) {
      return 'Name cannot contain path separators.';
    }
    if (items.some((item) => item.name === trimmed)) {
      return 'An item with this name already exists.';
    }
    return null;
  };

  const startCreateDraft = (type: CreateDraftState['type']): void => {
    setCreateMenuOpen(false);
    setContextMenu((s) => ({ ...s, visible: false }));
    setSelectedItems(new Set());
    setCreateDraft({ type, name: type === 'directory' ? 'new_folder' : 'new_file' });
  };

  const cancelCreateDraft = (): void => {
    setCreateDraft(null);
  };

  const suppressNextCreateBlur = (): void => {
    suppressCreateBlurRef.current = true;
    window.setTimeout(() => {
      suppressCreateBlurRef.current = false;
    }, 150);
  };

  const commitCreateDraft = async (): Promise<void> => {
    if (!activeConnectionId || !createDraft) {
      return;
    }

    const name = createDraft.name.trim();
    const validationError = validateNewItemName(name);
    if (validationError) {
      setCreateDraft((current) => (current ? { ...current, error: validationError } : current));
      return;
    }

    const targetPath = getChildPath(name);
    const requestId = fetchRequestIdRef.current;
    try {
      if (createDraft.type === 'directory') {
        await window.shellx.sftp.mkdir(activeConnectionId, targetPath);
      } else {
        await window.shellx.sftp.createFile(activeConnectionId, targetPath);
      }
      invalidateSftpDirectoryCache(activeConnectionId);
      setCreateDraft(null);
      if (requestId === fetchRequestIdRef.current) {
        await fetchDirectory(currentPath, { force: true });
        if (currentPathRef.current === currentPath) setSelectedItems(new Set([name]));
      }
    } catch (err: any) {
      setCreateDraft((current) => (current ? { ...current, error: err.message || `Failed to create ${current.type}` } : current));
    }
  };

  const beginPathEdit = (): void => {
    setPathDraft(currentPath);
    setPathEditing(true);
  };

  const suppressNextPathBlur = (): void => {
    suppressPathBlurRef.current = true;
    window.setTimeout(() => {
      suppressPathBlurRef.current = false;
    }, 150);
  };

  const cancelPathEdit = (): void => {
    setPathEditing(false);
    setPathDraft('');
  };

  const commitPathEdit = async (): Promise<void> => {
    const targetPath = pathDraft.trim();
    if (!targetPath) {
      cancelPathEdit();
      return;
    }

    setPathEditing(false);
    await fetchDirectory(targetPath);
  };

  const handleUpload = async () => {
    if (!activeConnectionId) return;
    const localPaths = await window.shellx.dialog.showOpenDialog({ properties: ['openFile', 'multiSelections'] });
    if (!localPaths || localPaths.length === 0) return;

    for (const localPath of localPaths) {
      const filename = localPath.split(/[\\/]/).pop();
      if (!filename) continue;
      const remotePath = currentPath === '.' || currentPath === '/' ? `/${filename}` : `${currentPath}/${filename}`;
      onQueueLocalTransfer({ connectionId: activeConnectionId, connectionLabel: connection.name, type: 'upload', filename, remotePath, localPath });
    }
  };

  const downloadItems = async (itemNames: string[]) => {
    if (!activeConnectionId || itemNames.length === 0) return;
    const localBase = await window.shellx.dialog.showOpenDialog({ properties: ['openDirectory'] });
    if (!localBase || localBase.length === 0) return;

    for (const itemName of itemNames) {
      const item = items.find((i) => i.name === itemName);
      if (!item || item.type === 'directory') continue;

      const remotePath = getRemotePath(itemName);
      const localPath = `${localBase[0]}/${itemName}`;
      onQueueLocalTransfer({ connectionId: activeConnectionId, connectionLabel: connection.name, type: 'download', filename: itemName, remotePath, localPath });
    }
  };

  const handleDownloadSelected = async () => {
    await downloadItems(selectedFileNames);
  };

  const handleDownloadContextItem = async () => {
    if (!contextMenu.item || contextMenu.item.type === 'directory') {
      return;
    }

    const shouldUseSelection = selectedFileNames.length > 1 && selectedItems.has(contextMenu.item.name);
    await downloadItems(shouldUseSelection ? selectedFileNames : [contextMenu.item.name]);
    closeContextMenu();
  };

  const handleDelete = async () => {
    if (!activeConnectionId || !confirmDelete) return;
    const item = confirmDelete;
    const targetPath = getRemotePath(item.name);
    const requestId = fetchRequestIdRef.current;
    try {
      await window.shellx.sftp.delete(activeConnectionId, targetPath, item.type === 'directory');
      invalidateSftpDirectoryCache(activeConnectionId);
      setConfirmDelete(null);
      if (requestId === fetchRequestIdRef.current) {
        setSelectedItems((prev) => {
          const next = new Set(prev);
          next.delete(item.name);
          return next;
        });
        void fetchDirectory(currentPath, { force: true });
      }
    } catch (err: any) {
      setError(err.message || 'Failed to delete');
      setConfirmDelete(null);
    }
  };

  const handleContextMenu = (e: React.MouseEvent<HTMLButtonElement>, item: SFTPItem) => {
    e.preventDefault();
    e.stopPropagation();
    if (!selectedItems.has(item.name)) {
      setSelectedItems(new Set([item.name]));
    }
    const trigger = e.currentTarget;
    const rect = trigger.getBoundingClientRect();
    const keyboard = e.clientX === 0 && e.clientY === 0;
    setContextMenu({ visible: true, x: keyboard ? rect.left : e.clientX, y: keyboard ? rect.bottom : e.clientY, item, trigger });
  };

  const closeContextMenu = useCallback(() => {
    setContextMenu((s) => ({ ...s, visible: false }));
  }, []);

  useEffect(() => {
    if (!createMenuOpen) return;
    const handler = (event: MouseEvent) => {
      if (createMenuRef.current?.contains(event.target as Node)) {
        return;
      }
      setCreateMenuOpen(false);
    };
    document.addEventListener('mousedown', handler);
    return () => document.removeEventListener('mousedown', handler);
  }, [createMenuOpen]);

  const handleOpenWithClick = () => {
    if (!contextMenu.item || contextMenu.item.type === 'directory') return;
    const item = contextMenu.item;
    const remotePath = getRemotePath(item.name);
    setOpenWithError(null);
    setOpenWithDialog({ item, remotePath });
    closeContextMenu();
  };

  const openRemoteFile = async (item: SFTPItem, remotePath: string, appValue: string) => {
    if (item.type === 'directory' || !activeConnectionId || openWithLoading) return;
    setOpenWithError(null);
    setOpenWithLoading(true);

    try {
      let selectedApp = appValue;
      if (appValue === '__browse__') {
        const exePaths = await window.shellx.dialog.showOpenDialog({
          title: 'Select application to open file',
          properties: ['openFile'],
        });
        if (!exePaths || exePaths.length === 0) {
          return;
        }
        selectedApp = exePaths[0];
      }

      // Download to app-controlled temp directory for proper cleanup
      const localPath = await window.shellx.shell.prepareOpenTempPath(item.name);
      await window.shellx.sftp.download(activeConnectionId, remotePath, localPath, crypto.randomUUID());
      const watchId = await window.shellx.sftp.watchOpenFile(activeConnectionId, localPath, remotePath, item.name);

      const result = selectedApp === 'default'
        ? await window.shellx.shell.openPath(localPath)
        : await window.shellx.shell.openExternal(selectedApp, localPath);

      if (!result.success) {
        void window.shellx.sftp.unwatchOpenFile(watchId).catch(() => undefined);
        throw new Error(result.error || 'Could not open the downloaded file.');
      }

      setOpenWithDialog(null);
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Failed to open file';
      setError(message);
      setOpenWithError(message);
    } finally {
      setOpenWithLoading(false);
    }
  };

  const handleRename = async () => {
    if (!activeConnectionId || !renameDialog.item || !renameDialog.newName.trim()) return;
    const item = renameDialog.item;
    const oldPath = getRemotePath(item.name);
    const newPath = currentPath === '.' || currentPath === '/' ? `/${renameDialog.newName.trim()}` : `${currentPath}/${renameDialog.newName.trim()}`;
    const requestId = fetchRequestIdRef.current;
    try {
      await window.shellx.sftp.rename(activeConnectionId, oldPath, newPath);
      invalidateSftpDirectoryCache(activeConnectionId);
      setRenameDialog({ visible: false, item: null, newName: '' });
      if (requestId === fetchRequestIdRef.current) void fetchDirectory(currentPath, { force: true });
    } catch (err: any) {
      setError(err.message || 'Failed to rename');
    }
  };

  const startRename = (item: SFTPItem) => {
    closeContextMenu();
    setRenameDialog({ visible: true, item, newName: item.name });
  };

  const copyPath = (path: string) => {
    void window.shellx.clipboard.writeText(path).then(() => {
      setCopiedPath(path);
      setTimeout(() => setCopiedPath((c) => (c === path ? null : c)), 1500);
    }).catch((error: Error) => setError(error.message || 'Could not copy the remote path.'));
    closeContextMenu();
  };

  const insertPath = (item: SFTPItem): void => {
    closeContextMenu();
    try {
      onInsertPath(connection, getRemotePath(item.name));
    } catch (error) {
      setError(error instanceof Error ? error.message : 'Could not insert the remote path.');
    }
  };

  const showFileDialog = (kind: SftpFileDialogKind, item: SFTPItem): void => {
    setFileDialog({ kind, item, path: getRemotePath(item.name) });
    closeContextMenu();
  };

  const openContextItem = async (item: SFTPItem, appValue = 'default'): Promise<void> => {
    closeContextMenu();
    const path = getRemotePath(item.name);
    try {
      const requestId = fetchRequestIdRef.current;
      const type = item.type === 'symlink' ? await window.shellx.sftp.entryType(activeConnectionId, path) : item.type;
      if (type === 'directory' && appValue === 'default') {
        if (requestId === fetchRequestIdRef.current) void fetchDirectory(path);
      } else if (type === 'file') {
        await openRemoteFile(item, path, appValue);
      } else {
        setError('Choose a regular file to open in a local application.');
      }
    } catch (error) {
      setError(error instanceof Error ? error.message : 'Could not open the remote item.');
    }
  };

  const formatSize = (bytes: number) => {
    if (bytes < 1024) {
      return `${bytes} B`;
    }

    const units = ['KB', 'MB', 'GB', 'TB'];
    let value = bytes / 1024;
    let unitIndex = 0;
    while (value >= 1024 && unitIndex < units.length - 1) {
      value /= 1024;
      unitIndex += 1;
    }

    return `${value.toFixed(value >= 10 ? 0 : 1)} ${units[unitIndex]}`;
  };

  const formatDate = (timestamp?: number): string => {
    if (!timestamp) {
      return 'n/a';
    }

    const date = new Date(timestamp);
    const month = date.toLocaleString(undefined, { month: 'short' });
    const day = String(date.getDate()).padStart(2, '0');
    const year = String(date.getFullYear()).slice(-2);
    const hour = String(date.getHours()).padStart(2, '0');
    const minute = String(date.getMinutes()).padStart(2, '0');
    return `${day} ${month} ${year} ${hour}:${minute}`;
  };

  const formatOwnerGroup = (item: SFTPItem): string => {
    if (!item.owner && !item.group) {
      return 'n/a';
    }
    return `${item.owner || '-'}:${item.group || '-'}`;
  };

  const tableGridTemplate = useMemo(
    () =>
      SFTP_COLUMNS.map((column) => `${columnWidths[column.key]}px`).join(' '),
    [columnWidths]
  );

  const tableMinWidth = useMemo(
    () => SFTP_COLUMNS.reduce((total, column) => total + columnWidths[column.key], 0),
    [columnWidths]
  );

  const tableStyle = useMemo(
    () => ({
      '--sftp-column-template': tableGridTemplate,
      '--sftp-table-min-width': `${tableMinWidth}px`
    }) as React.CSSProperties,
    [tableGridTemplate, tableMinWidth]
  );

  const handleHeaderPointerDown = (e: React.PointerEvent<HTMLButtonElement>, column: SftpSortColumn): void => {
    if ((e.target as HTMLElement).closest('.col-resize-handle')) {
      return;
    }

    headerPressRef.current = {
      column,
      startX: e.clientX,
      startY: e.clientY,
      moved: false
    };
  };

  const handleHeaderPointerMove = (e: React.PointerEvent<HTMLButtonElement>): void => {
    const press = headerPressRef.current;
    if (!press) {
      return;
    }

    if (
      Math.abs(e.clientX - press.startX) >= SFTP_RESIZE_THRESHOLD_PX ||
      Math.abs(e.clientY - press.startY) >= SFTP_RESIZE_THRESHOLD_PX
    ) {
      press.moved = true;
    }
  };

  const handleHeaderClick = (e: React.MouseEvent<HTMLButtonElement>, column: SftpSortColumn): void => {
    const press = headerPressRef.current;
    headerPressRef.current = null;

    if (suppressNextSortRef.current || (press && (press.column !== column || press.moved))) {
      e.preventDefault();
      e.stopPropagation();
      return;
    }

    updateSort(column);
  };

  const renderSortIcon = (column: SftpSortColumn): JSX.Element => {
    if (sortColumn !== column) {
      return <ArrowUpDown size={11} />;
    }
    return sortDirection === 'asc' ? <ChevronUp size={12} /> : <ChevronDown size={12} />;
  };

  const renderParentCell = (column: SftpSortColumn): JSX.Element | string => {
    switch (column) {
      case 'name':
        return (
          <>
            <span className="sftp-file-icon is-directory is-parent"><FolderUp size={15} /></span>
            <span className="sftp-file-name">..</span>
          </>
        );
      case 'modified':
        return 'Parent';
      case 'type':
        return 'directory';
      case 'owner':
        return 'up one level';
      default:
        return '-';
    }
  };

  const renderFileCell = (item: SFTPItem, column: SftpSortColumn): JSX.Element | string => {
    switch (column) {
      case 'name':
        return (
          <>
            {renderSftpFileIcon(item)}
            <span className="sftp-file-name">{item.name}</span>
          </>
        );
      case 'size':
        return item.type !== 'directory' ? formatSize(item.size) : '-';
      case 'modified':
        return formatDate(item.modifyTime);
      case 'permissions':
        return item.permissions;
      case 'type':
        return item.type;
      case 'owner':
        return formatOwnerGroup(item);
      case 'accessed':
        return formatDate(item.accessTime);
      case 'created':
        return formatDate(item.createdTime);
      default:
        return '';
    }
  };

  const renderDraftCell = (column: SftpSortColumn): JSX.Element | string => {
    if (!createDraft) {
      return '';
    }

    switch (column) {
      case 'name':
        return (
          <>
            <span className={`sftp-file-icon is-${createDraft.type === 'directory' ? 'directory' : 'file'}`}>
              {createDraft.type === 'directory' ? <Folder size={15} /> : <File size={15} />}
            </span>
            <input
              className={`sftp-inline-name-input ${createDraft.error ? 'has-error' : ''}`}
              value={createDraft.name}
              onChange={(event) => setCreateDraft((current) => current ? { ...current, name: event.target.value, error: undefined } : current)}
              onBlur={() => {
                if (suppressCreateBlurRef.current) {
                  return;
                }
                if (createDraft.name.trim()) {
                  void commitCreateDraft();
                } else {
                  cancelCreateDraft();
                }
              }}
              onKeyDown={(event) => {
                if (event.key === 'Enter') {
                  event.preventDefault();
                  suppressNextCreateBlur();
                  void commitCreateDraft();
                }
                if (event.key === 'Escape') {
                  event.preventDefault();
                  suppressNextCreateBlur();
                  cancelCreateDraft();
                }
              }}
              autoFocus
              onFocus={(event) => event.currentTarget.select()}
            />
          </>
        );
      case 'modified':
        return createDraft.error ?? 'Type name, then Enter';
      case 'type':
        return createDraft.type;
      default:
        return '-';
    }
  };

  const contextItem = contextMenu.item;
  const contextDownloadCount =
    contextMenu.item && contextMenu.item.type !== 'directory' && selectedFileNames.length > 1 && selectedItems.has(contextMenu.item.name)
      ? selectedFileNames.length
      : contextMenu.item?.type !== 'directory'
        ? 1
        : 0;

  return (
    <section ref={paneRef} className="sftp-browser-pane" style={paneStyle}>
      <div className="sidebar-header">
        <div className="sftp-pane-title">
          <p className="section-kicker">
            {connection.name}
            {accessMethod === 'ssh-shell' && <small title="File access through the authenticated SSH shell"> · SSH shell</small>}
          </p>
          {pathEditing ? (
            <input
              className="sftp-path-input"
              value={pathDraft}
              onChange={(event) => setPathDraft(event.target.value)}
              onBlur={() => {
                if (!suppressPathBlurRef.current) {
                  void commitPathEdit();
                }
              }}
              onKeyDown={(event) => {
                if (event.key === 'Enter') {
                  event.preventDefault();
                  suppressNextPathBlur();
                  void commitPathEdit();
                }
                if (event.key === 'Escape') {
                  event.preventDefault();
                  suppressNextPathBlur();
                  cancelPathEdit();
                }
              }}
              autoFocus
              onFocus={(event) => event.currentTarget.select()}
              aria-label="Remote path"
            />
          ) : (
            <button className="sftp-path-button" title="Click to enter a remote path manually" onClick={beginPathEdit} type="button">
              {currentPath}
            </button>
          )}
        </div>
        <div className="mini-actions">
          <button title="Upload file(s)" onClick={handleUpload} disabled={!activeConnectionId}>
            <Upload size={14} />
          </button>
          <button
            title={`Download selected (${selectedFileNames.length})`}
            onClick={handleDownloadSelected}
            disabled={!activeConnectionId || selectedFileNames.length === 0}
          >
            <Download size={14} />
          </button>
          <button title="Refresh" onClick={() => fetchDirectory(currentPath, { force: true })} disabled={!activeConnectionId}>
            <RefreshCw size={14} className={loading ? 'animate-spin' : ''} />
          </button>
          <div className="sftp-create-menu-anchor" ref={createMenuRef}>
            <button title="New file or folder" onClick={() => setCreateMenuOpen((open) => !open)} disabled={!activeConnectionId} type="button">
              <Plus size={14} />
            </button>
            {createMenuOpen && (
              <div className="sftp-create-menu">
                <button type="button" onClick={() => startCreateDraft('file')}>
                  <File size={13} />
                  New File
                </button>
                <button type="button" onClick={() => startCreateDraft('directory')}>
                  <Folder size={13} />
                  New Folder
                </button>
              </div>
            )}
          </div>
          <button
            title={`Delete selected (${selectedItems.size})`}
            onClick={() => {
              if (selectedItems.size === 0) return;
              const firstName = [...selectedItems][0];
              const item = items.find((i) => i.name === firstName);
              if (item) setConfirmDelete(item);
            }}
            disabled={!activeConnectionId || selectedItems.size === 0}
          >
            <Trash2 size={14} />
          </button>
        </div>
      </div>

      {error && (
        <div style={{ padding: '10px', color: 'var(--danger)', fontSize: '12px', display: 'flex', gap: '6px', alignItems: 'center', background: 'rgba(248,81,73,0.1)', borderBottom: '1px solid var(--border-subtle)' }}>
          <AlertCircle size={14} />
          <span style={{ flex: 1 }}>{error}</span>
          <button onClick={() => setError(null)} style={{ border: '0', background: 'transparent', color: 'var(--outline)', cursor: 'pointer', padding: '2px' }}>
            <X size={12} />
          </button>
        </div>
      )}

      <div className="sftp-pane-filter" role="search">
        <div className="sftp-pane-search-box">
          <Search size={14} />
          <input
            value={searchQuery}
            onChange={(event) => setSearchQuery(event.target.value)}
            placeholder="Search current folder..."
            aria-label={`Search ${connection.name} current SFTP directory`}
          />
          {searchQuery && (
            <button type="button" onClick={() => setSearchQuery('')} title="Clear search">
              <X size={13} />
            </button>
          )}
        </div>
        <span className="sftp-pane-search-count">
          {normalizedSearchQuery ? `${visibleItems.length}/${items.length}` : `${items.length}`}
        </span>
      </div>

      <div
        className="sftp-table-outer"
        onDragOver={(event) => {
          if (event.dataTransfer.types.includes(SFTP_DRAG_MIME)) {
            event.preventDefault();
            event.dataTransfer.dropEffect = 'copy';
          }
        }}
        onDrop={handleDrop}
      >
          <div className="sftp-file-table" style={tableStyle}>
            <div className="sftp-file-header-row">
            {SFTP_COLUMNS.map((column) => (
              <button
                key={column.key}
                className={`sftp-file-header-cell ${column.key} ${sortColumn === column.key ? 'is-sorted' : ''}`}
                onClick={(e) => handleHeaderClick(e, column.key)}
                onPointerDown={(e) => handleHeaderPointerDown(e, column.key)}
                onPointerMove={handleHeaderPointerMove}
                title={column.title}
                type="button"
              >
                <span className="sftp-header-label">{column.label}</span>
                <span className={`sftp-sort-indicator ${sortColumn === column.key ? 'is-active' : ''}`}>
                  {renderSortIcon(column.key)}
                </span>
                <span
                  className="col-resize-handle"
                  onPointerDown={(e) => startColumnResize(e, column.key)}
                  onClick={(e) => {
                    e.preventDefault();
                    e.stopPropagation();
                  }}
                  role="separator"
                  aria-orientation="vertical"
                  aria-label={`Resize ${column.label} column`}
                />
              </button>
            ))}
          </div>
          {createDraft && (
            <div className={`sftp-file-row sftp-draft-row is-${createDraft.type === 'directory' ? 'directory' : 'file'} ${createDraft.error ? 'has-error' : ''}`}>
              {SFTP_COLUMNS.map((column) => (
                <span
                  key={column.key}
                  className={`sftp-file-cell ${column.key} ${column.align === 'right' ? 'numeric' : ''}`}
                  title={column.key === 'modified' ? createDraft.error : undefined}
                >
                  {renderDraftCell(column.key)}
                </span>
              ))}
            </div>
          )}
          {currentPath !== '.' && currentPath !== '/' && (
            <button className="sftp-file-row sftp-parent-row is-directory muted" onDoubleClick={handleNavigateUp} onClick={() => setSelectedItems(new Set())}>
              {SFTP_COLUMNS.map((column) => (
                <span
                  key={column.key}
                  className={`sftp-file-cell ${column.key} ${column.align === 'right' ? 'numeric' : ''}`}
                >
                  {renderParentCell(column.key)}
                </span>
              ))}
            </button>
          )}
          {loading && items.length === 0 && !error && (
            <div style={{ padding: '20px', textAlign: 'center', color: 'var(--outline)', whiteSpace: 'nowrap' }}>
              Loading remote folder...
            </div>
          )}
          {visibleItems.map((item, index) => (
            <button
              key={item.name}
              className={`sftp-file-row is-${getSftpFileVisualKind(item)} ${selectedItems.has(item.name) ? 'is-active' : ''}`}
              onClick={(e) => handleItemClick(e, item.name, index)}
              onDoubleClick={() => handleItemDoubleClick(item)}
              onContextMenu={(e) => handleContextMenu(e, item)}
              onMouseDown={(event) => { if (event.button === 1) event.preventDefault(); }}
              onAuxClick={(event) => {
                if (event.button !== 1) return;
                event.preventDefault();
                insertPath(item);
              }}
              draggable
              onDragStart={(event) => handleDragStart(event, item)}
              title={item.longname}
            >
              {SFTP_COLUMNS.map((column) => (
                <span
                  key={column.key}
                  className={`sftp-file-cell ${column.key} ${column.align === 'right' ? 'numeric' : ''}`}
                >
                  {renderFileCell(item, column.key)}
                </span>
              ))}
            </button>
          ))}
          {!loading && items.length === 0 && !error && activeConnectionId && (
            <div style={{ padding: '20px', textAlign: 'center', color: 'var(--outline)', whiteSpace: 'nowrap' }}>Directory is empty</div>
          )}
          {!loading && items.length > 0 && visibleItems.length === 0 && !error && (
            <div style={{ padding: '20px', textAlign: 'center', color: 'var(--outline)', whiteSpace: 'nowrap' }}>
              No matches in this folder
            </div>
          )}
          </div>
        </div>

      {heightResizable && (
        <div
          className="sftp-pane-height-handle"
          onPointerDown={startPaneHeightResize}
          role="separator"
          aria-orientation="horizontal"
          aria-label={`Resize ${connection.name} SFTP browser height`}
          title="Drag to resize this SFTP browser height"
        />
      )}

      {contextMenu.visible && contextItem && contextMenu.trigger && (
        <SftpFileMenu x={contextMenu.x} y={contextMenu.y} trigger={contextMenu.trigger} onClose={closeContextMenu}>
          <button type="button" role="menuitem" disabled={contextItem.type !== 'directory' && openWithLoading}
            onClick={() => void openContextItem(contextItem)}>
            {contextItem.type === 'directory' ? <FolderOpen size={14} /> : <File size={14} />} Open
          </button>
          {contextItem.type !== 'directory' && (
            <>
              <button type="button" role="menuitem" disabled={openWithLoading} onClick={() => void openContextItem(contextItem, 'text-editor')}>
                <FileText size={14} /> Open with default text editor
              </button>
              <button type="button" role="menuitem" disabled={openWithLoading} onClick={handleOpenWithClick}>
                <ExternalLink size={14} /> Open With…
              </button>
              <button type="button" role="menuitem" disabled={openWithLoading} onClick={() => void openContextItem(contextItem)}>
                <ExternalLink size={14} /> Open with default program
              </button>
              <button type="button" role="menuitem" onClick={() => showFileDialog('compare', contextItem)}>
                <FileDiff size={14} /> Compare file with…
              </button>
              <button type="button" role="menuitem" onClick={handleDownloadContextItem}>
                {contextDownloadCount > 1 ? <ArrowDownToLine size={14} /> : <Download size={14} />}
                {contextDownloadCount > 1 ? `Download Selected (${contextDownloadCount})` : 'Download'}
              </button>
            </>
          )}
          <div className="tab-menu-separator" role="separator" />
          <button type="button" role="menuitem" onClick={() => startRename(contextItem)}>
            <Edit2 size={14} /> Rename
          </button>
          <button type="button" role="menuitem" className="danger" onClick={() => {
            closeContextMenu();
            setConfirmDelete(contextItem);
          }}>
            <Trash2 size={14} /> Delete
          </button>
          <div className="tab-menu-separator" role="separator" />
          <button type="button" role="menuitem" onClick={() => copyPath(getRemotePath(contextItem.name))}>
            {copiedPath === getRemotePath(contextItem.name) ? <><Check size={14} /> Copied</> : <><Copy size={14} /> Copy file path</>}
          </button>
          <button type="button" role="menuitem" onClick={() => insertPath(contextItem)} title="Middle-click a file row to insert its path">
            <SquareTerminal size={14} /> Copy file path to terminal
            <kbd>Middle click</kbd>
          </button>
          <button type="button" role="menuitem" onClick={() => showFileDialog('properties', contextItem)}>
            <Info size={14} /> Properties
          </button>
          <button type="button" role="menuitem" disabled={contextItem.type === 'symlink'}
            title={contextItem.type === 'symlink' ? 'Open the target to change its permissions' : undefined}
            onClick={() => showFileDialog('permissions', contextItem)}>
            <ShieldCheck size={14} /> Permissions
          </button>
          {relayTargets.length > 0 && (
            <>
              <div className="tab-menu-separator" role="separator" />
              <div className="sftp-context-section-label">
                <Send size={12} />
                {selectedItems.size > 1 && selectedItems.has(contextItem.name)
                  ? `Send selected (${selectedItems.size}) to Server`
                  : 'Send to Server'}
              </div>
              {relayTargets.map((target) => (
                <button key={target.connectionId} className="sftp-context-target" type="button" role="menuitem"
                  onClick={() => { closeContextMenu(); startRelayTransfer(contextItem, target); }}>
                  <span>{target.name}</span>
                  <small>{browserPaths[target.connectionId] ?? '.'} - Auto route</small>
                </button>
              ))}
            </>
          )}
        </SftpFileMenu>
      )}

      {fileDialog && (
        <SftpFileDialog
          {...fileDialog}
          connectionId={activeConnectionId}
          serverName={connection.name}
          remoteFiles={fileDialog.kind === 'compare'
            ? items.filter((item) => item.type !== 'directory' && item.name !== fileDialog.item.name)
              .map((item) => getRemotePath(item.name))
            : []}
          preferredTarget={fileDialog.kind === 'compare' && selectedFileNames.length === 2
            ? getRemotePath(selectedFileNames.find((name) => name !== fileDialog.item.name) ?? fileDialog.item.name)
            : undefined}
          onClose={() => setFileDialog(null)}
          onPermissionsChanged={() => {
            invalidateSftpDirectoryCache(activeConnectionId);
            if (!listingDirectoryRef.current) void fetchDirectory(currentPathRef.current, { force: true });
          }}
        />
      )}

      {confirmDelete && (
        <div className="modal-backdrop" onClick={() => setConfirmDelete(null)}>
          <div className="session-modal" style={{ width: 'min(420px, calc(100vw - 48px))', padding: '24px' }} onClick={(e) => e.stopPropagation()}>
            <h2 style={{ margin: '0 0 12px', fontSize: '18px', color: 'var(--danger)' }}>Confirm Delete</h2>
            <p style={{ color: 'var(--on-surface-variant)', margin: '0 0 20px', lineHeight: '1.5' }}>
              {confirmDelete.type === 'directory'
                ? `Delete the empty folder "${confirmDelete.name}"?`
                : `Delete file "${confirmDelete.name}"?`}
            </p>
            <p className="sftp-dialog-location"><code>{getRemotePath(confirmDelete.name)}</code></p>
            {selectedItems.size > 1 && (
              <p style={{ color: 'var(--warning)', fontSize: '12px', margin: '0 0 16px' }}>
                {selectedItems.size} items selected for deletion.
              </p>
            )}
            <p style={{ color: 'var(--warning)', fontSize: '12px', margin: '0 0 20px' }}>This action cannot be undone.</p>
            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '12px' }}>
              <button className="secondary-button" onClick={() => setConfirmDelete(null)}>Cancel</button>
              <button className="danger-button" onClick={handleDelete}>Delete</button>
            </div>
          </div>
        </div>
      )}

      {renameDialog.visible && (
        <div className="modal-backdrop" onClick={() => setRenameDialog((s) => ({ ...s, visible: false }))}>
          <div className="session-modal" style={{ width: 'min(420px, calc(100vw - 48px))', padding: '24px' }} onClick={(e) => e.stopPropagation()}>
            <h2 style={{ margin: '0 0 16px', fontSize: '18px' }}>Rename</h2>
            <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
              <div className="field">
                <span>New name</span>
                <input
                  type="text"
                  value={renameDialog.newName}
                  onChange={(e) => setRenameDialog((s) => ({ ...s, newName: e.target.value }))}
                  onKeyDown={(e) => { if (e.key === 'Enter') void handleRename(); }}
                  autoFocus
                  style={{ minHeight: '42px', border: '1px solid var(--border-subtle)', borderRadius: '4px', background: 'var(--surface-container-low)', color: 'var(--on-surface)', padding: '0 12px', fontSize: '14px', width: '100%' }}
                />
              </div>
              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '12px' }}>
                <button className="secondary-button" onClick={() => setRenameDialog((s) => ({ ...s, visible: false }))}>Cancel</button>
                <button className="primary-button" onClick={() => void handleRename()}>Rename</button>
              </div>
            </div>
          </div>
        </div>
      )}

      {openWithDialog && (
        <div
          className="modal-backdrop"
          onClick={() => {
            if (!openWithLoading) {
              setOpenWithDialog(null);
              setOpenWithError(null);
            }
          }}
        >
          <div className="session-modal" style={{ width: 'min(420px, calc(100vw - 48px))', padding: '24px' }} onClick={(e) => e.stopPropagation()}>
            <h2 style={{ margin: '0 0 16px', fontSize: '18px' }}>Open With</h2>
            <p style={{ color: 'var(--on-surface-variant)', margin: '0 0 16px', fontSize: '13px' }}>
              <strong>{openWithDialog.item.name}</strong>
              <br />
              <span style={{ fontFamily: 'JetBrains Mono, monospace', fontSize: '11px', color: 'var(--outline)' }}>
                {openWithDialog.remotePath}
              </span>
            </p>
            {openWithError && (
              <div className="form-error" style={{ marginBottom: '12px', marginTop: 0 }}>
                {openWithError}
              </div>
            )}
            <div style={{ display: 'flex', flexDirection: 'column', gap: '8px', marginBottom: '20px' }}>
              {(() => {
                const apps = openWithDialog ? getSuggestedApps(openWithDialog.item.name) : [];
                return apps.map((app) => (
                  <button
                    key={app.value}
                    className="secondary-button"
                    style={{ justifyContent: 'flex-start', textAlign: 'left' }}
                    onClick={() => void openRemoteFile(openWithDialog.item, openWithDialog.remotePath, app.value)}
                    disabled={openWithLoading}
                  >
                    {openWithLoading ? 'Opening...' : app.label}
                  </button>
                ));
              })()}
            </div>
            <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
              <button
                className="secondary-button"
                disabled={openWithLoading}
                onClick={() => {
                  setOpenWithDialog(null);
                  setOpenWithError(null);
                }}
              >
                Cancel
              </button>
            </div>
          </div>
        </div>
      )}
    </section>
  );
}

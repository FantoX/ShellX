
export type EnvironmentName = 'dev' | 'staging' | 'prod' | 'custom';
export type ConnectionType = 'ssh' | 'telnet' | 'raw' | 'serial' | 'rdp' | 'vnc';
export type SSHAuthType = 'password' | 'privateKey';
export type ConnectionStatus =
  | 'idle'
  | 'connecting'
  | 'connected'
  | 'disconnected'
  | 'reconnecting'
  | 'error';

/** A port whose connections travel through an SSH session. */
export interface SshTunnel {
  id: string;
  /** Listens here, on the server, or here as a SOCKS proxy. */
  kind: 'local' | 'remote' | 'dynamic';
  listenHost: string;
  listenPort: number;
  targetHost?: string;
  targetPort?: number;
  autoStart: boolean;
}

export interface TunnelStatus extends SshTunnel {
  status: 'running' | 'error';
  connections: number;
  totalConnections: number;
  sentBytes: number;
  receivedBytes: number;
  message: string | null;
}

export interface SerialSettings {
  baudRate: number;
  dataBits: 5 | 6 | 7 | 8;
  stopBits: 1 | 2;
  parity: 'none' | 'even' | 'odd';
  flowControl: 'none' | 'rtscts' | 'xonxoff';
}

export interface DesktopSettings {
  /** `fit` follows the size of the tab. */
  size: 'fit' | '1024x768' | '1280x720' | '1366x768' | '1600x900' | '1920x1080' | '2560x1440' | '3840x2160';
  clipboard: boolean;
}

/** In real pixels, with the scale of the display in percent. */
export interface DesktopSize {
  width: number;
  height: number;
  scale: number;
}

/** One picture for a remote desktop tab: a description, then the pixels. Empty if nothing changed. */
export type DesktopFrame = ArrayBuffer;

export type DesktopInput =
  | { type: 'move'; x: number; y: number }
  | { type: 'button'; button: number; down: boolean }
  | { type: 'wheel'; vertical: boolean; amount: number }
  | { type: 'key'; code: string; key: string; down: boolean }
  | { type: 'locks'; scroll: boolean; num: boolean; caps: boolean }
  | ({ type: 'resize' } & DesktopSize)
  | { type: 'release' }
  | { type: 'clipboard' };

export interface SessionProfile {
  id: string;
  name: string;
  connectionType: ConnectionType;
  /** The name of the port for a serial connection. */
  host: string;
  port: number;
  username: string;
  authType: SSHAuthType;
  groupName: string;
  environment: EnvironmentName;
  keepAliveEnabled: boolean;
  keepAliveIntervalSeconds: number;
  loggingEnabled: boolean;
  favorite?: boolean;
  hasStoredCredentials?: boolean;
  networkRoute?: NetworkRouteInfo;
  /** SSH only. */
  x11Forwarding?: boolean;
  /** SSH only. */
  tunnels?: SshTunnel[];
  serial?: SerialSettings;
  /** RDP and VNC only. */
  desktop?: DesktopSettings;
}

export interface ConnectRequest extends SessionProfile {
  connectionId?: string;
  password?: string;
  privateKeyPath?: string;
  passphrase?: string;
  cols?: number;
  rows?: number;
  readyTimeoutMs?: number;
  desktopSize?: DesktopSize;
}

export interface SessionCredentials {
  password?: string;
  privateKeyPath?: string;
  passphrase?: string;
}

export type NetworkRouteKind = 'lan' | 'default';
export type NetworkAddressFamily = 'IPv4' | 'IPv6';

export interface NetworkRouteInfo {
  kind: NetworkRouteKind;
  host: string;
  remoteAddress: string;
  remotePort: number;
  localAddress: string;
  localPort?: number;
  interfaceName?: string;
  interfaceFamily?: NetworkAddressFamily;
  interfaceCidr?: string;
  interfacePrefixLength?: number;
  interfaceMac?: string;
  detectedAt: string;
}

export interface SaveSessionRequest {
  profile: SessionProfile;
  credentials?: SessionCredentials;
}

export interface VaultSecurityStatus {
  configured: boolean;
  /** Without one, only the user account of the computer protects the vault. */
  hasPassword: boolean;
  unlocked: boolean;
  askForPasswordOnOpen: boolean;
  autoUnlockAvailable: boolean;
  canUseAutoUnlock: boolean;
  hasLegacyData: boolean;
}

export interface MasterVaultSetupRequest {
  password: string | null;
  askForPasswordOnOpen: boolean;
}

export interface ImportedSession {
  /** Without a keepalive value of its own, the settings of ShellX decide. */
  profile: Omit<SessionProfile, 'id' | 'keepAliveEnabled'> & { keepAliveEnabled: boolean | null };
  credentials: SessionCredentials;
  known: boolean;
  note: string;
}

export interface ImportSource {
  app: 'MobaXterm' | 'PuTTY';
  place: string;
  sessions: ImportedSession[];
  skipped: Array<{ name: string; reason: string }>;
}

export interface ConnectResult {
  connectionId: string;
  latencyMs?: number;
}

export interface TerminalDataEvent {
  connectionId: string;
  data: string;
}

export interface TerminalStatusEvent {
  connectionId: string;
  status: ConnectionStatus;
  message?: string;
}

export interface TerminalErrorEvent {
  connectionId?: string;
  message: string;
}

export interface TerminalResizeRequest {
  connectionId: string;
  cols: number;
  rows: number;
}

export interface LocalTerminalProfile {
  id: string;
  label: string;
  kind: 'shell' | 'git' | 'windows' | 'wsl' | 'admin';
  bundled?: boolean;
}

export interface SSHResourceMetrics {
  connectionId: string;
  hostname?: string;
  uptimeSeconds?: number;
  loadAvg?: [number, number, number];
  cpuCount?: number;
  cpuPercent: number;
  memoryPercent: number;
  memoryUsedMb: number;
  memoryTotalMb: number;
  swapPercent?: number;
  swapUsedMb?: number;
  swapTotalMb?: number;
  diskRootUsedMb?: number;
  diskRootTotalMb?: number;
  diskRootPercent?: number;
  processCount?: number;
  loggedInUsers?: number;
  networkRxBytes?: number;
  networkTxBytes?: number;
  networkInterfaceCount?: number;
  sampledAt: string;
}

export type SSHProcessSortKey = 'cpu' | 'memory';
export type SSHProcessSignal = 'TERM' | 'KILL';

export interface SSHProcessListRequest {
  connectionId: string;
  limit?: number;
  sortBy?: SSHProcessSortKey;
}

export interface SSHProcessInfo {
  pid: number;
  ppid?: number;
  user: string;
  state: string;
  cpuPercent: number;
  memoryPercent: number;
  rssKb?: number;
  vszKb?: number;
  elapsed: string;
  commandName: string;
  command: string;
}

export interface SSHProcessList {
  connectionId: string;
  sampledAt: string;
  sortBy: SSHProcessSortKey;
  processes: SSHProcessInfo[];
}

export interface SSHProcessKillRequest {
  connectionId: string;
  pid: number;
  signal: SSHProcessSignal;
}

export interface SSHProcessKillResult {
  connectionId: string;
  pid: number;
  signal: SSHProcessSignal;
  message: string;
}

export interface SFTPItem {
  name: string;
  type: 'file' | 'directory' | 'symlink';
  size: number;
  modifyTime: number;
  accessTime?: number;
  createdTime?: number;
  permissions: string;
  mode: number;
  owner: string;
  group: string;
  longname?: string;
}

export type FileAccessMethod = 'sftp' | 'ssh-shell';

export interface SFTPDirectoryResult {
  path: string;
  items: SFTPItem[];
  accessMethod: FileAccessMethod;
}

export interface SFTPFileComparison {
  sourceText: string;
  targetText: string;
  targetName: string;
}

export interface SFTPProgressEvent {
  connectionId: string;
  id: string;
  filename: string;
  transferredBytes: number;
  totalBytes: number;
  type: 'upload' | 'download' | 'relay';
  status: 'progress' | 'paused' | 'completed' | 'error';
  relayMode?: 'direct' | 'relay';
  relayPhase?: 'queued' | 'probing' | 'authorizing' | 'transferring' | 'finalizing' | 'fallback' | 'completed';
  routeMessage?: string;
  fallbackReason?: string;
  sourceConnectionId?: string;
  destinationConnectionId?: string;
  sourcePath?: string;
  destinationPath?: string;
  destinationDirectory?: string;
  sourceLabel?: string;
  destinationLabel?: string;
  filesTransferred?: number;
  totalFiles?: number;
  overallTransferredBytes?: number;
  overallTotalBytes?: number;
  bytesPerSecond?: number;
  error?: string;
}

export type SFTPRelayConflictPolicy = 'ask' | 'overwrite' | 'skip' | 'rename';

export interface SFTPRelayTransferRequest {
  transferId: string;
  sourceConnectionId: string;
  destinationConnectionId: string;
  sourcePath: string;
  destinationDirectory: string;
  sourceName: string;
  itemType: 'file' | 'directory' | 'symlink';
  conflictPolicy: SFTPRelayConflictPolicy;
  preserveTimestamps: boolean;
  preservePermissions: boolean;
  preferDirect?: boolean;
  bufferSizeBytes?: number;
  sourceLabel?: string;
  destinationLabel?: string;
}

export type BulkJobStatus = 'queued' | 'running' | 'completed' | 'error' | 'cancelled';

export interface BulkExecutionTarget {
  connectionId: string;
  tabId: string;
  sessionId: string;
  sessionName: string;
  host: string;
  username: string;
  environment: EnvironmentName;
}

export interface BulkExecuteRequest {
  command: string;
  targets: BulkExecutionTarget[];
  timeoutSeconds: number;
  concurrency: number;
  stopOnError: boolean;
}

export interface BulkJob {
  id: string;
  batchId: string;
  target: BulkExecutionTarget;
  command: string;
  status: BulkJobStatus;
  stdout: string;
  stderr: string;
  exitCode?: number;
  signal?: string;
  error?: string;
  queuedAt: number;
  startedAt?: number;
  endedAt?: number;
  durationMs?: number;
}

export type SecurityScanMode = 'quick' | 'standard' | 'deep';
export type SecurityScanStatus = 'ready' | 'partial' | 'error';
export type SecurityPortProtocol = 'tcp' | 'udp';
export type SecurityExposureScope = 'loopback' | 'private' | 'public' | 'all-interfaces' | 'unknown';
export type SecuritySeverity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type SecurityFindingCategory =
  | 'exposure'
  | 'service'
  | 'ssh'
  | 'firewall'
  | 'hardening'
  | 'packages'
  | 'tls'
  | 'os'
  | 'identity';

export interface SecurityScanRequest {
  connectionIds: string[];
  mode?: SecurityScanMode;
  includeUdp?: boolean;
}

export interface SecurityOpenPort {
  id: string;
  protocol: SecurityPortProtocol;
  address: string;
  port: number;
  service: string;
  process?: string;
  pid?: number;
  source?: 'listener' | 'active';
  exposure: SecurityExposureScope;
  risk: SecuritySeverity;
}

export interface SecurityPackageUpdate {
  manager: string;
  name: string;
  currentVersion?: string;
  candidateVersion?: string;
  security: boolean;
}

export interface SecurityFirewallSignal {
  name: string;
  state: 'enabled' | 'disabled' | 'partial' | 'unknown';
  detail: string;
}

export interface SecurityTlsSignal {
  port: number;
  subject?: string;
  issuer?: string;
  notBefore?: string;
  notAfter?: string;
  valid: boolean; // Certificate metadata was read, without a certificate trust check.
  warning?: string;
}

export interface SecurityConfigFact {
  key: string;
  value: string;
  source?: string;
}

export type SecurityCheck = 'identity' | 'listeners' | 'active-scan' | 'ssh' | 'packages' | 'firewall' | 'tls' | 'hardening';

export interface SecurityCheckCoverage {
  check: SecurityCheck;
  status: 'collected' | 'partial' | 'skipped' | 'unavailable';
  source?: string;
}

export interface SecurityFinding {
  id: string;
  severity: SecuritySeverity;
  category: SecurityFindingCategory;
  title: string;
  evidence: string;
  recommendation: string;
  portId?: string;
}

export interface SecurityScanTargetSummary {
  openPorts: number;
  exposedPorts: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
}

export interface SecurityScanTarget {
  id: string;
  connectionId: string;
  sessionId: string;
  sessionName: string;
  host: string;
  hostname: string;
  username: string;
  environment: EnvironmentName;
  status: SecurityScanStatus;
  osName?: string;
  kernel?: string;
  architecture?: string;
  scannedAt: string;
  durationMs: number;
  ports: SecurityOpenPort[];
  findings: SecurityFinding[];
  packageUpdates: SecurityPackageUpdate[];
  firewall: SecurityFirewallSignal[];
  tls: SecurityTlsSignal[];
  sshConfig?: SecurityConfigFact[];
  hardening?: SecurityConfigFact[];
  coverage?: SecurityCheckCoverage[];
  warnings: string[];
  summary: SecurityScanTargetSummary;
}

export interface SecurityScanSummary extends SecurityScanTargetSummary {
  targets: number;
  scannedTargets: number;
  packageUpdates: number;
  securityUpdates: number;
  warnings: number;
}

export interface SecurityScanSnapshot {
  id: string;
  scannedAt: string;
  durationMs: number;
  mode: SecurityScanMode;
  includeUdp?: boolean;
  targets: SecurityScanTarget[];
  summary: SecurityScanSummary;
  warnings: string[];
}

export type AIProvider = 'openai' | 'anthropic' | 'gemini' | 'ollama';

export interface AIProviderProfile {
  id: string;
  name: string;
  provider: AIProvider;
  baseUrl: string;
  model: string;
  contextLineCount: number;
  temperature: number;
  maxTokens: number;
  historyTokenLimit: number;
  stream: boolean;
  agenticMode: boolean;
  systemPromptPrefix?: string;
  customHeadersJson?: string;
  customBodyJson?: string;
  responseTextPath?: string;
  hasApiKey?: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface AISaveProfileRequest {
  profile: AIProviderProfile;
  apiKey?: string;
}

export interface AIModelInfo {
  id: string;
  name?: string;
}

export interface AITerminalContext {
  tabTitle?: string;
  sessionName?: string;
  host?: string;
  username?: string;
  connectionId?: string;
  status?: ConnectionStatus;
  lines: string[];
  maxLines: number;
}

export interface AIChatMessage {
  role: 'user' | 'assistant';
  content: string;
}

export interface AIChatRequest {
  requestId: string;
  profileId: string;
  messages: AIChatMessage[];
  terminalContext: AITerminalContext;
}

export interface AIChatResponse {
  requestId: string;
  provider: AIProvider;
  model: string;
  content: string;
}

export interface AIStreamEvent {
  requestId: string;
  delta?: string;
  done?: boolean;
  error?: string;
}

export interface UpdateCheck {
  current: string;
  /** The newer version, if there is one for this system. */
  version: string | null;
  /** Whether ShellX can install it, or only show where to download it. */
  installs: boolean;
  /** Whether it is downloaded already. */
  ready: boolean;
}

export interface ShellXApi {
  appInfo: {
    get: () => Promise<AppRuntimeInfo>;
  };
  update: {
    check: () => Promise<UpdateCheck>;
    download: () => Promise<void>;
    /** Ends ShellX. The setup program opens it again. */
    install: () => Promise<void>;
    onProgress: (callback: (percent: number) => void) => () => void;
  };
  dialog: {
    selectPrivateKey: () => Promise<string | null>;
    showOpenDialog: (options: any) => Promise<string[] | undefined>;
    showSaveDialog: (options: any) => Promise<string | undefined>;
    /** Use this instead of window.confirm, which does not wait for an answer in Tauri. */
    confirm: (question: string) => Promise<boolean>;
  };
  session: {
    list: () => Promise<SessionProfile[]>;
    save: (request: SaveSessionRequest) => Promise<SessionProfile[]>;
    remove: (sessionId: string) => Promise<SessionProfile[]>;
    connect: (request: ConnectRequest) => Promise<ConnectResult>;
    disconnect: (connectionId: string) => Promise<void>;
    reconnect: (connectionId: string) => Promise<ConnectResult>;
    metrics: (connectionId: string) => Promise<SSHResourceMetrics>;
    processes: (request: SSHProcessListRequest) => Promise<SSHProcessList>;
    killProcess: (request: SSHProcessKillRequest) => Promise<SSHProcessKillResult>;
    setKeepalive: (connectionId: string, enabled: boolean, intervalSeconds: number) => Promise<void>;
    /** Reads the connections of MobaXterm and PuTTY. `null` if the person chose no file. */
    importPreview: (from: 'computer' | 'file') => Promise<ImportSource[] | null>;
    import: (sessions: SaveSessionRequest[]) => Promise<SessionProfile[]>;
  };
  security: {
    status: () => Promise<VaultSecurityStatus>;
    setup: (request: MasterVaultSetupRequest) => Promise<VaultSecurityStatus>;
    setPassword: (request: MasterVaultSetupRequest) => Promise<VaultSecurityStatus>;
    unlock: (password: string) => Promise<VaultSecurityStatus>;
    lock: () => Promise<VaultSecurityStatus>;
    setAskForPasswordOnOpen: (askForPasswordOnOpen: boolean) => Promise<VaultSecurityStatus>;
    resetAppData: () => Promise<VaultSecurityStatus>;
  };
  terminal: {
    listLocalProfiles: () => Promise<LocalTerminalProfile[]>;
    startLocal: (request: TerminalResizeRequest & { profileId: string }) => Promise<void>;
    stopLocal: (connectionId: string) => Promise<void>;
    sendInput: (connectionId: string, data: string) => void;
    resize: (request: TerminalResizeRequest) => void;
    onData: (callback: (event: TerminalDataEvent) => void) => () => void;
    onStatus: (callback: (event: TerminalStatusEvent) => void) => () => void;
    onError: (callback: (event: TerminalErrorEvent) => void) => () => void;
  };
  serial: {
    listPorts: () => Promise<string[]>;
  };
  tunnel: {
    /** Each call returns the tunnels of the session that were started. */
    list: (connectionId: string) => Promise<TunnelStatus[]>;
    start: (connectionId: string, tunnel: SshTunnel) => Promise<TunnelStatus[]>;
    stop: (connectionId: string, tunnelId: string) => Promise<TunnelStatus[]>;
  };
  screen: {
    /** Waits for the next change. A new viewer gets the whole picture first. */
    frame: (connectionId: string, viewer: string) => Promise<DesktopFrame>;
    input: (connectionId: string, events: DesktopInput[]) => void;
  };
  clipboard: {
    readText: () => Promise<string>;
    writeText: (text: string) => Promise<void>;
  };
  windowControls: {
    minimize: () => Promise<void>;
    toggleMaximize: () => Promise<boolean>;
    close: () => Promise<void>;
    showExitMenu: () => Promise<void>;
    isMaximized: () => Promise<boolean>;
    onMaximizedChange: (callback: (isMaximized: boolean) => void) => () => void;
  };
  sftp: {
    list: (connectionId: string, path: string) => Promise<SFTPDirectoryResult>;
    entryType: (connectionId: string, path: string) => Promise<'file' | 'directory' | 'other'>;
    compareFile: (connectionId: string, path: string, targetPath?: string) => Promise<SFTPFileComparison | null>;
    changePermissions: (connectionId: string, path: string, mode: number) => Promise<void>;
    mkdir: (connectionId: string, path: string) => Promise<void>;
    createFile: (connectionId: string, path: string) => Promise<void>;
    rename: (connectionId: string, oldPath: string, newPath: string) => Promise<void>;
    delete: (connectionId: string, path: string, isDirectory: boolean) => Promise<void>;
    upload: (connectionId: string, localPath: string, remotePath: string, transferId: string) => Promise<void>;
    download: (connectionId: string, remotePath: string, localPath: string, transferId: string) => Promise<void>;
    pauseTransfer: (transferId: string) => Promise<boolean>;
    resumeTransfer: (transferId: string) => Promise<boolean>;
    watchOpenFile: (connectionId: string, localPath: string, remotePath: string, filename: string) => Promise<string>;
    unwatchOpenFile: (watchId: string) => Promise<void>;
    relay: (request: SFTPRelayTransferRequest) => Promise<'conflict' | void>;
    cancelTransfer: (transferId: string) => Promise<boolean>;
    cancelRelay: (transferId: string) => Promise<void>;
    onProgress: (callback: (event: SFTPProgressEvent) => void) => () => void;
  };
  shell: {
    openPath: (filePath: string) => Promise<{ success: boolean; error?: string }>;
    openExternal: (appPath: string, filePath: string) => Promise<{ success: boolean; error?: string }>;
    openUrl: (url: string) => Promise<{ success: boolean; error?: string }>;
    openTrustedExternalUrl: (url: string) => Promise<{ success: boolean; error?: string }>;
    prepareOpenTempPath: (filename: string) => Promise<string>;
    writeTextFile: (filePath: string, contents: string) => Promise<{ success: boolean; error?: string }>;
    cleanupTemp: () => Promise<{ cleaned: number }>;
  };
  bulk: {
    execute: (request: BulkExecuteRequest) => Promise<BulkJob[]>;
    list: () => Promise<BulkJob[]>;
    cancel: (jobId: string) => Promise<boolean>;
    onJobUpdate: (callback: (job: BulkJob) => void) => () => void;
  };
  scanner: {
    scan: (request: SecurityScanRequest) => Promise<SecurityScanSnapshot>;
  };
  ai: {
    listProfiles: () => Promise<AIProviderProfile[]>;
    saveProfile: (request: AISaveProfileRequest) => Promise<AIProviderProfile[]>;
    removeProfile: (profileId: string) => Promise<AIProviderProfile[]>;
    listModels: (profileId: string, apiKey?: string) => Promise<AIModelInfo[]>;
    chat: (request: AIChatRequest) => Promise<AIChatResponse>;
    onStream: (callback: (event: AIStreamEvent) => void) => () => void;
  };
}

export interface AppRuntimeInfo {
  appName: string;
  appVersion: string;
  buildVersion: string;
  tauriVersion: string;
  webviewVersion: string;
  platform: string;
  arch: string;
  mode: 'Development' | 'Packaged';
}

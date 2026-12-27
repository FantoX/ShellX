import { frame, request, send, subscribe } from './bridge';
import { IPC_CHANNELS } from './channels';
import type {
  ConnectRequest,
  ShellXApi,
  TerminalDataEvent,
  TerminalErrorEvent,
  TerminalResizeRequest,
  TerminalStatusEvent,
  SSHResourceMetrics,
  SSHProcessList,
  SSHProcessKillResult,
  SFTPFileComparison,
  SFTPProgressEvent,
  SFTPRelayTransferRequest,
  BulkExecuteRequest,
  BulkJob,
  SecurityScanRequest,
  SecurityScanSnapshot,
  AIChatRequest,
  AIStreamEvent,
  MasterVaultSetupRequest,
  VaultSecurityStatus,
  AppRuntimeInfo
} from './types';

const api: ShellXApi = {
  appInfo: {
    get: () => request<AppRuntimeInfo>(IPC_CHANNELS.app.info)
  },
  update: {
    check: () => request(IPC_CHANNELS.update.check),
    download: () => request(IPC_CHANNELS.update.download),
    install: () => request(IPC_CHANNELS.update.install),
    onProgress: (callback) => subscribe(IPC_CHANNELS.update.progress, callback)
  },
  dialog: {
    selectPrivateKey: () => request(IPC_CHANNELS.dialog.selectPrivateKey),
    showOpenDialog: (options: any) => request(IPC_CHANNELS.dialog.showOpenDialog, options),
    showSaveDialog: (options: any) => request(IPC_CHANNELS.dialog.showSaveDialog, options),
    confirm: (question: string) => request(IPC_CHANNELS.dialog.confirm, question)
  },
  session: {
    list: () => request(IPC_CHANNELS.session.list),
    save: (payload) => request(IPC_CHANNELS.session.save, payload),
    remove: (sessionId) => request(IPC_CHANNELS.session.remove, sessionId),
    connect: (payload: ConnectRequest) => request(IPC_CHANNELS.session.connect, payload),
    disconnect: (connectionId: string) => request(IPC_CHANNELS.session.disconnect, connectionId),
    reconnect: (connectionId: string) => request(IPC_CHANNELS.session.reconnect, connectionId),
    metrics: (connectionId: string) => request<SSHResourceMetrics>(IPC_CHANNELS.session.metrics, connectionId),
    processes: (payload) => request<SSHProcessList>(IPC_CHANNELS.session.processes, payload),
    killProcess: (payload) => request<SSHProcessKillResult>(IPC_CHANNELS.session.killProcess, payload),
    setKeepalive: (connectionId: string, enabled: boolean, intervalSeconds: number) =>
      request<void>(IPC_CHANNELS.session.keepalive, { connectionId, enabled, intervalSeconds }),
    importPreview: (from) => request(IPC_CHANNELS.session.importPreview, from),
    import: (sessions) => request(IPC_CHANNELS.session.import, sessions)
  },
  security: {
    status: () => request(IPC_CHANNELS.security.status),
    setup: (payload: MasterVaultSetupRequest) => request<VaultSecurityStatus>(IPC_CHANNELS.security.setup, payload),
    setPassword: (payload) => request(IPC_CHANNELS.security.setPassword, payload),
    unlock: (password: string) => request<VaultSecurityStatus>(IPC_CHANNELS.security.unlock, password),
    lock: () => request(IPC_CHANNELS.security.lock),
    setAskForPasswordOnOpen: (askForPasswordOnOpen: boolean) =>
      request<VaultSecurityStatus>(IPC_CHANNELS.security.setAskForPasswordOnOpen, askForPasswordOnOpen),
    resetAppData: () => request<VaultSecurityStatus>(IPC_CHANNELS.security.resetAppData)
  },
  terminal: {
    listLocalProfiles: () => request(IPC_CHANNELS.terminal.listLocalProfiles),
    startLocal: (payload) => request<void>(IPC_CHANNELS.terminal.startLocal, payload),
    stopLocal: (connectionId) => request<void>(IPC_CHANNELS.terminal.stopLocal, connectionId),
    sendInput: (connectionId: string, data: string) => {
      send(IPC_CHANNELS.terminal.input, { connectionId, data });
    },
    resize: (payload: TerminalResizeRequest) => {
      send(IPC_CHANNELS.terminal.resize, payload);
    },
    onData: (callback: (event: TerminalDataEvent) => void) =>
      subscribe<TerminalDataEvent>(IPC_CHANNELS.terminal.data, callback),
    onStatus: (callback: (event: TerminalStatusEvent) => void) =>
      subscribe<TerminalStatusEvent>(IPC_CHANNELS.terminal.status, callback),
    onError: (callback: (event: TerminalErrorEvent) => void) =>
      subscribe<TerminalErrorEvent>(IPC_CHANNELS.terminal.error, callback)
  },
  serial: {
    listPorts: () => request(IPC_CHANNELS.serial.listPorts)
  },
  tunnel: {
    list: (connectionId) => request(IPC_CHANNELS.tunnel.list, { connectionId }),
    start: (connectionId, tunnel) => request(IPC_CHANNELS.tunnel.start, { connectionId, tunnel }),
    stop: (connectionId, tunnelId) => request(IPC_CHANNELS.tunnel.stop, { connectionId, tunnelId })
  },
  screen: {
    frame,
    input: (connectionId, events) => send(IPC_CHANNELS.screen.input, { connectionId, events })
  },
  clipboard: {
    readText: () => request<string>(IPC_CHANNELS.clipboard.readText),
    writeText: (text: string) => request<void>(IPC_CHANNELS.clipboard.writeText, text)
  },
  windowControls: {
    minimize: () => request<void>(IPC_CHANNELS.window.minimize),
    toggleMaximize: () => request<boolean>(IPC_CHANNELS.window.toggleMaximize),
    close: () => request<void>(IPC_CHANNELS.window.close),
    showExitMenu: () => request<void>(IPC_CHANNELS.window.showExitMenu),
    isMaximized: () => request<boolean>(IPC_CHANNELS.window.isMaximized),
    onMaximizedChange: (callback: (isMaximized: boolean) => void) =>
      subscribe<boolean>(IPC_CHANNELS.window.maximizedChanged, callback)
  },
  sftp: {
    entryType: (connectionId: string, path: string) =>
      request<'file' | 'directory' | 'other'>(IPC_CHANNELS.sftp.entryType, { connectionId, path }),
    compareFile: (connectionId: string, path: string, targetPath?: string) =>
      request<SFTPFileComparison | null>(IPC_CHANNELS.sftp.compareFile, { connectionId, path, targetPath }),
    changePermissions: (connectionId: string, path: string, mode: number) =>
      request<void>(IPC_CHANNELS.sftp.changePermissions, { connectionId, path, mode }),
    list: (connectionId: string, path: string) =>
      request(IPC_CHANNELS.sftp.list, { connectionId, path }),
    mkdir: (connectionId: string, path: string) =>
      request(IPC_CHANNELS.sftp.mkdir, { connectionId, path }),
    createFile: (connectionId: string, path: string) =>
      request(IPC_CHANNELS.sftp.createFile, { connectionId, path }),
    rename: (connectionId: string, oldPath: string, newPath: string) =>
      request(IPC_CHANNELS.sftp.rename, { connectionId, oldPath, newPath }),
    delete: (connectionId: string, path: string, isDirectory: boolean) =>
      request(IPC_CHANNELS.sftp.delete, { connectionId, path, isDirectory }),
    upload: (connectionId: string, localPath: string, remotePath: string, transferId: string) =>
      request(IPC_CHANNELS.sftp.upload, { connectionId, localPath, remotePath, transferId }),
    download: (connectionId: string, remotePath: string, localPath: string, transferId: string) =>
      request(IPC_CHANNELS.sftp.download, { connectionId, remotePath, localPath, transferId }),
    pauseTransfer: (transferId: string) =>
      request<boolean>(IPC_CHANNELS.sftp.pauseTransfer, transferId),
    resumeTransfer: (transferId: string) =>
      request<boolean>(IPC_CHANNELS.sftp.resumeTransfer, transferId),
    watchOpenFile: (connectionId: string, localPath: string, remotePath: string, filename: string) =>
      request<string>(IPC_CHANNELS.sftp.watchOpenFile, { connectionId, localPath, remotePath, filename }),
    unwatchOpenFile: (watchId: string) =>
      request<void>(IPC_CHANNELS.sftp.unwatchOpenFile, watchId),
    relay: (payload: SFTPRelayTransferRequest) =>
      request<'conflict' | void>(IPC_CHANNELS.sftp.relay, payload),
    cancelTransfer: (transferId: string) =>
      request<boolean>(IPC_CHANNELS.sftp.cancelTransfer, transferId),
    cancelRelay: (transferId: string) =>
      request(IPC_CHANNELS.sftp.cancelRelay, transferId),
    onProgress: (callback: (event: SFTPProgressEvent) => void) => subscribe<SFTPProgressEvent>(IPC_CHANNELS.sftp.progress, callback)
  },
  shell: {
    openPath: (filePath: string) => request(IPC_CHANNELS.shell.openPath, filePath),
    openExternal: (appPath: string, filePath: string) => request(IPC_CHANNELS.shell.openExternal, { appPath, filePath }),
    openUrl: (url: string) => request(IPC_CHANNELS.shell.openUrl, url),
    openTrustedExternalUrl: (url: string) => request(IPC_CHANNELS.shell.openTrustedExternalUrl, url),
    prepareOpenTempPath: (filename: string) =>
      request<string>(IPC_CHANNELS.shell.prepareOpenTempPath, filename),
    writeTextFile: (filePath: string, contents: string) =>
      request(IPC_CHANNELS.shell.writeTextFile, { filePath, contents }),
    cleanupTemp: () => request(IPC_CHANNELS.shell.cleanupTemp)
  },
  bulk: {
    execute: (payload: BulkExecuteRequest) =>
      request<BulkJob[]>(IPC_CHANNELS.bulk.execute, payload),
    list: () => request<BulkJob[]>(IPC_CHANNELS.bulk.list),
    cancel: (jobId: string) => request<boolean>(IPC_CHANNELS.bulk.cancel, jobId),
    onJobUpdate: (callback: (job: BulkJob) => void) => subscribe<BulkJob>(IPC_CHANNELS.bulk.jobUpdate, callback)
  },
  scanner: {
    scan: (payload: SecurityScanRequest) =>
      request<SecurityScanSnapshot>(IPC_CHANNELS.scanner.scan, payload)
  },
  ai: {
    listProfiles: () => request(IPC_CHANNELS.ai.profilesList),
    saveProfile: (payload) => request(IPC_CHANNELS.ai.profileSave, payload),
    removeProfile: (profileId: string) => request(IPC_CHANNELS.ai.profileRemove, profileId),
    listModels: (profileId: string, apiKey?: string) =>
      request(IPC_CHANNELS.ai.modelsList, { profileId, apiKey }),
    chat: (payload: AIChatRequest) => request(IPC_CHANNELS.ai.chat, payload),
    onStream: (callback: (event: AIStreamEvent) => void) => subscribe<AIStreamEvent>(IPC_CHANNELS.ai.stream, callback)
  }
};

Object.defineProperty(window, 'shellx', { value: Object.freeze(api) });

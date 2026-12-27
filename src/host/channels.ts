export const IPC_CHANNELS = {
  app: {
    info: 'app:info'
  },
  dialog: {
    selectPrivateKey: 'dialog:select-private-key',
    showOpenDialog: 'dialog:show-open-dialog',
    showSaveDialog: 'dialog:show-save-dialog',
    confirm: 'dialog:confirm'
  },
  session: {
    list: 'session:list',
    save: 'session:save',
    remove: 'session:remove',
    connect: 'session:connect',
    disconnect: 'session:disconnect',
    reconnect: 'session:reconnect',
    metrics: 'session:metrics',
    processes: 'session:processes',
    killProcess: 'session:kill-process',
    keepalive: 'session:keepalive',
    importPreview: 'session:import-preview',
    import: 'session:import'
  },
  security: {
    status: 'security:status',
    setup: 'security:setup',
    setPassword: 'security:set-password',
    unlock: 'security:unlock',
    lock: 'security:lock',
    setAskForPasswordOnOpen: 'security:set-ask-for-password-on-open',
    resetAppData: 'security:reset-app-data'
  },
  terminal: {
    listLocalProfiles: 'terminal:list-local-profiles',
    startLocal: 'terminal:start-local',
    stopLocal: 'terminal:stop-local',
    data: 'terminal:data',
    input: 'terminal:input',
    resize: 'terminal:resize',
    status: 'terminal:status',
    error: 'terminal:error'
  },
  serial: {
    listPorts: 'serial:list-ports'
  },
  tunnel: {
    list: 'tunnel:list',
    start: 'tunnel:start',
    stop: 'tunnel:stop'
  },
  screen: {
    input: 'screen:input'
  },
  clipboard: {
    readText: 'clipboard:read-text',
    writeText: 'clipboard:write-text'
  },
  window: {
    minimize: 'window:minimize',
    toggleMaximize: 'window:toggle-maximize',
    close: 'window:close',
    showExitMenu: 'window:show-exit-menu',
    isMaximized: 'window:is-maximized',
    maximizedChanged: 'window:maximized-changed'
  },
  sftp: {
    list: 'sftp:list',
    entryType: 'sftp:entry-type',
    compareFile: 'sftp:compare-file',
    changePermissions: 'sftp:change-permissions',
    mkdir: 'sftp:mkdir',
    createFile: 'sftp:create-file',
    rename: 'sftp:rename',
    delete: 'sftp:delete',
    upload: 'sftp:upload',
    download: 'sftp:download',
    pauseTransfer: 'sftp:pause-transfer',
    cancelTransfer: 'sftp:cancel-transfer',
    resumeTransfer: 'sftp:resume-transfer',
    watchOpenFile: 'sftp:watch-open-file',
    unwatchOpenFile: 'sftp:unwatch-open-file',
    relay: 'sftp:relay',
    cancelRelay: 'sftp:cancel-relay',
    progress: 'sftp:progress'
  },
  shell: {
    openPath: 'shell:open-path',
    openExternal: 'shell:open-external',
    openUrl: 'shell:open-url',
    openTrustedExternalUrl: 'shell:open-trusted-external-url',
    prepareOpenTempPath: 'shell:prepare-open-temp-path',
    writeTextFile: 'shell:write-text-file',
    cleanupTemp: 'shell:cleanup-temp'
  },
  update: {
    check: 'update:check',
    download: 'update:download',
    install: 'update:install',
    progress: 'update:progress'
  },
  bulk: {
    jobUpdate: 'bulk:job-update',
    list: 'bulk:list',
    cancel: 'bulk:cancel',
    execute: 'bulk:execute'
  },
  scanner: {
    scan: 'scanner:scan'
  },
  ai: {
    profilesList: 'ai:profiles-list',
    profileSave: 'ai:profile-save',
    profileRemove: 'ai:profile-remove',
    modelsList: 'ai:models-list',
    chat: 'ai:chat',
    stream: 'ai:stream'
  }
} as const;

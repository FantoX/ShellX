export interface ShellXSettings {
  sftpAutoOpen: boolean;
  sftpDefaultPath: 'home' | 'root' | 'last';
  sftpShowHidden: boolean;
  confirmDangerous: boolean;
  confirmProd: boolean;
  confirmDelete: boolean;
  confirmOverwrite: boolean;
  tempCleanupOnExit: boolean;
  keepaliveDefault: boolean;
  keepaliveIntervalSeconds: number;
  autoReconnectEnabled: boolean;
  autoReconnectIntervalSeconds: number;
  auditSessionsPerServer: number;
  auditSessionIdleMinutes: number;
  checkForUpdates: boolean;
}

export const DEFAULT_SETTINGS: ShellXSettings = {
  sftpAutoOpen: false,
  sftpDefaultPath: 'home',
  sftpShowHidden: false,
  confirmDangerous: true,
  confirmProd: true,
  confirmDelete: true,
  confirmOverwrite: true,
  tempCleanupOnExit: true,
  keepaliveDefault: true,
  keepaliveIntervalSeconds: 30,
  autoReconnectEnabled: true,
  autoReconnectIntervalSeconds: 10,
  auditSessionsPerServer: 20,
  auditSessionIdleMinutes: 30,
  checkForUpdates: true,
};

const SETTINGS_KEY = 'shellx.settings';

export function loadSettings(): ShellXSettings {
  try {
    const raw = localStorage.getItem(SETTINGS_KEY);
    if (!raw) return { ...DEFAULT_SETTINGS };
    const parsed = JSON.parse(raw) as Partial<ShellXSettings>;
    return normalizeSettings({ ...DEFAULT_SETTINGS, ...parsed });
  } catch {
    return { ...DEFAULT_SETTINGS };
  }
}

export function saveSettings(settings: ShellXSettings): void {
  localStorage.setItem(SETTINGS_KEY, JSON.stringify(normalizeSettings(settings)));
}

export function normalizeSettings(settings: ShellXSettings): ShellXSettings {
  return {
    sftpAutoOpen: normalizeBoolean(settings.sftpAutoOpen, DEFAULT_SETTINGS.sftpAutoOpen),
    sftpDefaultPath: normalizeSftpDefaultPath(settings.sftpDefaultPath),
    sftpShowHidden: normalizeBoolean(settings.sftpShowHidden, DEFAULT_SETTINGS.sftpShowHidden),
    confirmDangerous: normalizeBoolean(settings.confirmDangerous, DEFAULT_SETTINGS.confirmDangerous),
    confirmProd: normalizeBoolean(settings.confirmProd, DEFAULT_SETTINGS.confirmProd),
    confirmDelete: normalizeBoolean(settings.confirmDelete, DEFAULT_SETTINGS.confirmDelete),
    confirmOverwrite: normalizeBoolean(settings.confirmOverwrite, DEFAULT_SETTINGS.confirmOverwrite),
    tempCleanupOnExit: normalizeBoolean(settings.tempCleanupOnExit, DEFAULT_SETTINGS.tempCleanupOnExit),
    keepaliveDefault: normalizeBoolean(settings.keepaliveDefault, DEFAULT_SETTINGS.keepaliveDefault),
    keepaliveIntervalSeconds: clampSeconds(settings.keepaliveIntervalSeconds, 5, 3600, DEFAULT_SETTINGS.keepaliveIntervalSeconds),
    autoReconnectEnabled: normalizeBoolean(settings.autoReconnectEnabled, DEFAULT_SETTINGS.autoReconnectEnabled),
    autoReconnectIntervalSeconds: clampSeconds(
      settings.autoReconnectIntervalSeconds,
      1,
      3600,
      DEFAULT_SETTINGS.autoReconnectIntervalSeconds
    ),
    auditSessionsPerServer: clampSeconds(settings.auditSessionsPerServer, 1, 100, DEFAULT_SETTINGS.auditSessionsPerServer),
    auditSessionIdleMinutes: clampSeconds(settings.auditSessionIdleMinutes, 5, 240, DEFAULT_SETTINGS.auditSessionIdleMinutes),
    checkForUpdates: normalizeBoolean(settings.checkForUpdates, DEFAULT_SETTINGS.checkForUpdates)
  };
}

function normalizeBoolean(value: unknown, fallback: boolean): boolean {
  return typeof value === 'boolean' ? value : fallback;
}

function normalizeSftpDefaultPath(value: unknown): ShellXSettings['sftpDefaultPath'] {
  return value === 'home' || value === 'root' || value === 'last'
    ? value
    : DEFAULT_SETTINGS.sftpDefaultPath;
}

function clampSeconds(value: unknown, min: number, max: number, fallback: number): number {
  if (typeof value !== 'number' || !Number.isFinite(value)) {
    return fallback;
  }

  return Math.min(max, Math.max(min, Math.round(value)));
}

import {
  Check,
  Download,
  LockKeyhole,
  RotateCcw,
  RefreshCw,
  ShieldAlert,
  Zap,
} from "lucide-react";
import { useState } from "react";
import {
  DEFAULT_SETTINGS,
  type ShellXSettings,
} from "../settings/settings-store";
import type { VaultSecurityStatus } from "../host/types";

interface SettingsPanelProps {
  settings: ShellXSettings;
  onSettingsChange: (settings: ShellXSettings) => void;
  securityStatus: VaultSecurityStatus;
  onAskForPasswordOnOpenChange: (askForPasswordOnOpen: boolean) => void;
  onSetMasterPassword: () => void;
  onLockVault: () => void;
  onResetAppData: () => void;
}

export function SettingsPanel({
  settings,
  onSettingsChange,
  securityStatus,
  onAskForPasswordOnOpenChange,
  onSetMasterPassword,
  onLockVault,
  onResetAppData,
}: SettingsPanelProps): JSX.Element {
  const [saveFlash, setSaveFlash] = useState(false);

  const flashSaved = (): void => {
    setSaveFlash(true);
    window.setTimeout(() => setSaveFlash(false), 1200);
  };

  const updateSetting = <K extends keyof ShellXSettings>(
    key: K,
    value: ShellXSettings[K],
  ): void => {
    onSettingsChange({ ...settings, [key]: value });
    flashSaved();
  };

  const updateNumberSetting = (
    key: "keepaliveIntervalSeconds" | "autoReconnectIntervalSeconds",
    value: string,
    min: number,
    max: number,
  ): void => {
    const parsed = Number(value);
    if (!Number.isFinite(parsed)) {
      return;
    }

    updateSetting(key, Math.min(max, Math.max(min, Math.round(parsed))));
  };

  const resetSettings = (): void => {
    onSettingsChange({ ...DEFAULT_SETTINGS });
    flashSaved();
  };

  const resetAppData = async (): Promise<void> => {
    if (
      !(await window.shellx.dialog.confirm(
        "Reset ShellX app data? This permanently deletes encrypted sessions, credentials, AI profiles, and local ShellX UI data.",
      ))
    ) {
      return;
    }
    onResetAppData();
  };

  return (
    <section className="feature-workspace settings-panel">
      <div className="feature-header">
        <div>
          <p className="section-kicker">Settings</p>
          <h1>Application Settings</h1>
        </div>
        {saveFlash && (
          <div className="settings-save-state">
            <Check size={14} />
            Saved
          </div>
        )}
      </div>

      <div className="settings-stack">
        <article className="settings-card">
          <div className="settings-card-head">
            <div className="settings-card-icon">
              <Zap size={18} />
            </div>
            <div>
              <strong>SSH Keepalive</strong>
              <small>
                Default heartbeat behavior for newly created SSH profiles.
              </small>
            </div>
          </div>

          <label className="toggle-line settings-toggle-line">
            <span>
              <strong>Enable keepalive by default</strong>
              <small>
                Existing saved profiles keep their own keepalive setting.
              </small>
            </span>
            <input
              type="checkbox"
              checked={settings.keepaliveDefault}
              onChange={(event) =>
                updateSetting("keepaliveDefault", event.target.checked)
              }
            />
          </label>

          <label className="settings-field">
            <span>
              <strong>Ping interval</strong>
              <small>
                Seconds between SSH keepalive packets. Range: 5 to 3600.
              </small>
            </span>
            <input
              type="number"
              min={5}
              max={3600}
              value={settings.keepaliveIntervalSeconds}
              onChange={(event) =>
                updateNumberSetting(
                  "keepaliveIntervalSeconds",
                  event.target.value,
                  5,
                  3600,
                )
              }
            />
          </label>
        </article>

        <article className="settings-card">
          <div className="settings-card-head">
            <div className="settings-card-icon">
              <RefreshCw size={18} />
            </div>
            <div>
              <strong>Silent Auto Reconnect</strong>
              <small>
                Background retries for disconnected saved sessions with stored
                credentials.
              </small>
            </div>
          </div>

          <label className="toggle-line settings-toggle-line">
            <span>
              <strong>Retry disconnected sessions forever</strong>
              <small>
                Failed background attempts stay internal and do not write into
                the terminal.
              </small>
            </span>
            <input
              type="checkbox"
              checked={settings.autoReconnectEnabled}
              onChange={(event) =>
                updateSetting("autoReconnectEnabled", event.target.checked)
              }
            />
          </label>

          <label className="settings-field">
            <span>
              <strong>Retry gap</strong>
              <small>
                Seconds to wait between silent reconnect attempts. Range: 1 to
                3600.
              </small>
            </span>
            <input
              type="number"
              min={1}
              max={3600}
              value={settings.autoReconnectIntervalSeconds}
              onChange={(event) =>
                updateNumberSetting(
                  "autoReconnectIntervalSeconds",
                  event.target.value,
                  1,
                  3600,
                )
              }
            />
          </label>
        </article>

        <article className="settings-card">
          <div className="settings-card-head">
            <div className="settings-card-icon">
              <Download size={18} />
            </div>
            <div>
              <strong>Updates</strong>
              <small>
                New versions of ShellX come from its page on GitHub.
              </small>
            </div>
          </div>

          <label className="toggle-line settings-toggle-line">
            <span>
              <strong>Check for updates automatically</strong>
              <small>
                Asks GitHub when ShellX starts, and then once a day. You decide
                when to install a new version.
              </small>
            </span>
            <input
              type="checkbox"
              checked={settings.checkForUpdates}
              onChange={(event) =>
                updateSetting("checkForUpdates", event.target.checked)
              }
            />
          </label>
        </article>

        <article className="settings-card">
          <div className="settings-card-head">
            <div className="settings-card-icon">
              <LockKeyhole size={18} />
            </div>
            <div>
              <strong>Master Password Vault</strong>
              <small>
                {securityStatus.hasPassword
                  ? "Saved SSH sessions and credentials are encrypted with your master-password vault."
                  : "Saved SSH sessions and credentials are encrypted, but anyone who uses your computer account can open them. Set a master password to protect them."}
              </small>
            </div>
          </div>

          {securityStatus.hasPassword && (
            <label className="toggle-line settings-toggle-line">
              <span>
                <strong>Ask on every app opening</strong>
                <small>
                  When disabled, ShellX stores the vault key using OS credential
                  encryption for auto-unlock on this machine.
                </small>
              </span>
              <input
                type="checkbox"
                checked={securityStatus.askForPasswordOnOpen}
                disabled={
                  !securityStatus.canUseAutoUnlock &&
                  securityStatus.askForPasswordOnOpen
                }
                onChange={(event) =>
                  onAskForPasswordOnOpenChange(event.target.checked)
                }
              />
            </label>
          )}

          {!securityStatus.canUseAutoUnlock && (
            <div className="settings-danger-note">
              <ShieldAlert size={15} />
              OS credential encryption is unavailable, so auto-unlock cannot be
              enabled safely.
            </div>
          )}

          <div className="settings-action-row">
            {securityStatus.hasPassword ? (
              <button
                className="secondary-button"
                type="button"
                onClick={onLockVault}
              >
                <LockKeyhole size={14} />
                Lock Vault
              </button>
            ) : (
              <button
                className="primary-small-button"
                type="button"
                onClick={onSetMasterPassword}
              >
                <LockKeyhole size={14} />
                Set Master Password
              </button>
            )}
            <button
              className="secondary-button danger-button"
              type="button"
              onClick={resetAppData}
            >
              <RotateCcw size={14} />
              Reset App Data
            </button>
          </div>
        </article>
      </div>

      <div className="settings-note">
        <strong>Operational defaults</strong>
        <span>
          Changes are saved locally and applied immediately. Existing saved
          session profiles retain their connection-specific settings.
        </span>
      </div>

      <div className="settings-footer">
        <button
          className="secondary-button"
          type="button"
          onClick={resetSettings}
        >
          <RotateCcw size={14} />
          Reset to Defaults
        </button>
      </div>
    </section>
  );
}

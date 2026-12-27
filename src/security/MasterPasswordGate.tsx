import { AlertTriangle, RotateCcw } from 'lucide-react';
import { useRef } from 'react';
import { APP_LOGO_PUBLIC_PATH } from '../branding';
import type { VaultSecurityStatus } from '../host/types';
import { NewPasswordForm } from './NewPasswordForm';

interface MasterPasswordGateProps {
  status?: VaultSecurityStatus;
  error?: string;
  busy: boolean;
  /** Without a password, only the user account of the computer protects the vault. */
  onSetup: (password: string | null, askForPasswordOnOpen: boolean) => Promise<void>;
  onUnlock: (password: string) => Promise<void>;
  onResetAppData: () => Promise<void>;
}

export function MasterPasswordGate({
  status,
  error,
  busy,
  onSetup,
  onUnlock,
  onResetAppData
}: MasterPasswordGateProps): JSX.Element {
  const passwordRef = useRef<HTMLInputElement>(null);

  const unlock = async (): Promise<void> => {
    if (!busy) {
      await onUnlock(passwordRef.current?.value ?? '');
    }
  };

  const reset = async (): Promise<void> => {
    if (!(await window.shellx.dialog.confirm('Reset ShellX app data? This permanently deletes encrypted sessions, credentials, AI profiles, and legacy ShellX session files.'))) {
      return;
    }
    await onResetAppData();
    if (passwordRef.current) {
      passwordRef.current.value = '';
    }
  };

  const [title, copy] = !status
    ? ['Checking Vault', 'Reading the local encrypted vault state...']
    : !status.configured
      ? ['Create Master Password', 'ShellX will encrypt saved SSH session profiles and credentials with a master-password protected vault.']
      : status.hasPassword
        ? ['Unlock ShellX', 'Your saved SSH sessions are encrypted. Enter the master password to decrypt them for this app session.']
        : ['ShellX Could Not Open Your Data', 'You use ShellX without a master password, so only the computer account that created your saved sessions can open them.'];

  return (
    <main className="master-gate">
      <section className={`master-card ${status?.configured === false ? 'setup-card' : ''}`}>
        <div className="master-card-mark">
          <img src={APP_LOGO_PUBLIC_PATH} alt="" />
        </div>
        <p className="section-kicker">ShellX Secure Vault</p>
        <h1>{title}</h1>
        <p className="master-copy">{copy}</p>

        {status && !status.configured && (
          <>
            {status.hasLegacyData && (
              <div className="master-warning">
                <AlertTriangle size={16} />
                Existing plaintext ShellX sessions will be imported, encrypted, and the legacy plaintext files removed.
              </div>
            )}
            <NewPasswordForm
              canUseAutoUnlock={status.canUseAutoUnlock}
              busy={busy}
              error={error}
              submitLabel="Create Secure Vault"
              onSubmit={onSetup}
            >
              <button
                className="secondary-button"
                type="button"
                disabled={busy || !status.canUseAutoUnlock}
                onClick={() => void onSetup(null, false)}
              >
                Skip for Now
              </button>
            </NewPasswordForm>
            <p className="master-copy master-skip-note">
              {status.canUseAutoUnlock
                ? 'If you skip, ShellX still encrypts your data, but anyone who uses your computer account can open it. You can set a password later in Settings.'
                : 'You cannot skip this here, because this computer has no protected place for the vault key.'}
            </p>
          </>
        )}

        {status?.configured && (
          <>
            {status.hasPassword && (
              <label className="master-field">
                <span>Master password</span>
                <input
                  ref={passwordRef}
                  type="password"
                  autoFocus
                  autoComplete="current-password"
                  onKeyDown={(event) => {
                    if (event.key === 'Enter') {
                      void unlock();
                    }
                  }}
                />
              </label>
            )}
            {error && <div className="master-error">{error}</div>}
            <div className="master-actions">
              <button className="primary-button" type="button" disabled={busy} onClick={() => void unlock()}>
                {busy ? 'Working...' : status.hasPassword ? 'Unlock Vault' : 'Try Again'}
              </button>
              <button className="secondary-button" type="button" disabled={busy} onClick={() => void reset()}>
                <RotateCcw size={14} />
                Reset App Data
              </button>
            </div>
          </>
        )}
      </section>
    </main>
  );
}

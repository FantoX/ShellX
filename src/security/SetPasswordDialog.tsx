import { X } from 'lucide-react';
import { useState } from 'react';
import type { VaultSecurityStatus } from '../host/types';
import { NewPasswordForm } from './NewPasswordForm';

interface SetPasswordDialogProps {
  canUseAutoUnlock: boolean;
  onDone: (status: VaultSecurityStatus) => void;
  onClose: () => void;
}

/** For somebody who skipped the master password at the first start. */
export function SetPasswordDialog({ canUseAutoUnlock, onDone, onClose }: SetPasswordDialogProps): JSX.Element {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  const submit = async (password: string, askForPasswordOnOpen: boolean): Promise<void> => {
    setBusy(true);
    setError('');
    try {
      onDone(await window.shellx.security.setPassword({ password, askForPasswordOnOpen }));
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : 'Could not set the master password.');
      setBusy(false);
    }
  };

  return (
    <div
      className="modal-backdrop session-form-backdrop"
      role="dialog"
      aria-modal="true"
      aria-label="Set Master Password"
      onKeyDown={(event) => {
        if (event.key === 'Escape') {
          onClose();
        }
      }}
    >
      <div className="session-modal set-password-modal">
        <header className="modal-header">
          <h2>Set Master Password</h2>
          <button type="button" className="icon-button" aria-label="Close" onClick={onClose}>
            <X size={19} aria-hidden="true" />
          </button>
        </header>
        <div className="modal-body">
          <NewPasswordForm
            canUseAutoUnlock={canUseAutoUnlock}
            busy={busy}
            error={error}
            submitLabel="Set Master Password"
            onSubmit={submit}
          />
        </div>
      </div>
    </div>
  );
}

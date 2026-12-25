import { AlertTriangle } from 'lucide-react';
import { useMemo, useRef, useState, type ReactNode } from 'react';

interface NewPasswordFormProps {
  canUseAutoUnlock: boolean;
  busy: boolean;
  error?: string;
  submitLabel: string;
  onSubmit: (password: string, askForPasswordOnOpen: boolean) => Promise<void>;
  /** More buttons beside the one that creates the password. */
  children?: ReactNode;
}

export function NewPasswordForm({
  canUseAutoUnlock,
  busy,
  error,
  submitLabel,
  onSubmit,
  children
}: NewPasswordFormProps): JSX.Element {
  const passwordRef = useRef<HTMLInputElement>(null);
  const confirmPasswordRef = useRef<HTMLInputElement>(null);
  const [passwordText, setPasswordText] = useState('');
  const [askForPasswordOnOpen, setAskForPasswordOnOpen] = useState(true);
  const [validationError, setValidationError] = useState('');
  const complexity = useMemo(() => evaluateMasterPassword(passwordText), [passwordText]);

  const submit = async (): Promise<void> => {
    if (busy) {
      return;
    }

    const password = passwordRef.current?.value ?? '';
    const missingRules = complexity.rules.filter((rule) => !rule.passed).map((rule) => rule.label);
    if (missingRules.length > 0) {
      setValidationError(`Password is not strong enough. Missing: ${missingRules.join(', ')}.`);
      return;
    }

    if (password !== confirmPasswordRef.current?.value) {
      setValidationError('Password and confirm password do not match.');
      return;
    }

    if (!askForPasswordOnOpen && !canUseAutoUnlock) {
      setValidationError('Auto-unlock is unavailable because OS credential encryption is not available. Enable master password prompt on app opening.');
      return;
    }

    setValidationError('');
    await onSubmit(password, askForPasswordOnOpen);
  };

  return (
    <>
      <div className="master-new-password">
        <label className="master-field">
          <span>Master password</span>
          <input
            ref={passwordRef}
            type="password"
            autoFocus
            autoComplete="new-password"
            onInput={(event) => {
              setPasswordText(event.currentTarget.value);
              setValidationError('');
            }}
            onKeyDown={(event) => {
              if (event.key === 'Enter') {
                void submit();
              }
            }}
          />
        </label>

        <label className="master-field">
          <span>Confirm password</span>
          <input
            ref={confirmPasswordRef}
            type="password"
            autoComplete="new-password"
            onInput={() => {
              setValidationError('');
            }}
            onKeyDown={(event) => {
              if (event.key === 'Enter') {
                void submit();
              }
            }}
          />
        </label>
      </div>

      <div className="master-strength">
        <div className="master-strength-bar">
          <span style={{ width: `${complexity.score * 20}%` }} />
        </div>
        <strong>{complexity.label}</strong>
      </div>

      <ul className="master-rules">
        {complexity.rules.map((rule) => (
          <li key={rule.label} className={rule.passed ? 'is-passed' : ''}>
            {rule.label}
          </li>
        ))}
      </ul>

      <label className="master-option">
        <input
          type="checkbox"
          checked={askForPasswordOnOpen}
          onChange={(event) => {
            setAskForPasswordOnOpen(event.target.checked);
            setValidationError('');
          }}
        />
        <span>
          <strong>Always ask for master password on app opening</strong>
          <small>
            Turning this off stores the vault key with OS credential encryption for auto-unlock on this machine.
          </small>
        </span>
      </label>

      <div className="master-warning">
        <AlertTriangle size={16} />
        If this password is forgotten, ShellX cannot recover the encrypted sessions or credentials.
      </div>

      {(validationError || error) && <div className="master-error">{validationError || error}</div>}

      <div className="master-actions">
        <button className="primary-button" type="button" disabled={busy} onClick={() => void submit()}>
          {busy ? 'Working...' : submitLabel}
        </button>
        {children}
      </div>
    </>
  );
}

interface PasswordRule {
  label: string;
  passed: boolean;
}

function evaluateMasterPassword(password: string): { score: number; label: string; rules: PasswordRule[] } {
  const rules: PasswordRule[] = [
    { label: 'At least 8 characters', passed: password.length >= 8 },
    { label: 'Uppercase and lowercase letters', passed: /[A-Z]/.test(password) && /[a-z]/.test(password) },
    { label: 'At least one number', passed: /\d/.test(password) },
    { label: 'At least one symbol', passed: /[^A-Za-z0-9]/.test(password) },
    { label: 'No spaces', passed: password.length > 0 && !/\s/.test(password) }
  ];
  const score = rules.filter((rule) => rule.passed).length;
  return { score, label: score <= 2 ? 'Weak' : score <= 4 ? 'Almost strong' : 'Strong', rules };
}

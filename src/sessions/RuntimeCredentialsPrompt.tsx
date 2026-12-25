import { useMemo, useState } from "react";
import {
  AlertTriangle,
  LockKeyhole,
  TerminalSquare,
  User,
  X,
} from "lucide-react";
import type { ConnectionType, SSHAuthType } from "../host/types";
import { connectionLabel, formatEndpoint } from "./connection-kinds";

export interface RuntimeCredentialsResult {
  username?: string;
  password?: string;
}

interface RuntimeCredentialsPromptProps {
  sessionName: string;
  connectionType: ConnectionType;
  host: string;
  port: number;
  authType: SSHAuthType;
  initialUsername: string;
  requireUsername: boolean;
  requirePassword: boolean;
  onSubmit: (result: RuntimeCredentialsResult) => void;
  onCancel: () => void;
}

export function RuntimeCredentialsPrompt({
  sessionName,
  connectionType,
  host,
  port,
  authType,
  initialUsername,
  requireUsername,
  requirePassword,
  onSubmit,
  onCancel,
}: RuntimeCredentialsPromptProps): JSX.Element {
  const [username, setUsername] = useState(initialUsername);
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const kind = connectionLabel(connectionType);
  const title = useMemo(() => {
    if (requireUsername && requirePassword) {
      return "Enter Credentials";
    }

    return requireUsername
      ? "Enter Runtime Username"
      : "Enter Runtime Password";
  }, [requirePassword, requireUsername]);

  const submit = (): void => {
    const normalizedUsername = username.trim();

    if (requireUsername && normalizedUsername.length === 0) {
      setError(`Username is required to open this ${kind} connection.`);
      return;
    }

    if (requirePassword && password.length === 0) {
      setError(`Password is required for this one-time ${kind} connection.`);
      return;
    }

    onSubmit({
      username: requireUsername ? normalizedUsername : undefined,
      password: requirePassword ? password : undefined,
    });
  };

  return (
    <div
      className="modal-backdrop runtime-credential-backdrop"
      role="dialog"
      aria-modal="true"
      aria-label={title}
    >
      <form
        className="runtime-credential-modal"
        onSubmit={(event) => {
          event.preventDefault();
          submit();
        }}
      >
        <header className="modal-header">
          <h2>
            <TerminalSquare size={23} />
            {title}
          </h2>
          <button type="button" className="icon-button" onClick={onCancel}>
            <X size={19} />
          </button>
        </header>

        <div className="modal-body runtime-credential-body">
          <div className="runtime-target">
            <span>{sessionName}</span>
            <strong>
              {formatEndpoint({ connectionType, host, port })}
            </strong>
            <small>
              Values entered here are used for this connection only and are not
              saved.
            </small>
          </div>

          {requireUsername && (
            <label className="field">
              <span>Username</span>
              <div className="input-with-icon">
                <User size={15} />
                <input
                  value={username}
                  autoFocus
                  autoComplete="username"
                  onChange={(event) => {
                    setUsername(event.target.value);
                    setError("");
                  }}
                  placeholder={`${kind} username`}
                />
              </div>
            </label>
          )}

          {requirePassword && authType === "password" && (
            <label className="field">
              <span>Password</span>
              <div className="input-with-icon">
                <LockKeyhole size={15} />
                <input
                  type="password"
                  autoFocus={!requireUsername}
                  autoComplete="current-password"
                  value={password}
                  onChange={(event) => {
                    setPassword(event.target.value);
                    setError("");
                  }}
                  placeholder={`One-time ${kind} password`}
                />
              </div>
              <small>
                This password is passed directly to {kind} and is not stored in
                the encrypted vault.
              </small>
            </label>
          )}

          {error && (
            <div className="form-error" role="alert">
              <AlertTriangle size={16} />
              <span>{error}</span>
            </div>
          )}
        </div>

        <footer className="modal-footer">
          <button type="button" className="secondary-button" onClick={onCancel}>
            Cancel
          </button>
          <button type="submit" className="primary-button">
            Connect Once
          </button>
        </footer>
      </form>
    </div>
  );
}

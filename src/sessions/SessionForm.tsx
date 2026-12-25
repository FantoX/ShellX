import { useEffect, useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  Cable,
  KeyRound,
  Save,
  Server,
  TerminalSquare,
  X,
} from "lucide-react";
import type {
  ConnectionType,
  DesktopSettings,
  EnvironmentName,
  SerialSettings,
  SSHAuthType,
  SessionProfile,
} from "../host/types";
import type { SessionFormResult } from "../types";
import { loadSettings } from "../settings/settings-store";
import { asksForUsername, defaultPort, defaultSerial, isDesktop } from "./connection-kinds";

interface SessionFormProps {
  initialSession?: SessionProfile;
  /** Resolves to the reason if the session could not be saved. */
  onSubmit: (result: SessionFormResult) => Promise<string | undefined>;
  onClose: () => void;
}

const defaultSession: SessionProfile = {
  id: "",
  name: "",
  connectionType: "ssh",
  host: "",
  port: 22,
  username: "",
  authType: "password",
  groupName: "Production",
  environment: "prod",
  keepAliveEnabled: true,
  keepAliveIntervalSeconds: 30,
  loggingEnabled: false,
};

const defaultDesktop: DesktopSettings = { size: "fit", clipboard: true };
const desktopSizes: DesktopSettings["size"][] = [
  "1024x768",
  "1280x720",
  "1366x768",
  "1600x900",
  "1920x1080",
  "2560x1440",
  "3840x2160",
];
const baudRates = [
  1200, 2400, 4800, 9600, 19200, 38400, 57600, 115200, 230400, 460800, 921600,
];

export function SessionForm({
  initialSession,
  onSubmit,
  onClose,
}: SessionFormProps): JSX.Element {
  const newSessionDefaults = useMemo(() => {
    const settings = loadSettings();
    return {
      ...defaultSession,
      keepAliveEnabled: settings.keepaliveDefault,
      keepAliveIntervalSeconds: settings.keepaliveIntervalSeconds,
    };
  }, []);
  const source = initialSession ?? newSessionDefaults;
  const hasStoredCredentials = Boolean(initialSession?.hasStoredCredentials);
  const [name, setName] = useState(source.name);
  const [connectionType, setConnectionType] = useState<ConnectionType>(
    source.connectionType ?? "ssh",
  );
  const [host, setHost] = useState(source.host);
  const [port, setPort] = useState(String(source.port));
  const [username, setUsername] = useState(source.username);
  const [groupName, setGroupName] = useState(source.groupName);
  const [environment, setEnvironment] = useState<EnvironmentName>(
    source.environment,
  );
  const [authType, setAuthType] = useState<SSHAuthType>(source.authType);
  const [password, setPassword] = useState("");
  const [privateKeyPath, setPrivateKeyPath] = useState("");
  const [passphrase, setPassphrase] = useState("");
  const [keepAliveEnabled, setKeepAliveEnabled] = useState(
    source.keepAliveEnabled,
  );
  const [loggingEnabled, setLoggingEnabled] = useState(source.loggingEnabled);
  const [x11Forwarding, setX11Forwarding] = useState(
    Boolean(source.x11Forwarding),
  );
  const [serial, setSerial] = useState<SerialSettings>(
    source.serial ?? defaultSerial,
  );
  const [baudRate, setBaudRate] = useState(String(serial.baudRate));
  const [serialPorts, setSerialPorts] = useState<string[]>();
  const [desktop, setDesktop] = useState<DesktopSettings>(
    source.desktop ?? defaultDesktop,
  );
  const [formError, setFormError] = useState<string | null>(null);
  const formErrorRef = useRef<HTMLDivElement>(null);

  const title = useMemo(
    () => (initialSession ? "Edit Session Profile" : "New Connection"),
    [initialSession],
  );

  const isSsh = connectionType === "ssh";
  const isSerial = connectionType === "serial";
  const showsDesktop = isDesktop(connectionType);

  useEffect(() => {
    if (!isSerial) return undefined;
    let alive = true;
    window.shellx.serial
      .listPorts()
      .then((ports) => {
        if (!alive) return;
        setSerialPorts(ports);
        setHost((current) => current || ports[0] || "");
      })
      .catch(() => alive && setSerialPorts([]));
    return () => {
      alive = false;
    };
  }, [isSerial]);

  // The form can be longer than the window.
  useEffect(() => {
    if (formError) formErrorRef.current?.scrollIntoView({ block: "nearest" });
  }, [formError]);

  const changeConnectionType = (nextType: ConnectionType): void => {
    setConnectionType(nextType);
    setFormError(null);
    // The name of a serial port is no server, and the other way round.
    if (isSerial !== (nextType === "serial")) setHost("");
    setPort((current) =>
      !current.trim() || current === String(defaultPort(connectionType))
        ? String(defaultPort(nextType))
        : current,
    );
  };

  const submit = async (connectNow: boolean): Promise<void> => {
    const normalizedName = name.trim() || host.trim();
    const normalizedHost = host.trim();
    const normalizedUsername = username.trim();
    const normalizedGroupName = groupName.trim() || "Ungrouped";
    const normalizedPort = isSerial ? 0 : Number(port);
    const normalizedBaudRate = Number(baudRate);

    if (!normalizedName || !normalizedHost) {
      setFormError(
        isSerial
          ? "Choose the serial port of this connection."
          : "Session name and host are required.",
      );
      return;
    }

    if (
      !isSerial &&
      (!Number.isInteger(normalizedPort) ||
        normalizedPort < 1 ||
        normalizedPort > 65535)
    ) {
      setFormError("Port must be a number between 1 and 65535.");
      return;
    }

    if (
      isSerial &&
      (!Number.isInteger(normalizedBaudRate) ||
        normalizedBaudRate < 50 ||
        normalizedBaudRate > 4_000_000)
    ) {
      setFormError("Speed must be a number between 50 and 4000000.");
      return;
    }

    if (
      connectNow &&
      isSsh &&
      authType === "privateKey" &&
      privateKeyPath.trim().length === 0 &&
      !hasStoredCredentials
    ) {
      setFormError(
        "Select the private key file before connecting. ShellX will save the key path in the encrypted credential vault for this profile.",
      );
      return;
    }

    setFormError(null);

    const profile: SessionProfile = {
      id: initialSession?.id ?? crypto.randomUUID(),
      name: normalizedName,
      connectionType,
      host: normalizedHost,
      port: normalizedPort,
      username: asksForUsername(connectionType) ? normalizedUsername : "",
      authType: isSsh ? authType : "password",
      groupName: normalizedGroupName,
      environment,
      keepAliveEnabled: isSsh ? keepAliveEnabled : false,
      keepAliveIntervalSeconds: source.keepAliveIntervalSeconds,
      loggingEnabled,
      favorite: initialSession?.favorite,
      hasStoredCredentials: initialSession?.hasStoredCredentials,
      ...(isSsh && { x11Forwarding, tunnels: initialSession?.tunnels }),
      ...(isSerial && { serial: { ...serial, baudRate: normalizedBaudRate } }),
      ...(showsDesktop && { desktop }),
    };

    const problem = await onSubmit({
      profile,
      connectNow,
      credentials:
        isSsh || showsDesktop
          ? {
              password:
                (!isSsh || authType === "password") && password.length > 0
                  ? password
                  : undefined,
              privateKeyPath:
                isSsh && authType === "privateKey" && privateKeyPath.trim().length > 0
                  ? privateKeyPath.trim()
                  : undefined,
              passphrase:
                isSsh && authType === "privateKey" && passphrase.length > 0
                  ? passphrase
                  : undefined,
            }
          : {},
    });
    if (problem) setFormError(problem);
  };

  const choosePrivateKey = async (): Promise<void> => {
    const selected = await window.shellx.dialog.selectPrivateKey();
    if (selected) {
      setPrivateKeyPath(selected);
      setFormError(null);
    }
  };

  return (
    <div
      className="modal-backdrop session-form-backdrop"
      role="dialog"
      aria-modal="true"
      aria-label={title}
    >
      <form
        className="session-modal"
        onSubmit={(event) => {
          event.preventDefault();
          void submit(false);
        }}
      >
        <header className="modal-header">
          <h2>
            <TerminalSquare size={24} />
            {title}
          </h2>
          <div className="modal-header-actions">
            {environment === "prod" && (
              <span className="env-chip danger">Production</span>
            )}
            <button type="button" className="icon-button" aria-label="Close connection form" onClick={onClose}>
              <X size={19} aria-hidden="true" />
            </button>
          </div>
        </header>
        <div className="modal-body">
          <section className="form-section">
            <p className="section-kicker">Basic Information</p>
            <label className="field field-wide">
              <span>Session Name</span>
              <input
                value={name}
                onChange={(event) => setName(event.target.value)}
                placeholder="prod-server-01"
                required
              />
            </label>
            <label className="field">
              <span>Group / Folder</span>
              <input
                value={groupName}
                onChange={(event) => setGroupName(event.target.value)}
                placeholder="Production"
              />
            </label>
            <label className="field">
              <span>Environment</span>
              <select
                value={environment}
                onChange={(event) =>
                  setEnvironment(event.target.value as EnvironmentName)
                }
              >
                <option value="dev">Development</option>
                <option value="staging">Staging</option>
                <option value="prod">Production</option>
                <option value="custom">Custom</option>
              </select>
            </label>
          </section>
          <section className="form-section connection-form-section">
            <p className="section-kicker">Connection Details</p>
            <label className="field">
              <span>Connection Method</span>
              <select
                value={connectionType}
                onChange={(event) =>
                  changeConnectionType(event.target.value as ConnectionType)
                }
              >
                <option value="ssh">SSH shell</option>
                <option value="telnet">Telnet terminal</option>
                <option value="raw">Raw TCP terminal</option>
                <option value="serial">Serial port</option>
                <option value="rdp">Remote desktop (RDP)</option>
                <option value="vnc">Remote desktop (VNC)</option>
              </select>
            </label>
            {isSerial ? (
              <SerialFields
                port={host}
                onPortChange={setHost}
                ports={serialPorts}
                baudRate={baudRate}
                onBaudRateChange={setBaudRate}
                settings={serial}
                onSettingsChange={setSerial}
              />
            ) : (
              <>
                <label className="field host-field">
                  <span>Host / IP Address</span>
                  <div className="input-with-icon">
                    <Server size={15} aria-hidden="true" />
                    <input
                      value={host}
                      onChange={(event) => setHost(event.target.value)}
                      placeholder="e.g. server.example.com"
                      required
                    />
                  </div>
                </label>
                <label className="field port-field">
                  <span>Port</span>
                  <input
                    type="number"
                    min={1}
                    max={65535}
                    value={port}
                    onChange={(event) => setPort(event.target.value)}
                    required
                  />
                </label>
              </>
            )}
            {isSerial ? null : showsDesktop ? (
              <DesktopFields
                type={connectionType}
                username={username}
                onUsernameChange={setUsername}
                password={password}
                onPasswordChange={setPassword}
                session={initialSession}
                settings={desktop}
                onSettingsChange={setDesktop}
              />
            ) : isSsh ? (
              <>
                <label className="field">
                  <span>Username</span>
                  <input
                    value={username}
                    onChange={(event) => setUsername(event.target.value)}
                    placeholder="Ask at connect if blank"
                  />
                  <small>
                    Leave blank to enter the username only when opening this
                    session.
                  </small>
                </label>
                <label className="field">
                  <span>Authentication Type</span>
                  <select
                    value={authType}
                    onChange={(event) => {
                      setAuthType(event.target.value as SSHAuthType);
                      setFormError(null);
                    }}
                  >
                    <option value="password">Password</option>
                    <option value="privateKey">Private Key</option>
                  </select>
                </label>
                {authType === "password" ? (
                  <label className="field field-wide">
                    <span>Password</span>
                    <input
                      type="password"
                      value={password}
                      onChange={(event) => {
                        setPassword(event.target.value);
                        setFormError(null);
                      }}
                      placeholder={connectPlaceholder(initialSession)}
                    />
                    <small>{passwordHelpText(initialSession)}</small>
                  </label>
                ) : (
                  <div className="key-picker field-wide">
                    <div className="key-picker-header">
                      <span>Private Key File</span>
                      <button type="button" onClick={choosePrivateKey}>
                        Browse...
                      </button>
                    </div>
                    <div className="input-with-icon key-path">
                      <KeyRound size={15} />
                      <input
                        value={privateKeyPath}
                        onChange={(event) => {
                          setPrivateKeyPath(event.target.value);
                          setFormError(null);
                        }}
                        placeholder="Select with main-process dialog"
                      />
                    </div>
                    <input
                      className="passphrase-input"
                      type="password"
                      value={passphrase}
                      onChange={(event) => setPassphrase(event.target.value)}
                      placeholder="Passphrase, if required"
                    />
                  </div>
                )}
              </>
            ) : (
              <div className="field field-wide protocol-note">
                <span>
                  {connectionType === "telnet"
                    ? "Telnet login"
                    : "Raw TCP session"}
                </span>
                <small>
                  {connectionType === "telnet"
                    ? "ShellX opens a real Telnet terminal. Enter any login prompt inside the terminal."
                    : "ShellX opens a raw TCP terminal stream. No SSH auth, SFTP, task manager, or health metrics are available."}
                </small>
              </div>
            )}
          </section>
          {showsDesktop && (
            <section className="form-section compact">
              <p className="section-kicker">Advanced Settings</p>
              <label className="check-tile field-wide">
                <input
                  type="checkbox"
                  checked={desktop.clipboard}
                  onChange={(event) =>
                    setDesktop({ ...desktop, clipboard: event.target.checked })
                  }
                />
                <span>
                  <strong>Share Clipboard</strong>
                  <small>
                    Text that you copy on one side can be pasted on the other.
                  </small>
                </span>
              </label>
            </section>
          )}
          {isSsh && (
            <section className="form-section compact">
              <p className="section-kicker">Advanced Settings</p>
              <label className="check-tile">
                <input
                  type="checkbox"
                  checked={keepAliveEnabled}
                  onChange={(event) =>
                    setKeepAliveEnabled(event.target.checked)
                  }
                />
                <span>
                  <strong>Server Keepalive</strong>
                  <small>Send SSH keepalive packets to prevent timeout.</small>
                </span>
              </label>
              <label className="check-tile">
                <input
                  type="checkbox"
                  checked={loggingEnabled}
                  onChange={(event) => setLoggingEnabled(event.target.checked)}
                />
                <span>
                  <strong>Enable SSH Logging</strong>
                  <small>Logs will use redaction before durable storage.</small>
                </span>
              </label>
              <label className="check-tile field-wide">
                <input
                  type="checkbox"
                  checked={x11Forwarding}
                  onChange={(event) => setX11Forwarding(event.target.checked)}
                />
                <span>
                  <strong>X11 Forwarding</strong>
                  <small>
                    Show the windows of graphical programs from the server.
                    Needs an X server on this computer, such as VcXsrv on
                    Windows or XQuartz on macOS.
                  </small>
                </span>
              </label>
            </section>
          )}
          {formError && (
            <div className="form-error" role="alert" ref={formErrorRef}>
              <AlertTriangle size={16} />
              <span>{formError}</span>
            </div>
          )}
        </div>
        <footer className="modal-footer">
          <button type="button" className="secondary-button" onClick={onClose}>
            Cancel
          </button>
          <button
            type="button"
            className="primary-button"
            onClick={() => void submit(false)}
          >
            <Save size={16} />
            Save Configuration
          </button>
          <button
            type="button"
            className="outline-primary-button"
            onClick={() => void submit(true)}
          >
            <TerminalSquare size={16} />
            Save & Connect
          </button>
        </footer>
      </form>
    </div>
  );
}

function connectPlaceholder(initialSession?: SessionProfile): string {
  if (initialSession?.hasStoredCredentials) {
    return "Saved in encrypted vault; type a new password to update";
  }

  return "Ask at connect if blank";
}

function passwordHelpText(initialSession?: SessionProfile): string {
  if (initialSession?.hasStoredCredentials) {
    return "Leave blank to use the saved encrypted password. Enter a new password to update it.";
  }

  return "Leave blank to enter the password at connect time only. Type a password here only if you want it saved in the encrypted vault.";
}

interface SerialFieldsProps {
  port: string;
  onPortChange: (port: string) => void;
  /** Undefined while ShellX is looking. */
  ports?: string[];
  baudRate: string;
  onBaudRateChange: (baudRate: string) => void;
  settings: SerialSettings;
  onSettingsChange: (settings: SerialSettings) => void;
}

function SerialFields({
  port,
  onPortChange,
  ports,
  baudRate,
  onBaudRateChange,
  settings,
  onSettingsChange,
}: SerialFieldsProps): JSX.Element {
  return (
    <>
      <label className="field host-field">
        <span>Serial Port</span>
        <div className="input-with-icon">
          <Cable size={15} aria-hidden="true" />
          <input
            value={port}
            onChange={(event) => onPortChange(event.target.value)}
            placeholder={ports?.[0] ?? "e.g. COM3 or /dev/ttyUSB0"}
            list="serial-ports"
            required
          />
          <datalist id="serial-ports">
            {ports?.map((name) => <option key={name} value={name} />)}
          </datalist>
        </div>
        <small>
          {!ports
            ? "Looking for serial ports..."
            : ports.length > 0
              ? `On this computer: ${ports.join(", ")}`
              : "This computer has no serial port right now. Plug in the adapter, then open this form again."}
        </small>
      </label>
      <label className="field">
        <span>Speed (baud)</span>
        <input
          type="number"
          min={50}
          max={4_000_000}
          value={baudRate}
          onChange={(event) => onBaudRateChange(event.target.value)}
          list="baud-rates"
          required
        />
        <datalist id="baud-rates">
          {baudRates.map((rate) => <option key={rate} value={rate} />)}
        </datalist>
      </label>
      <label className="field">
        <span>Data Bits</span>
        <select
          value={settings.dataBits}
          onChange={(event) =>
            onSettingsChange({
              ...settings,
              dataBits: Number(event.target.value) as SerialSettings["dataBits"],
            })
          }
        >
          {[8, 7, 6, 5].map((bits) => <option key={bits} value={bits}>{bits}</option>)}
        </select>
      </label>
      <label className="field">
        <span>Stop Bits</span>
        <select
          value={settings.stopBits}
          onChange={(event) =>
            onSettingsChange({
              ...settings,
              stopBits: Number(event.target.value) as SerialSettings["stopBits"],
            })
          }
        >
          <option value={1}>1</option>
          <option value={2}>2</option>
        </select>
      </label>
      <label className="field">
        <span>Parity</span>
        <select
          value={settings.parity}
          onChange={(event) =>
            onSettingsChange({
              ...settings,
              parity: event.target.value as SerialSettings["parity"],
            })
          }
        >
          <option value="none">None</option>
          <option value="even">Even</option>
          <option value="odd">Odd</option>
        </select>
      </label>
      <label className="field">
        <span>Flow Control</span>
        <select
          value={settings.flowControl}
          onChange={(event) =>
            onSettingsChange({
              ...settings,
              flowControl: event.target.value as SerialSettings["flowControl"],
            })
          }
        >
          <option value="none">None</option>
          <option value="rtscts">RTS/CTS (hardware)</option>
          <option value="xonxoff">XON/XOFF (software)</option>
        </select>
      </label>
    </>
  );
}

interface DesktopFieldsProps {
  type: "rdp" | "vnc";
  username: string;
  onUsernameChange: (username: string) => void;
  password: string;
  onPasswordChange: (password: string) => void;
  session?: SessionProfile;
  settings: DesktopSettings;
  onSettingsChange: (settings: DesktopSettings) => void;
}

function DesktopFields({
  type,
  username,
  onUsernameChange,
  password,
  onPasswordChange,
  session,
  settings,
  onSettingsChange,
}: DesktopFieldsProps): JSX.Element {
  return (
    <>
      {type === "rdp" && (
        <>
          <label className="field">
            <span>Username</span>
            <input
              value={username}
              onChange={(event) => onUsernameChange(event.target.value)}
              placeholder="Ask at connect if blank"
            />
            <small>For an account of a domain, enter DOMAIN\user.</small>
          </label>
          <label className="field">
            <span>Desktop Size</span>
            <select
              value={settings.size}
              onChange={(event) =>
                onSettingsChange({
                  ...settings,
                  size: event.target.value as DesktopSettings["size"],
                })
              }
            >
              <option value="fit">Same as the tab</option>
              {desktopSizes.map((size) => (
                <option key={size} value={size}>
                  {size.replace("x", " x ")}
                </option>
              ))}
            </select>
          </label>
        </>
      )}
      <label className="field field-wide">
        <span>Password</span>
        <input
          type="password"
          value={password}
          onChange={(event) => onPasswordChange(event.target.value)}
          placeholder={connectPlaceholder(session)}
        />
        <small>{passwordHelpText(session)}</small>
      </label>
      {type === "vnc" && (
        <div className="field field-wide protocol-note">
          <span>VNC is not encrypted</span>
          <small>
            Others in the network could see the screen and what you type. Outside of a network you trust, connect
            to the server with SSH, add a tunnel to its VNC port, and use this session with the address of the tunnel.
          </small>
        </div>
      )}
    </>
  );
}

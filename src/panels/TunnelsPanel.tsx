import { useCallback, useEffect, useId, useState } from 'react';
import { AlertTriangle, Pencil, Play, Plus, Square, Trash2, Waypoints } from 'lucide-react';
import type { SshTunnel, TunnelStatus } from '../host/types';
import type { TerminalTabState } from '../types';
import { formatEndpoint } from '../sessions/connection-kinds';
import { describeTraffic, describeTunnel, isLoopback, tunnelEnd, tunnelStart } from './tunnel-text';

interface TunnelsPanelProps {
  terminalTabs: TerminalTabState[];
  activeTerminalTab?: TerminalTabState;
  /** Keeps the tunnels in the profile of the session. */
  onSaveTunnels: (sessionId: string, tunnels: SshTunnel[]) => Promise<void>;
}

const refreshMs = 2000;
const kindLabels: Record<SshTunnel['kind'], string> = { local: 'Local', remote: 'Remote', dynamic: 'SOCKS proxy' };

const newTunnel = (): SshTunnel => ({
  id: crypto.randomUUID(), kind: 'local', listenHost: '127.0.0.1', listenPort: 0, targetHost: '127.0.0.1', targetPort: 0, autoStart: true
});

const messageOf = (error: unknown): string => (error instanceof Error ? error.message : String(error));

export function TunnelsPanel({ terminalTabs, activeTerminalTab, onSaveTunnels }: TunnelsPanelProps): JSX.Element {
  const connected = terminalTabs.filter(
    (tab) => (tab.session.connectionType ?? 'ssh') === 'ssh' && tab.status === 'connected' && tab.connectionId
  );
  const [chosenTabId, setChosenTabId] = useState('');
  // Follows the terminal in front until another one is chosen here.
  const target = connected.find((tab) => tab.id === chosenTabId)
    ?? connected.find((tab) => tab.id === activeTerminalTab?.id) ?? connected[0];
  const connectionId = target?.connectionId;
  const tunnels = target?.session.tunnels ?? [];
  const [status, setStatus] = useState<{ connectionId: string; tunnels: TunnelStatus[] }>();
  const [busyId, setBusyId] = useState('');
  const [problem, setProblem] = useState<{ tunnelId: string; message: string }>();
  const [draft, setDraft] = useState<SshTunnel>();

  const refresh = useCallback(async (id: string): Promise<void> => {
    try {
      const running = await window.shellx.tunnel.list(id);
      setStatus({ connectionId: id, tunnels: running });
    } catch {
      // The session ended. Its tab tells the rest.
    }
  }, []);

  useEffect(() => {
    if (!connectionId) return undefined;
    void refresh(connectionId);
    const timer = window.setInterval(() => void refresh(connectionId), refreshMs);
    return () => window.clearInterval(timer);
  }, [connectionId, refresh]);

  useEffect(() => {
    setDraft(undefined);
    setProblem(undefined);
  }, [target?.session.id]);

  const statusOf = (tunnel: SshTunnel): TunnelStatus | undefined =>
    status?.connectionId === connectionId ? status?.tunnels.find(({ id }) => id === tunnel.id) : undefined;

  const run = async (tunnelId: string, work: (id: string) => Promise<unknown>): Promise<boolean> => {
    if (!connectionId) return false;
    setBusyId(tunnelId);
    setProblem(undefined);
    try {
      await work(connectionId);
      return true;
    } catch (error) {
      setProblem({ tunnelId, message: messageOf(error) });
      return false;
    } finally {
      await refresh(connectionId);
      setBusyId('');
    }
  };

  const save = async (tunnel: SshTunnel): Promise<void> => {
    if (!target) return;
    const known = tunnels.some(({ id }) => id === tunnel.id);
    const next = known ? tunnels.map((other) => (other.id === tunnel.id ? tunnel : other)) : [...tunnels, tunnel];
    const saved = await run(tunnel.id, () => onSaveTunnels(target.session.id, next));
    if (!saved) return;
    setDraft(undefined);
    // A new one starts at once. An old one starts again only if it was running.
    if (!known || statusOf(tunnel)?.status === 'running') {
      await run(tunnel.id, (id) => window.shellx.tunnel.start(id, tunnel));
    }
  };

  const remove = async (tunnel: SshTunnel): Promise<void> => {
    if (!target || !(await window.shellx.dialog.confirm(`Delete the tunnel ${tunnelStart(tunnel)} to ${tunnelEnd(tunnel)}?`))) return;
    await run(tunnel.id, async (id) => {
      await window.shellx.tunnel.stop(id, tunnel.id);
      await onSaveTunnels(target.session.id, tunnels.filter((other) => other.id !== tunnel.id));
    });
  };

  return (
    <section className="tunnels-panel" aria-label="SSH tunnels">
      <header className="sidebar-header">
        <div>
          <p className="section-kicker">SSH Tunnels</p>
          <h2>{target ? target.title : 'No active SSH tabs'}</h2>
        </div>
        {target && !draft && (
          <button type="button" className="primary-small-button" onClick={() => { setProblem(undefined); setDraft(newTunnel()); }}>
            <Plus size={14} aria-hidden="true" />
            New
          </button>
        )}
      </header>

      {!target ? (
        <div className="task-empty-state">
          <Waypoints size={28} aria-hidden="true" />
          <strong>No connected SSH sessions</strong>
          <span>A tunnel carries the connections of a port through an SSH session. Connect to a server to add one.</span>
        </div>
      ) : (
        <div className="tunnels-body">
          {connected.length > 1 && (
            <label className="field">
              <span>Session</span>
              <select value={target.id} onChange={(event) => setChosenTabId(event.target.value)}>
                {connected.map((tab, index) => (
                  <option key={tab.id} value={tab.id}>{`${index + 1}. ${tab.title} (${formatEndpoint(tab.session)})`}</option>
                ))}
              </select>
            </label>
          )}

          {draft && (
            <TunnelForm
              key={draft.id}
              tunnel={draft}
              isNew={!tunnels.some(({ id }) => id === draft.id)}
              busy={busyId === draft.id}
              problem={problem?.tunnelId === draft.id ? problem.message : undefined}
              onSave={(tunnel) => void save(tunnel)}
              onCancel={() => { setDraft(undefined); setProblem(undefined); }}
            />
          )}

          {tunnels.length === 0 && !draft && (
            <div className="task-empty-state">
              <Waypoints size={28} aria-hidden="true" />
              <strong>No tunnels yet</strong>
              <span>Reach a database, a web page or a remote desktop behind this server as if it were on this computer.</span>
            </div>
          )}

          <ul className="tunnel-list">
            {tunnels.filter((tunnel) => tunnel.id !== draft?.id).map((tunnel) => {
              const current = statusOf(tunnel);
              const running = current?.status === 'running';
              const message = problem?.tunnelId === tunnel.id ? problem.message : current?.message;
              return (
                <li key={tunnel.id} className="tunnel-row">
                  <div className="tunnel-row-main">
                    <span className={`connection-dot ${running ? 'connected' : message ? 'error' : 'idle'}`} />
                    <span className="tunnel-route" title={describeTunnel(tunnel)}>
                      <strong>{tunnelStart(tunnel)}</strong>
                      <span>to {tunnelEnd(tunnel)}</span>
                    </span>
                    <button
                      type="button"
                      className="row-action"
                      disabled={busyId === tunnel.id}
                      aria-label={`${running ? 'Stop' : 'Start'} tunnel ${tunnelStart(tunnel)}`}
                      title={running ? 'Stop' : 'Start'}
                      onClick={() => void run(tunnel.id, (id) =>
                        running ? window.shellx.tunnel.stop(id, tunnel.id) : window.shellx.tunnel.start(id, tunnel))}
                    >
                      {running ? <Square size={13} /> : <Play size={13} />}
                    </button>
                    <button
                      type="button"
                      className="row-action"
                      disabled={busyId === tunnel.id}
                      aria-label={`Edit tunnel ${tunnelStart(tunnel)}`}
                      title="Edit"
                      onClick={() => { setProblem(undefined); setDraft(tunnel); }}
                    >
                      <Pencil size={13} />
                    </button>
                    <button
                      type="button"
                      className="row-action danger-action"
                      disabled={busyId === tunnel.id}
                      aria-label={`Delete tunnel ${tunnelStart(tunnel)}`}
                      title="Delete"
                      onClick={() => void remove(tunnel)}
                    >
                      <Trash2 size={13} />
                    </button>
                  </div>
                  <small>
                    {`${kindLabels[tunnel.kind]}. `}
                    {running && current ? describeTraffic(current) : 'Not running'}
                    {tunnel.autoStart ? '. Starts with this session' : ''}
                  </small>
                  {message && (
                    <small className="tunnel-problem" role="alert">
                      <AlertTriangle size={13} aria-hidden="true" />
                      {message}
                    </small>
                  )}
                </li>
              );
            })}
          </ul>
        </div>
      )}
    </section>
  );
}

interface TunnelFormProps {
  tunnel: SshTunnel;
  isNew: boolean;
  busy: boolean;
  problem?: string;
  onSave: (tunnel: SshTunnel) => void;
  onCancel: () => void;
}

function TunnelForm({ tunnel, isNew, busy, problem, onSave, onCancel }: TunnelFormProps): JSX.Element {
  const id = useId();
  const [kind, setKind] = useState(tunnel.kind);
  const [listenHost, setListenHost] = useState(tunnel.listenHost);
  const [listenPort, setListenPort] = useState(tunnel.listenPort ? String(tunnel.listenPort) : '');
  const [targetHost, setTargetHost] = useState(tunnel.targetHost ?? '127.0.0.1');
  const [targetPort, setTargetPort] = useState(tunnel.targetPort ? String(tunnel.targetPort) : '');
  const [autoStart, setAutoStart] = useState(tunnel.autoStart);
  const here = kind === 'remote' ? 'the server' : 'this computer';

  return (
    <form
      className="tunnel-form"
      aria-label={isNew ? 'New tunnel' : 'Edit tunnel'}
      onSubmit={(event) => {
        event.preventDefault();
        onSave({
          id: tunnel.id, kind, listenHost: listenHost.trim(), listenPort: Number(listenPort), autoStart,
          ...(kind !== 'dynamic' && { targetHost: targetHost.trim(), targetPort: Number(targetPort) })
        });
      }}
    >
      <label className="field">
        <span>Kind</span>
        <select value={kind} onChange={(event) => setKind(event.target.value as SshTunnel['kind'])}>
          <option value="local">Local: from this computer</option>
          <option value="remote">Remote: from the server</option>
          <option value="dynamic">SOCKS proxy</option>
        </select>
        <small>{describeTunnel({ kind })}</small>
      </label>
      <div className="tunnel-address">
        <label className="field">
          <span>{kind === 'remote' ? 'Listen on the server' : 'Listen on this computer'}</span>
          <input value={listenHost} onChange={(event) => setListenHost(event.target.value)} required />
        </label>
        <label className="field">
          <span>Port</span>
          <input
            type="number" min={1} max={65535} value={listenPort} autoFocus={isNew}
            placeholder={kind === 'dynamic' ? '1080' : '8080'}
            onChange={(event) => setListenPort(event.target.value)} required
          />
        </label>
      </div>
      {listenHost.trim() && !isLoopback(listenHost) && (
        <small className="tunnel-warning" id={`${id}-open`}>
          <AlertTriangle size={13} aria-hidden="true" />
          Other computers that reach {here} can use this tunnel too.
          {kind === 'remote' && ' Many servers only allow this if GatewayPorts is turned on.'}
        </small>
      )}
      {kind !== 'dynamic' && (
        <div className="tunnel-address">
          <label className="field">
            <span>{kind === 'remote' ? 'Address seen from this computer' : 'Address seen from the server'}</span>
            <input value={targetHost} onChange={(event) => setTargetHost(event.target.value)} required />
          </label>
          <label className="field">
            <span>Port</span>
            <input
              type="number" min={1} max={65535} value={targetPort} placeholder="5432"
              onChange={(event) => setTargetPort(event.target.value)} required
            />
          </label>
        </div>
      )}
      <label className="tunnel-check">
        <input type="checkbox" checked={autoStart} onChange={(event) => setAutoStart(event.target.checked)} />
        <span>Start with this session</span>
      </label>
      {problem && (
        <small className="tunnel-problem" role="alert">
          <AlertTriangle size={13} aria-hidden="true" />
          {problem}
        </small>
      )}
      <div className="tunnel-form-actions">
        <button type="button" className="secondary-button" onClick={onCancel}>Cancel</button>
        <button type="submit" className="primary-button" disabled={busy}>{isNew ? 'Add tunnel' : 'Save tunnel'}</button>
      </div>
    </form>
  );
}

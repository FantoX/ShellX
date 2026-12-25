import { useEffect, useEffectEvent, useMemo, useRef, useState } from 'react';
import { FolderOpen, X } from 'lucide-react';
import { APP_LOGO_PUBLIC_PATH } from '../branding';
import type { ImportSource, SessionProfile } from '../host/types';
import type { ShellXSettings } from '../settings/settings-store';
import { addSources, importKey, importRequests, newSessionKeys, presentSessions, sessionAddress } from './session-import';

interface ImportSessionsProps {
  /** Fills the window as the last step of the setup, instead of a dialog over it. */
  firstStart: boolean;
  settings: ShellXSettings;
  onImported: (sessions: SessionProfile[], count: number) => void;
  onClose: () => void;
}

const message = (error: unknown): string => (error instanceof Error ? error.message : 'Could not read the connections.');
const connections = (count: number): string => `${count} Connection${count === 1 ? '' : 's'}`;

export function ImportSessions({ firstStart, settings, onImported, onClose }: ImportSessionsProps): JSX.Element {
  const [sources, setSources] = useState<ImportSource[]>();
  const [chosen, setChosen] = useState<ReadonlySet<string>>(new Set());
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const lastSource = useRef<HTMLElement>(null);

  const show = (found: ImportSource[]): void => {
    setSources(found);
    setChosen(new Set(newSessionKeys(found)));
  };

  useEffect(() => {
    let alive = true;
    window.shellx.session.importPreview('computer').then(
      (found) => {
        if (alive) {
          show(found ?? []);
        }
      },
      (failure) => {
        if (alive) {
          show([]);
          setError(message(failure));
        }
      }
    );
    return () => {
      alive = false;
    };
  }, []);

  const closeOnEscape = useEffectEvent((event: KeyboardEvent) => {
    if (event.key === 'Escape' && !busy) {
      onClose();
    }
  });
  useEffect(() => {
    const listener = (event: KeyboardEvent): void => closeOnEscape(event);
    window.addEventListener('keydown', listener);
    return () => window.removeEventListener('keydown', listener);
  }, []);

  const run = async (work: () => Promise<void>): Promise<void> => {
    setBusy(true);
    setError('');
    try {
      await work();
    } catch (failure) {
      setError(message(failure));
    }
    setBusy(false);
  };

  const chooseFile = (): Promise<void> =>
    run(async () => {
      const found = await window.shellx.session.importPreview('file');
      if (found) {
        const next = addSources(sources ?? [], chosen, found);
        setSources(next.sources);
        setChosen(next.chosen);
        // Below a long list, nobody would see it.
        requestAnimationFrame(() => lastSource.current?.scrollIntoView({ block: 'nearest' }));
      }
    });

  const importChosen = (): Promise<void> =>
    run(async () => {
      const requests = importRequests(sources ?? [], chosen, settings);
      onImported(await window.shellx.session.import(requests), requests.length);
    });

  const toggle = (keys: string[], checked: boolean): void =>
    setChosen((current) => {
      const next = new Set(current);
      keys.forEach((key) => (checked ? next.add(key) : next.delete(key)));
      return next;
    });

  const present = useMemo(() => presentSessions(sources ?? []), [sources]);
  const total = (sources ?? []).reduce((sum, source) => sum + source.sessions.length, 0);
  const found = (sources ?? []).length > 0;
  const introduction = !sources
    ? 'Looking for connections of MobaXterm and PuTTY on this computer...'
    : !found
      ? 'ShellX found no connections of MobaXterm or PuTTY on this computer. Do you have a file from another one? Choose a MobaXterm.ini, a MobaXterm sessions file (.mxtsessions) or a PuTTY registry export (.reg).'
      : total > 0 && present.size === total
        ? 'ShellX already has all of these connections. You can still choose some to import them again.'
        : 'Choose the connections to bring along. Passwords are not copied. ShellX asks for one when you first connect.';
  const body = (
    <>
      <p className="master-copy">
        {introduction}
      </p>
      {sources?.map((source, at) => {
        const keys = source.sessions.map((_, index) => importKey(source, index));
        const count = keys.filter((key) => chosen.has(key)).length;
        return (
          <section
            className="import-source"
            key={source.place}
            ref={at === sources.length - 1 ? lastSource : undefined}
            aria-label={source.app}
          >
            <label className="import-row import-source-head" title={source.place}>
              <input
                type="checkbox"
                checked={count > 0 && count === keys.length}
                disabled={busy || keys.length === 0}
                ref={(box) => {
                  if (box) {
                    box.indeterminate = count > 0 && count < keys.length;
                  }
                }}
                onChange={(event) => toggle(keys, event.target.checked)}
              />
              <strong>{source.app}</strong>
              <span>{`${count} of ${keys.length} chosen`}</span>
            </label>
            {source.sessions.map(({ profile, note }, index) => (
              <label className="import-row" key={keys[index]}>
                <input
                  type="checkbox"
                  checked={chosen.has(keys[index])}
                  disabled={busy}
                  onChange={(event) => toggle([keys[index]], event.target.checked)}
                />
                <span className="import-name">
                  {profile.name}
                  {profile.groupName !== source.app && <small>{profile.groupName}</small>}
                </span>
                <span className="import-address">{sessionAddress(profile)}</span>
                {present.has(keys[index]) ? (
                  <small className="import-note">{present.get(keys[index])}</small>
                ) : (
                  note && <small className="import-note is-warning">{note}</small>
                )}
              </label>
            ))}
            {source.skipped.length > 0 && (
              <details className="import-skipped">
                <summary>{`${source.skipped.length} left out`}</summary>
                <ul>
                  {source.skipped.map((entry, index) => (
                    <li key={index}>
                      {entry.name} <small>{entry.reason}</small>
                    </li>
                  ))}
                </ul>
              </details>
            )}
          </section>
        );
      })}
      {error && <div className="master-error">{error}</div>}
    </>
  );
  const actions = (
    <>
      {found && (
        <button
          className="primary-button"
          type="button"
          disabled={busy || chosen.size === 0}
          onClick={() => void importChosen()}
        >
          {chosen.size > 0 ? `Import ${connections(chosen.size)}` : 'Import'}
        </button>
      )}
      <button
        className={found || !sources ? 'secondary-button' : 'primary-button'}
        type="button"
        disabled={busy || !sources}
        onClick={() => void chooseFile()}
      >
        <FolderOpen size={14} aria-hidden="true" />
        Choose File...
      </button>
      {firstStart && (
        <button className="secondary-button" type="button" disabled={busy} onClick={onClose}>
          Skip
        </button>
      )}
    </>
  );

  if (firstStart) {
    return (
      <main className="master-gate">
        <section className="master-card import-card">
          <div className="master-card-mark">
            <img src={APP_LOGO_PUBLIC_PATH} alt="" />
          </div>
          <h1>Import Your Connections</h1>
          {body}
          <div className="master-actions">{actions}</div>
        </section>
      </main>
    );
  }
  return (
    <div className="modal-backdrop session-form-backdrop" role="dialog" aria-modal="true" aria-label="Import Connections">
      <div className="session-modal import-modal">
        <header className="modal-header">
          <h2>Import Connections</h2>
          <button type="button" className="icon-button" aria-label="Close" disabled={busy} onClick={onClose}>
            <X size={19} aria-hidden="true" />
          </button>
        </header>
        <div className="modal-body">{body}</div>
        <footer className="modal-footer">{actions}</footer>
      </div>
    </div>
  );
}

import { useId, useState, type ReactNode } from 'react';
import { createPortal } from 'react-dom';
import { X } from 'lucide-react';
import type { SFTPItem } from '../host/types';
import { compareLines, type Difference } from './sftp-file-diff';

export type SftpFileDialogKind = 'properties' | 'permissions' | 'compare';

type FileDialogProps = {
  kind: SftpFileDialogKind;
  item: SFTPItem;
  path: string;
  connectionId: string;
  serverName: string;
  remoteFiles: string[];
  preferredTarget?: string;
  onClose: () => void;
  onPermissionsChanged: () => void;
};

export function SftpFileDialog({
  kind, item, path, connectionId, serverName, remoteFiles, preferredTarget, onClose, onPermissionsChanged
}: FileDialogProps): JSX.Element {
  const titleId = useId();
  const targetsId = useId();
  const [mode, setMode] = useState((item.mode & 0o7777).toString(8).padStart(3, '0'));
  const [target, setTarget] = useState(preferredTarget ?? '');
  const [result, setResult] = useState<{ targetName: string; differences: Difference[] } | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const title = kind === 'compare' ? 'Compare files' : kind === 'permissions' ? 'Permissions' : 'Properties';
  const close = (): void => { if (!busy) onClose(); };

  const compare = async (targetPath?: string): Promise<void> => {
    if (busy) return;
    setError('');
    setBusy(true);
    try {
      const comparison = await window.shellx.sftp.compareFile(connectionId, path, targetPath);
      if (!comparison) return;
      setResult({ targetName: comparison.targetName, differences: compareLines(comparison.sourceText, comparison.targetText) });
    } catch (error) {
      setResult(null);
      setError(error instanceof Error ? error.message : 'Could not compare files.');
    } finally {
      setBusy(false);
    }
  };

  const savePermissions = async (): Promise<void> => {
    if (busy || !/^[0-7]{3,4}$/.test(mode)) return;
    setError('');
    setBusy(true);
    try {
      await window.shellx.sftp.changePermissions(connectionId, path, Number.parseInt(mode, 8));
      onPermissionsChanged();
      onClose();
    } catch (error) {
      setError(error instanceof Error ? error.message : 'Could not change permissions.');
    } finally {
      setBusy(false);
    }
  };

  const fileLocation = <p className="sftp-dialog-location"><strong>{serverName}</strong><code>{path}</code></p>;
  let content: ReactNode;
  if (kind === 'properties') {
    const fileDate = (timestamp?: number): string => timestamp ? new Date(timestamp).toLocaleString() : 'Unavailable';
    content = <dl className="sftp-file-properties">
      <dt>Type</dt><dd>{item.type === 'directory' ? 'Folder' : item.type === 'symlink' ? 'Symbolic link' : 'File'}</dd>
      <dt>Size</dt><dd>{item.size.toLocaleString()} bytes</dd>
      <dt>Modified</dt><dd>{fileDate(item.modifyTime)}</dd>
      <dt>Accessed</dt><dd>{fileDate(item.accessTime)}</dd>
      {item.createdTime && <><dt>Created</dt><dd>{fileDate(item.createdTime)}</dd></>}
      <dt>Owner</dt><dd>{item.owner || 'Unavailable'}</dd>
      <dt>Group</dt><dd>{item.group || 'Unavailable'}</dd>
      <dt>Permissions</dt><dd><code>{item.permissions} ({mode})</code></dd>
    </dl>;
  } else if (kind === 'permissions') {
    content = <form className="sftp-file-form" onSubmit={(event) => { event.preventDefault(); void savePermissions(); }}>
      <label className="field">
        <span>Octal permissions</span>
        <input autoFocus value={mode} inputMode="numeric" pattern="[0-7]{3,4}" maxLength={4} required
          onChange={(event) => setMode(event.target.value)} disabled={busy} />
        <small>Use three or four digits from 0 to 7. For example, 644 gives the owner read and write access and everyone else read access.</small>
      </label>
      {error && <p className="form-error" role="alert">{error}</p>}
      <div className="sftp-file-dialog-actions">
        <button type="button" className="secondary-button" onClick={close} disabled={busy}>Cancel</button>
        <button type="submit" className="primary-button" disabled={busy || !/^[0-7]{3,4}$/.test(mode)}>Apply permissions</button>
      </div>
    </form>;
  } else {
    content = <form className="sftp-file-form" onSubmit={(event) => { event.preventDefault(); void compare(target); }}>
      <label className="field">
        <span>Remote file path</span>
        <input autoFocus value={target} onChange={(event) => setTarget(event.target.value)} list={targetsId}
          placeholder="/path/to/another-file" disabled={busy} />
        <datalist id={targetsId}>{remoteFiles.map((file) => <option key={file} value={file} />)}</datalist>
      </label>
      <div className="sftp-file-dialog-actions">
        <button type="button" className="secondary-button" onClick={() => void compare()} disabled={busy}>Choose local file</button>
        <button type="submit" className="primary-button" disabled={busy || !target.startsWith('/') || target === path}>Compare remote file</button>
      </div>
      {busy && <p role="status">Reading files…</p>}
      {error && <p className="form-error" role="alert">{error}</p>}
      {result && (
        <div className="sftp-comparison">
          <p>Compared with <code>{result.targetName}</code></p>
          {result.differences.every((line) => line.kind === 'unchanged') ? <p role="status">No text differences found.</p> : (
            <pre className="sftp-text-diff" tabIndex={0} aria-label="Text differences">
              {result.differences.map((line, index) => (
                <span key={index} className={line.kind}>
                  {line.kind === 'removed' ? '− ' : line.kind === 'added' ? '+ ' : '  '}
                  {line.value.replace(/\n$/, '')}
                </span>
              ))}
            </pre>
          )}
        </div>
      )}
    </form>;
  }

  return createPortal(
    <div className="modal-backdrop session-form-backdrop" onClick={(event) => { if (event.target === event.currentTarget) close(); }}>
      <section className={'session-modal sftp-file-dialog' + (kind === 'compare' ? ' is-comparison' : '')}
        role="dialog" aria-modal="true" aria-labelledby={titleId}
        onKeyDown={(event) => { if (event.key === 'Escape') { event.stopPropagation(); close(); } }}>
        <header className="modal-header">
          <h2 id={titleId}>{title}</h2>
          <button type="button" className="icon-button" aria-label={'Close ' + title.toLowerCase()} onClick={close}
            disabled={busy} autoFocus={kind === 'properties'}><X size={18} aria-hidden="true" /></button>
        </header>
        <div className="modal-body">{fileLocation}{content}</div>
      </section>
    </div>,
    document.body
  );
}

import { useEffect, useRef, useState } from 'react';
import { ChevronDown, SplitSquareHorizontal, SplitSquareVertical } from 'lucide-react';
import { asksForUsername, formatEndpoint, formatSerial } from '../sessions/connection-kinds';
import type { TerminalTabState } from '../types';

/** Name, address and state of a session, at the start of the toolbar. */
export function SessionMeta({ tab, isFocused }: { tab: TerminalTabState; isFocused: boolean }): JSX.Element {
  const { localProfile, session, status } = tab;
  const user = session.username || (asksForUsername(session.connectionType) ? 'ask at connect' : '');
  const line = session.connectionType === 'serial' ? formatSerial(session.serial) : '';
  return (
    <div className="terminal-meta">
      <div className="terminal-target">
        {isFocused && <span className="terminal-active-label">{localProfile ? 'Local shell' : 'Active server'}</span>}
        <strong className="terminal-session-name" title={session.name}>{session.name}</strong>
        {!localProfile && <span className={`env-chip ${session.environment === 'prod' ? 'danger' : ''}`}>
          {session.environment.toUpperCase()}
        </span>}
      </div>
      <div className="terminal-connection-details">
        {!localProfile && <>
          <span className="terminal-session-host" title={formatEndpoint(session)}>{formatEndpoint(session)}</span>
          {(user || line) && <span className="terminal-session-user" title={user || line}>{user || line}</span>}
        </>}
        <span className={`connection-label ${status}`}>
          {localProfile && status === 'connected' ? 'running' : localProfile && status === 'disconnected' ? 'exited' : status}
        </span>
      </div>
    </div>
  );
}

export function SplitMenu({ onSplitRight, onSplitDown }: { onSplitRight: () => void; onSplitDown: () => void }): JSX.Element {
  const anchorRef = useRef<HTMLDivElement | null>(null);
  const [open, setOpen] = useState(false);

  useEffect(() => {
    if (!open) return undefined;
    const close = (event: MouseEvent): void => {
      if (!anchorRef.current?.contains(event.target as Node)) setOpen(false);
    };
    window.addEventListener('mousedown', close);
    return () => window.removeEventListener('mousedown', close);
  }, [open]);

  return (
    <div className="terminal-menu-anchor" ref={anchorRef}>
      <div className="toolbar-button-group split-button-group">
        <button
          className="split-main-action"
          onClick={onSplitRight}
          onContextMenu={(event) => {
            event.preventDefault();
            setOpen((current) => !current);
          }}
          title="Split right (Ctrl+\\)"
          type="button"
        >
          <SplitSquareHorizontal size={14} />
          <span>Split</span>
        </button>
        <button
          className="toolbar-menu-trigger"
          onClick={(event) => {
            event.stopPropagation();
            setOpen((current) => !current);
          }}
          title="Choose split direction"
          aria-label="Choose split direction"
          aria-expanded={open}
          type="button"
        >
          <ChevronDown size={12} />
        </button>
      </div>
      {open && (
        <div className="terminal-popover split-menu">
          <button
            onClick={() => {
              onSplitRight();
              setOpen(false);
            }}
            type="button"
          >
            <SplitSquareHorizontal size={13} />
            Split Right
          </button>
          <button
            onClick={() => {
              onSplitDown();
              setOpen(false);
            }}
            type="button"
          >
            <SplitSquareVertical size={13} />
            Split Down
          </button>
        </div>
      )}
    </div>
  );
}

export function isEditableElementFocused(): boolean {
  const activeElement = document.activeElement;
  return activeElement instanceof HTMLInputElement ||
    (activeElement instanceof HTMLTextAreaElement && !activeElement.classList.contains('xterm-helper-textarea')) ||
    activeElement instanceof HTMLSelectElement ||
    (activeElement instanceof HTMLElement && activeElement.isContentEditable);
}

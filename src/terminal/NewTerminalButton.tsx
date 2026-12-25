import { useEffect, useId, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { Check, ChevronDown, GitBranch, Monitor, Plus, Shield, TerminalSquare } from 'lucide-react';
import type { LocalTerminalProfile } from '../host/types';
import type { TerminalTabState } from '../types';

interface NewTerminalButtonProps {
  tabs: TerminalTabState[];
  activeTabId: string;
  onActivateTab: (tabId: string) => void;
  onNewTab: () => void;
  onNewLocalTab: (profile: LocalTerminalProfile) => void;
}

const profileIcons = { shell: TerminalSquare, git: GitBranch, windows: Monitor, wsl: TerminalSquare, admin: Shield };

export function NewTerminalButton({ tabs, activeTabId, onActivateTab, onNewTab, onNewLocalTab }: NewTerminalButtonProps): JSX.Element {
  const id = useId();
  const triggerRef = useRef<HTMLButtonElement>(null);
  const menuRef = useRef<HTMLDivElement>(null);
  const [anchor, setAnchor] = useState<DOMRect>();
  const [profiles, setProfiles] = useState<LocalTerminalProfile[]>();
  const [loadFailed, setLoadFailed] = useState(false);

  const openMenu = (): void => {
    setProfiles(undefined);
    setLoadFailed(false);
    setAnchor(triggerRef.current?.getBoundingClientRect());
  };
  const toggleMenu = (): void => {
    if (anchor) setAnchor(undefined);
    else openMenu();
  };

  useEffect(() => {
    if (!anchor) return;
    let active = true;
    void window.shellx.terminal.listLocalProfiles().then(
      (items) => { if (active) setProfiles(items); },
      () => { if (active) setLoadFailed(true); }
    );
    menuRef.current?.querySelector('button')?.focus();
    const dismiss = (): void => setAnchor(undefined);
    const dismissOutside = (event: PointerEvent): void => {
      if (event.target instanceof Node && !menuRef.current?.contains(event.target) && !triggerRef.current?.contains(event.target)) dismiss();
    };
    document.addEventListener('pointerdown', dismissOutside);
    window.addEventListener('resize', dismiss);
    return () => {
      active = false;
      document.removeEventListener('pointerdown', dismissOutside);
      window.removeEventListener('resize', dismiss);
    };
  }, [anchor]);

  const select = (action: () => void): void => {
    setAnchor(undefined);
    action();
  };

  return (
    <div className="new-terminal-controls" onContextMenu={(event) => {
      event.preventDefault();
      event.stopPropagation();
      openMenu();
    }}>
      <button className="new-tab-button" onClick={onNewTab} type="button"
        title="New Session (right-click for terminal options)" aria-label="New Session"
        onKeyDown={(event) => {
          if (event.key === 'ContextMenu' || (event.shiftKey && event.key === 'F10')) {
            event.preventDefault();
            openMenu();
          }
        }}
      >
        <Plus size={16} />
      </button>
      <button ref={triggerRef} className="new-tab-button new-terminal-options" type="button"
        title="Terminal options" aria-label="Terminal options" aria-haspopup="menu"
        aria-expanded={Boolean(anchor)} aria-controls={anchor ? id : undefined} onClick={toggleMenu}
      >
        <ChevronDown size={13} />
      </button>
      {anchor && createPortal(
        <div ref={menuRef} id={id} className="terminal-tab-context-menu new-terminal-menu" role="menu"
          aria-label="Terminal options" style={{ top: anchor.bottom + 4, right: Math.max(8, window.innerWidth - anchor.right), maxHeight: window.innerHeight - anchor.bottom - 12 }}
          onKeyDown={(event) => {
            if (event.key === 'Escape') {
              event.stopPropagation();
              setAnchor(undefined);
              triggerRef.current?.focus();
              return;
            }
            if (event.key === 'Tab') {
              setAnchor(undefined);
              triggerRef.current?.focus();
              return;
            }
            if (!['ArrowUp', 'ArrowDown', 'Home', 'End'].includes(event.key)) return;
            event.preventDefault();
            event.stopPropagation();
            const buttons = Array.from(event.currentTarget.querySelectorAll('button'));
            const at = buttons.indexOf(document.activeElement as HTMLButtonElement);
            if (event.key === 'Home') buttons[0]?.focus();
            else if (event.key === 'End') buttons.at(-1)?.focus();
            else buttons[(at + buttons.length + (event.key === 'ArrowDown' ? 1 : -1)) % buttons.length]?.focus();
          }}
        >
          {tabs.length > 0 && (
            <div role="group" aria-label="Jump to tab">
              <div className="tab-menu-heading">Jump to tab</div>
              {tabs.map((tab, index) => (
                <button key={tab.id} role="menuitemradio" aria-checked={tab.id === activeTabId}
                  title={tab.title} type="button" onClick={() => select(() => onActivateTab(tab.id))}
                >
                  <TerminalSquare size={14} />
                  <span className="new-terminal-item-label">{index + 1}. {tab.title}</span>
                  {tab.id === activeTabId && <Check size={13} className="new-terminal-item-detail" />}
                </button>
              ))}
            </div>
          )}
          <div role="group" aria-label="Start new tab">
            <div className="tab-menu-heading">Start new tab</div>
            <button role="menuitem" type="button" onClick={() => select(onNewTab)}>
              <Plus size={14} /> New Session
            </button>
            {profiles?.map((profile) => {
              const Icon = profileIcons[profile.kind];
              return (
                <button key={profile.id} role="menuitem" title={profile.label} type="button"
                  onClick={() => select(() => onNewLocalTab(profile))}
                >
                  <Icon size={14} />
                  <span className="new-terminal-item-label">{profile.label}</span>
                  {profile.bundled && <small className="new-terminal-item-detail">Bundled</small>}
                  {profile.kind === 'wsl' && profile.id !== 'wsl' && <small className="new-terminal-item-detail">WSL</small>}
                </button>
              );
            })}
            {(loadFailed || !profiles || profiles.length === 0) && (
              <div className="new-terminal-menu-status" role="status">
                {loadFailed ? 'Could not detect local shells' : profiles ? 'No local shells available' : 'Detecting local shells…'}
              </div>
            )}
          </div>
        </div>, document.body
      )}
    </div>
  );
}

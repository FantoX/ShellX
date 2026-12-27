import { useEffect, useRef, useState } from 'react';
import { Check, Command, PanelBottom, PanelLeft, Plus, Settings } from 'lucide-react';
import { APP_LOGO_PUBLIC_PATH, APP_NAME } from '../branding';
import type { ActivityId } from '../types';
import { updateLabel, updateStatus, type UpdateState } from '../updates/updates';
import { WindowControls } from './WindowControls';

export interface ViewActivityOption {
  id: ActivityId;
  label: string;
  visible: boolean;
  fixed?: boolean;
}

interface TitleBarProps {
  onOpenPalette: () => void;
  onNewSession: () => void;
  onOpenSettings: () => void;
  onOpenAbout: () => void;
  update: UpdateState;
  onUpdate: () => void;
  sidebarVisible: boolean;
  bottomPanelVisible: boolean;
  onToggleSidebar: () => void;
  onToggleBottomPanel: () => void;
  viewActivityOptions: ViewActivityOption[];
  onToggleActivityVisibility: (activityId: ActivityId) => void;
}

export function TitleBar({
  onOpenPalette,
  onNewSession,
  onOpenSettings,
  onOpenAbout,
  update,
  onUpdate,
  sidebarVisible,
  bottomPanelVisible,
  onToggleSidebar,
  onToggleBottomPanel,
  viewActivityOptions,
  onToggleActivityVisibility
}: TitleBarProps): JSX.Element {
  const [viewMenuOpen, setViewMenuOpen] = useState(false);
  const viewMenuRef = useRef<HTMLDivElement>(null);
  const updateText = updateLabel(update);

  useEffect(() => {
    if (!viewMenuOpen) {
      return undefined;
    }

    const closeOnOutsideClick = (event: MouseEvent): void => {
      if (!viewMenuRef.current?.contains(event.target as Node)) {
        setViewMenuOpen(false);
      }
    };

    const closeOnEscape = (event: KeyboardEvent): void => {
      if (event.key === 'Escape') {
        setViewMenuOpen(false);
      }
    };

    document.addEventListener('mousedown', closeOnOutsideClick);
    document.addEventListener('keydown', closeOnEscape);
    return () => {
      document.removeEventListener('mousedown', closeOnOutsideClick);
      document.removeEventListener('keydown', closeOnEscape);
    };
  }, [viewMenuOpen]);

  return (
    <header className="title-bar">
      <div className="title-left">
        <div className="brand-mark" aria-label={APP_NAME}>
          <img src={APP_LOGO_PUBLIC_PATH} alt="" />
          <span>{APP_NAME}</span>
        </div>
        <nav className="app-menu" aria-label="Application menu">
          <button type="button" title="New connection (Ctrl+N)" onClick={onNewSession}>
            File
          </button>
          <div className="title-menu-wrap" ref={viewMenuRef}>
            <button
              className={viewMenuOpen ? 'is-open' : ''}
              title="Choose visible sidebar tabs"
              onClick={() => setViewMenuOpen((open) => !open)}
              type="button"
            >
              View
            </button>
            {viewMenuOpen && (
              <div className="title-view-menu" role="menu" aria-label="Visible sidebar tabs">
                <div className="title-view-menu-heading">Activity tabs</div>
                {viewActivityOptions.map((option) => (
                  <button
                    key={option.id}
                    className={option.fixed ? 'is-fixed' : ''}
                    disabled={option.fixed}
                    onClick={() => {
                      onToggleActivityVisibility(option.id);
                    }}
                    role="menuitemcheckbox"
                    aria-checked={option.visible}
                    type="button"
                  >
                    <span className={`view-check ${option.visible ? 'is-visible' : ''}`}>
                      {option.visible && <Check size={13} />}
                    </span>
                    <span>{option.label}</span>
                    {option.fixed && <span className="fixed-label">Fixed</span>}
                  </button>
                ))}
              </div>
            )}
          </div>
          <button type="button" title="Help and keyboard shortcuts" onClick={onOpenPalette}>
            Help
          </button>
          <button type="button" title="About ShellX and developer information" onClick={onOpenAbout}>
            About
          </button>
        </nav>
      </div>
      <div className="title-actions">
        {updateText && (
          <button
            type="button"
            className="title-update"
            title={updateStatus(update)}
            disabled={update.step !== 'idle'}
            onClick={onUpdate}
          >
            {updateText}
          </button>
        )}
        <button
          type="button"
          className="title-search"
          onClick={onOpenPalette}
          title="Open command palette (Ctrl+Shift+P)"
        >
          <Command size={15} />
          <span>Search commands...</span>
          <kbd>Ctrl Shift P</kbd>
        </button>
        <button
          type="button"
          className="icon-button"
          title="New connection (Ctrl+N)"
          aria-label="New connection"
          onClick={onNewSession}
        >
          <Plus size={17} />
        </button>
        <button
          type="button"
          className="icon-button"
          title="Settings"
          aria-label="Open settings"
          onClick={onOpenSettings}
        >
          <Settings size={17} />
        </button>
        <div className="title-layout-controls" role="group" aria-label="Workspace layout">
          <button
            type="button"
            className="icon-button"
            title="Toggle left sidebar (Ctrl+B)"
            aria-label="Toggle left sidebar"
            aria-pressed={sidebarVisible}
            onClick={onToggleSidebar}
          >
            <PanelLeft size={17} aria-hidden="true" />
          </button>
          <button
            type="button"
            className="icon-button"
            title="Toggle bottom panel (Ctrl+`)"
            aria-label="Toggle bottom panel"
            aria-pressed={bottomPanelVisible}
            onClick={onToggleBottomPanel}
          >
            <PanelBottom size={17} aria-hidden="true" />
          </button>
        </div>
      </div>
      <WindowControls />
    </header>
  );
}

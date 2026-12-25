import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import type { PointerEvent as ReactPointerEvent } from 'react';
import { Plus, TerminalSquare, X } from 'lucide-react';
import type { LocalTerminalProfile } from '../host/types';
import { isDesktop } from '../sessions/connection-kinds';
import type { ReportTerminalDirectory, TerminalTabState } from '../types';
import { SessionPane } from './SessionPane';
import { TerminalTabBar } from './TerminalTabBar';
import type { TabMovePosition } from './TerminalTabBar';

type SplitDirection = 'horizontal' | 'vertical';

interface WorkspacePaneSlot {
  id: string;
  tabId: string;
  size: number;
  closeTabOnPaneClose?: boolean;
}

interface SplitLayoutState {
  direction: SplitDirection;
  panes: WorkspacePaneSlot[];
  focusedPaneId: string;
}

interface TerminalWorkspaceProps {
  tabs: TerminalTabState[];
  activeTabId: string;
  isWorkspaceVisible: boolean;
  isBulkMode?: boolean;
  bulkSelectedConnectionIds?: string[];
  fontSize: number;
  onFontSizeChange: (size: number) => void;
  sftpOpen: boolean;
  onToggleSftp: (tabId: string) => void;
  onTerminalDirectory: ReportTerminalDirectory;
  onActivateTab: (tabId: string) => void;
  onCloseTab: (tabId: string) => void;
  onMoveTab: (draggedTabId: string, targetTabId: string, position: TabMovePosition) => void;
  onNewTab: () => void;
  onNewLocalTab: (profile: LocalTerminalProfile) => void;
  onReconnect: (tabId: string) => void;
  onDuplicateTab: (tabId: string) => void;
  onCopyTabLabel: (tabId: string) => void;
  onCopyTabLog: (tabId: string) => void;
  onSaveTabLog: (tabId: string) => void;
  onCreateSplitTab: (sourceTabId: string) => string | undefined;
  getTerminalReplayText: (tabId: string) => string;
  onToggleKeepalive: (tabId: string) => void;
  onSetKeepaliveInterval: (tabId: string, intervalSeconds: number | null) => void;
  onCommandSubmitted: (command: string, tab: TerminalTabState) => void;
}

export function TerminalWorkspace({
  tabs,
  activeTabId,
  isWorkspaceVisible,
  isBulkMode = false,
  bulkSelectedConnectionIds = [],
  fontSize,
  onFontSizeChange,
  sftpOpen,
  onToggleSftp,
  onTerminalDirectory,
  onActivateTab,
  onCloseTab,
  onMoveTab,
  onNewTab,
  onNewLocalTab,
  onReconnect,
  onDuplicateTab,
  onCopyTabLabel,
  onCopyTabLog,
  onSaveTabLog,
  onCreateSplitTab,
  getTerminalReplayText,
  onToggleKeepalive,
  onSetKeepaliveInterval,
  onCommandSubmitted
}: TerminalWorkspaceProps): JSX.Element {
  const activeTab = tabs.find((tab) => tab.id === activeTabId) ?? tabs[0];
  const [splitLayout, setSplitLayout] = useState<SplitLayoutState | null>(null);
  const chordTimerRef = useRef<number | undefined>(undefined);

  const tabsById = useMemo(() => new Map(tabs.map((tab) => [tab.id, tab])), [tabs]);
  const bulkSelectedConnectionIdSet = useMemo(() => new Set(bulkSelectedConnectionIds), [bulkSelectedConnectionIds]);
  const bulkTabs = useMemo(
    () => (
      isBulkMode
        ? tabs.filter((tab) => tab.connectionId && bulkSelectedConnectionIdSet.has(tab.connectionId))
        : []
    ),
    [bulkSelectedConnectionIdSet, isBulkMode, tabs]
  );

  const focusPane = useCallback(
    (paneId: string, tabId: string): void => {
      setSplitLayout((current) => current && current.focusedPaneId !== paneId ? { ...current, focusedPaneId: paneId } : current);
      onActivateTab(tabId);
    },
    [onActivateTab]
  );

  const closePane = useCallback(
    (paneId: string): void => {
      if (!splitLayout) {
        return;
      }

      const removedPane = splitLayout.panes.find((pane) => pane.id === paneId);
      const remaining = splitLayout.panes.filter((pane) => pane.id !== paneId);
      if (!removedPane || remaining.length === 0) {
        return;
      }

      const nextFocusedPane = remaining.find((pane) => pane.id === splitLayout.focusedPaneId) ?? remaining[0];
      onActivateTab(nextFocusedPane.tabId);
      setSplitLayout(
        remaining.length <= 1
          ? null
          : {
              ...splitLayout,
              panes: remaining.map((pane) => ({ ...pane, size: 100 / remaining.length })),
              focusedPaneId: nextFocusedPane.id
            }
      );
      if (removedPane.closeTabOnPaneClose) {
        onCloseTab(removedPane.tabId);
      }
    },
    [onActivateTab, onCloseTab, splitLayout]
  );

  const splitActivePane = useCallback(
    (direction: SplitDirection): void => {
      const activeSourceTab = tabsById.get(activeTabId);
      if (!activeSourceTab) {
        return;
      }

      const focusedPane = splitLayout?.panes.find((pane) => pane.id === splitLayout.focusedPaneId);
      const sourceTabId = focusedPane?.tabId ?? activeSourceTab.id;
      const sourceTab = tabsById.get(sourceTabId) ?? activeSourceTab;
      const tabIdsAlreadyInSplit = new Set(splitLayout?.panes.map((pane) => pane.tabId) ?? [sourceTab.id]);
      const existingCompanionTabId = findNextSplitCompanionTabId(tabs, sourceTab.id, tabIdsAlreadyInSplit);
      // Windows lets one account sign in once, so a copy would take the desktop away from this tab.
      const canCopy = !isDesktop(sourceTab.session.connectionType);
      const companionTabId = existingCompanionTabId ?? (canCopy ? onCreateSplitTab(sourceTab.id) : undefined);
      if (!companionTabId) {
        return;
      }

      const companionPane: WorkspacePaneSlot = {
        id: `pane-${crypto.randomUUID()}`,
        tabId: companionTabId,
        size: 50,
        closeTabOnPaneClose: !existingCompanionTabId
      };
      const sourcePane: WorkspacePaneSlot = focusedPane
        ? { ...focusedPane, size: 50 }
        : {
            id: `pane-${crypto.randomUUID()}`,
            tabId: sourceTab.id,
            size: 50,
            closeTabOnPaneClose: false
          };
      const replacedSplitTabs =
        splitLayout?.panes
          .filter((pane) => pane.id !== sourcePane.id && pane.closeTabOnPaneClose && pane.tabId !== companionPane.tabId)
          .map((pane) => pane.tabId) ?? [];

      setSplitLayout({
        direction,
        focusedPaneId: sourcePane.id,
        panes: [sourcePane, companionPane]
      });
      onActivateTab(sourcePane.tabId);
      for (const tabId of replacedSplitTabs) {
        onCloseTab(tabId);
      }
    },
    [activeTabId, onActivateTab, onCloseTab, onCreateSplitTab, splitLayout, tabs, tabsById]
  );

  const startSplitResize = useCallback((event: ReactPointerEvent<HTMLDivElement>): void => {
    if (!splitLayout || splitLayout.panes.length !== 2) {
      return;
    }

    const container = event.currentTarget.parentElement;
    if (!container) {
      return;
    }

    event.currentTarget.setPointerCapture(event.pointerId);
    const bounds = container.getBoundingClientRect();
    const direction = splitLayout.direction;

    const move = (moveEvent: PointerEvent): void => {
      const rawPercent =
        direction === 'horizontal'
          ? ((moveEvent.clientX - bounds.left) / bounds.width) * 100
          : ((moveEvent.clientY - bounds.top) / bounds.height) * 100;
      const firstSize = Math.min(78, Math.max(22, rawPercent));
      setSplitLayout((current) =>
        current && current.panes.length === 2
          ? {
              ...current,
              panes: [
                { ...current.panes[0], size: firstSize },
                { ...current.panes[1], size: 100 - firstSize }
              ]
            }
          : current
      );
    };

    const stop = (): void => {
      window.removeEventListener('pointermove', move);
      window.removeEventListener('pointerup', stop);
    };

    window.addEventListener('pointermove', move);
    window.addEventListener('pointerup', stop);
  }, [splitLayout]);

  useLayoutEffect(() => {
    setSplitLayout((current) => {
      if (!current) {
        return current;
      }

      const availablePanes = current.panes.filter((pane) => tabsById.has(pane.tabId));
      if (availablePanes.length <= 1) {
        return null;
      }

      const activePane = availablePanes.find((pane) => pane.tabId === activeTabId);
      const focusedPaneId = activePane?.id ?? availablePanes.find((pane) => pane.id === current.focusedPaneId)?.id ?? availablePanes[0].id;
      const nextPanes = !activePane && tabsById.has(activeTabId)
        ? availablePanes.map((pane) => pane.id === focusedPaneId ? { ...pane, tabId: activeTabId } : pane)
        : availablePanes;
      if (focusedPaneId === current.focusedPaneId && nextPanes.length === current.panes.length &&
          nextPanes.every((pane, index) => pane === current.panes[index])) {
        return current;
      }

      return { ...current, panes: nextPanes, focusedPaneId };
    });
  }, [activeTabId, tabsById]);

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent): void => {
      const commandKey = event.ctrlKey || event.metaKey;
      if (!commandKey) {
        return;
      }

      if (event.key.toLowerCase() === 'k') {
        if (chordTimerRef.current) {
          window.clearTimeout(chordTimerRef.current);
        }
        chordTimerRef.current = window.setTimeout(() => {
          chordTimerRef.current = undefined;
        }, 1600);
        return;
      }

      if (event.key === '\\') {
        event.preventDefault();
        const splitDown = Boolean(chordTimerRef.current);
        if (chordTimerRef.current) {
          window.clearTimeout(chordTimerRef.current);
          chordTimerRef.current = undefined;
        }
        splitActivePane(splitDown ? 'vertical' : 'horizontal');
      }
    };

    window.addEventListener('keydown', onKeyDown);
    return () => {
      window.removeEventListener('keydown', onKeyDown);
      if (chordTimerRef.current) {
        window.clearTimeout(chordTimerRef.current);
      }
    };
  }, [splitActivePane]);

  const tabBar = (
    <TerminalTabBar tabs={tabs} activeTabId={activeTab?.id ?? ''} onActivateTab={onActivateTab} onCloseTab={onCloseTab}
      onMoveTab={onMoveTab} onNewTab={onNewTab} onNewLocalTab={onNewLocalTab} onReconnect={onReconnect} onDuplicateTab={onDuplicateTab}
      onCopyTabLabel={onCopyTabLabel} onCopyTabLog={onCopyTabLog} onSaveTabLog={onSaveTabLog} />
  );

  if (!activeTab) {
    return (
      <section className="terminal-workspace">
        {tabBar}
        <div className="empty-workspace">
          <div className="empty-panel">
            <div className="empty-terminal-icon" aria-hidden="true">
              <TerminalSquare size={24} strokeWidth={1.5} />
            </div>
            <h1>No terminal tabs</h1>
            <p>Use Terminal options to open a local shell, or create a session to connect to a server.</p>
            <button className="primary-button" onClick={onNewTab}>
              <Plus size={16} />
              New Session
            </button>
          </div>
        </div>
      </section>
    );
  }

  const visibleSplitPanes = splitLayout?.panes
    .map((pane) => ({ ...pane, tab: tabsById.get(pane.tabId) }))
    .filter((pane): pane is WorkspacePaneSlot & { tab: TerminalTabState } => Boolean(pane.tab));

  let renderedSplitLayout:
    | {
        layout: SplitLayoutState;
        firstPane: WorkspacePaneSlot & { tab: TerminalTabState };
        secondPane: WorkspacePaneSlot & { tab: TerminalTabState };
      }
    | null = null;

  if (splitLayout && visibleSplitPanes && visibleSplitPanes.length > 1) {
    const [firstPane, secondPane] = visibleSplitPanes;
    if (firstPane && secondPane) {
      renderedSplitLayout = { layout: splitLayout, firstPane, secondPane };
    }
  }

  if (isBulkMode && bulkTabs.length > 0 && !activeTab.localProfile) {
    return (
      <section className="terminal-workspace is-bulk-mode">
        {tabBar}
        <div className="terminal-bulk-header">
          <span>Bulk Execution Mode - {bulkTabs.length} Live Terminals</span>
        </div>
        <div className="terminal-bulk-grid" style={{
          gridTemplateColumns: `repeat(auto-fit, minmax(${Math.max(300, 100 / Math.ceil(Math.sqrt(bulkTabs.length)) - 2)}%, 1fr))`
        }}>
          {bulkTabs.map((tab) => (
            <div key={tab.id} className="terminal-bulk-slot">
              <div className="terminal-bulk-slot-header">
                <strong>{tab.title}</strong>
                <small>{tab.session.host}</small>
              </div>
              <SessionPane
                tab={tab}
                isVisible={isWorkspaceVisible}
                isFocused={false}
                getInitialOutput={() => getTerminalReplayText(tab.id)}
                fontSize={Math.max(10, fontSize - 2)}
                onFontSizeChange={onFontSizeChange}
                sftpOpen={sftpOpen}
                onToggleSftp={onToggleSftp}
                onTerminalDirectory={onTerminalDirectory}
                onReconnect={() => onReconnect(tab.id)}
                onSplitRight={() => {}}
                onSplitDown={() => {}}
                onToggleKeepalive={() => onToggleKeepalive(tab.id)}
                onSetKeepaliveInterval={(interval) => onSetKeepaliveInterval(tab.id, interval)}
                onCommandSubmitted={(command) => onCommandSubmitted(command, tab)}
              />
            </div>
          ))}
        </div>
      </section>
    );
  }

  return (
    <section className="terminal-workspace">
      {tabBar}
      {renderedSplitLayout ? (
        <div
          className={`terminal-split-layout is-${renderedSplitLayout.layout.direction}`}
          style={{
            gridTemplateColumns:
              renderedSplitLayout.layout.direction === 'horizontal'
                ? `${renderedSplitLayout.firstPane.size}% 8px ${renderedSplitLayout.secondPane.size}%`
                : undefined,
            gridTemplateRows:
              renderedSplitLayout.layout.direction === 'vertical'
                ? `${renderedSplitLayout.firstPane.size}% 8px ${renderedSplitLayout.secondPane.size}%`
                : undefined
          }}
        >
          <div
            className={`terminal-split-slot ${
              renderedSplitLayout.layout.focusedPaneId === renderedSplitLayout.firstPane.id ? 'is-focused' : ''
            }`}
          >
            <SplitPaneTabHeader
              pane={renderedSplitLayout.firstPane}
              focused={renderedSplitLayout.layout.focusedPaneId === renderedSplitLayout.firstPane.id}
              onFocus={() => focusPane(renderedSplitLayout.firstPane.id, renderedSplitLayout.firstPane.tab.id)}
              onClose={() => closePane(renderedSplitLayout.firstPane.id)}
            />
            <div className="terminal-split-pane-body">
              <SessionPane
                key={renderedSplitLayout.firstPane.tab.id}
                tab={renderedSplitLayout.firstPane.tab}
                isVisible={isWorkspaceVisible}
                isFocused={isWorkspaceVisible && renderedSplitLayout.layout.focusedPaneId === renderedSplitLayout.firstPane.id}
                isSplitPane
                getInitialOutput={() => getTerminalReplayText(renderedSplitLayout.firstPane.tab.id)}
                fontSize={fontSize}
                onFontSizeChange={onFontSizeChange}
                sftpOpen={sftpOpen}
                onToggleSftp={onToggleSftp}
                onTerminalDirectory={onTerminalDirectory}
                onReconnect={() => onReconnect(renderedSplitLayout.firstPane.tab.id)}
                onSplitRight={() => splitActivePane('horizontal')}
                onSplitDown={() => splitActivePane('vertical')}
                onFocusPane={() => focusPane(renderedSplitLayout.firstPane.id, renderedSplitLayout.firstPane.tab.id)}
                onToggleKeepalive={() => onToggleKeepalive(renderedSplitLayout.firstPane.tab.id)}
                onSetKeepaliveInterval={(interval) => onSetKeepaliveInterval(renderedSplitLayout.firstPane.tab.id, interval)}
                onCommandSubmitted={(command) => onCommandSubmitted(command, renderedSplitLayout.firstPane.tab)}
              />
            </div>
          </div>
          <div
            className={`terminal-split-divider is-${renderedSplitLayout.layout.direction}`}
            onPointerDown={startSplitResize}
            role="separator"
            aria-orientation={renderedSplitLayout.layout.direction === 'horizontal' ? 'vertical' : 'horizontal'}
          />
          <div
            className={`terminal-split-slot ${
              renderedSplitLayout.layout.focusedPaneId === renderedSplitLayout.secondPane.id ? 'is-focused' : ''
            }`}
          >
            <SplitPaneTabHeader
              pane={renderedSplitLayout.secondPane}
              focused={renderedSplitLayout.layout.focusedPaneId === renderedSplitLayout.secondPane.id}
              onFocus={() => focusPane(renderedSplitLayout.secondPane.id, renderedSplitLayout.secondPane.tab.id)}
              onClose={() => closePane(renderedSplitLayout.secondPane.id)}
            />
            <div className="terminal-split-pane-body">
              <SessionPane
                key={renderedSplitLayout.secondPane.tab.id}
                tab={renderedSplitLayout.secondPane.tab}
                isVisible={isWorkspaceVisible}
                isFocused={isWorkspaceVisible && renderedSplitLayout.layout.focusedPaneId === renderedSplitLayout.secondPane.id}
                isSplitPane
                getInitialOutput={() => getTerminalReplayText(renderedSplitLayout.secondPane.tab.id)}
                fontSize={fontSize}
                onFontSizeChange={onFontSizeChange}
                sftpOpen={sftpOpen}
                onToggleSftp={onToggleSftp}
                onTerminalDirectory={onTerminalDirectory}
                onReconnect={() => onReconnect(renderedSplitLayout.secondPane.tab.id)}
                onSplitRight={() => splitActivePane('horizontal')}
                onSplitDown={() => splitActivePane('vertical')}
                onFocusPane={() => focusPane(renderedSplitLayout.secondPane.id, renderedSplitLayout.secondPane.tab.id)}
                onToggleKeepalive={() => onToggleKeepalive(renderedSplitLayout.secondPane.tab.id)}
                onSetKeepaliveInterval={(interval) => onSetKeepaliveInterval(renderedSplitLayout.secondPane.tab.id, interval)}
                onCommandSubmitted={(command) => onCommandSubmitted(command, renderedSplitLayout.secondPane.tab)}
              />
            </div>
          </div>
        </div>
      ) : (
        <div className="terminal-stack">
          {tabs.map((tab) => (
            <SessionPane
              key={tab.id}
              tab={tab}
              isVisible={isWorkspaceVisible && tab.id === activeTab.id}
              isFocused={isWorkspaceVisible && tab.id === activeTab.id}
              getInitialOutput={() => getTerminalReplayText(tab.id)}
              fontSize={fontSize}
              onFontSizeChange={onFontSizeChange}
              sftpOpen={sftpOpen}
              onToggleSftp={onToggleSftp}
              onTerminalDirectory={onTerminalDirectory}
              onReconnect={() => onReconnect(tab.id)}
              onSplitRight={() => splitActivePane('horizontal')}
              onSplitDown={() => splitActivePane('vertical')}
              onToggleKeepalive={() => onToggleKeepalive(tab.id)}
              onSetKeepaliveInterval={(interval) => onSetKeepaliveInterval(tab.id, interval)}
              onCommandSubmitted={(command) => onCommandSubmitted(command, tab)}
            />
          ))}
        </div>
      )}
    </section>
  );
}

function SplitPaneTabHeader({
  pane,
  focused,
  onFocus,
  onClose
}: {
  pane: WorkspacePaneSlot & { tab: TerminalTabState };
  focused: boolean;
  onFocus: () => void;
  onClose: () => void;
}): JSX.Element {
  return (
    <div className={`terminal-split-group-tabs ${focused ? 'is-focused' : ''}`}>
      <button
        className={`split-group-tab ${focused ? 'is-active' : ''}`}
        onClick={onFocus}
        title={pane.tab.title}
        aria-current={focused ? 'true' : undefined}
        type="button"
      >
        <TerminalSquare size={14} />
        <span>{pane.tab.title}</span>
        <span className={`connection-dot ${pane.tab.status}`} />
      </button>
      <button className="split-group-close" onClick={onClose} title="Close split pane" aria-label="Close split pane" type="button">
        <X size={14} />
      </button>
    </div>
  );
}

function findNextSplitCompanionTabId(
  tabs: TerminalTabState[],
  sourceTabId: string,
  excludedTabIds: Set<string>
): string | undefined {
  if (tabs.length < 2) {
    return undefined;
  }

  const sourceIndex = Math.max(0, tabs.findIndex((tab) => tab.id === sourceTabId));
  for (let offset = 1; offset < tabs.length; offset += 1) {
    const candidate = tabs[(sourceIndex + offset) % tabs.length];
    if (candidate && candidate.id !== sourceTabId && !excludedTabIds.has(candidate.id)) {
      return candidate.id;
    }
  }

  return undefined;
}

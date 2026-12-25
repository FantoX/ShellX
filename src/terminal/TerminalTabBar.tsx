import { useCallback, useEffect, useRef, useState } from 'react';
import type { PointerEvent as ReactPointerEvent, WheelEvent } from 'react';
import { ChevronLeft, ChevronRight, ClipboardCopy, Copy, Download, FileText, RotateCcw, TerminalSquare, X } from 'lucide-react';
import { ConnectionIcon } from '../sessions/ConnectionIcon';
import { connectionLabel, isDesktop } from '../sessions/connection-kinds';
import type { LocalTerminalProfile } from '../host/types';
import type { TerminalTabState } from '../types';
import { NewTerminalButton } from './NewTerminalButton';

export type TabMovePosition = 'before' | 'after';

interface TerminalTabBarProps {
  tabs: TerminalTabState[];
  activeTabId: string;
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
}

interface TabPointerDragState {
  tabId: string;
  pointerId: number;
  startX: number;
  startY: number;
  dragging: boolean;
}

export function TerminalTabBar({
  tabs,
  activeTabId,
  onActivateTab,
  onCloseTab,
  onMoveTab,
  onNewTab,
  onNewLocalTab,
  onReconnect,
  onDuplicateTab,
  onCopyTabLabel,
  onCopyTabLog,
  onSaveTabLog
}: TerminalTabBarProps): JSX.Element {
  const scrollRef = useRef<HTMLDivElement | null>(null);
  const activeTabRef = useRef<HTMLButtonElement | null>(null);
  const tabElementRefs = useRef(new Map<string, HTMLButtonElement>());
  const pointerDragRef = useRef<TabPointerDragState | null>(null);
  const dropTargetRef = useRef<{ tabId: string; position: TabMovePosition } | undefined>(undefined);
  const suppressClickRef = useRef(false);
  const [scrollState, setScrollState] = useState({ canScrollLeft: false, canScrollRight: false });
  const [draggedTabId, setDraggedTabId] = useState<string>();
  const [dropTarget, setDropTarget] = useState<{ tabId: string; position: TabMovePosition }>();
  const [tabMenu, setTabMenu] = useState<{ tabId: string; x: number; y: number }>();

  const updateScrollState = useCallback((): void => {
    const scroller = scrollRef.current;
    if (!scroller) {
      return;
    }

    const maxScrollLeft = scroller.scrollWidth - scroller.clientWidth;
    setScrollState({
      canScrollLeft: scroller.scrollLeft > 1,
      canScrollRight: scroller.scrollLeft < maxScrollLeft - 1
    });
  }, []);

  const scrollTabs = useCallback(
    (direction: -1 | 1): void => {
      const scroller = scrollRef.current;
      if (!scroller) {
        return;
      }

      scroller.scrollBy({
        left: direction * Math.max(180, Math.floor(scroller.clientWidth * 0.7)),
        behavior: 'smooth'
      });
      window.setTimeout(updateScrollState, 180);
    },
    [updateScrollState]
  );

  const handleWheel = useCallback(
    (event: WheelEvent<HTMLDivElement>): void => {
      const scroller = scrollRef.current;
      if (!scroller) {
        return;
      }

      const delta = Math.abs(event.deltaX) > Math.abs(event.deltaY) ? event.deltaX : event.deltaY;
      if (delta === 0 || scroller.scrollWidth <= scroller.clientWidth) {
        return;
      }

      event.preventDefault();
      scroller.scrollLeft += delta;
      requestAnimationFrame(updateScrollState);
    },
    [updateScrollState]
  );

  const activateTab = useCallback(
    (tabId: string): void => {
      if (suppressClickRef.current) {
        return;
      }
      setTabMenu(undefined);
      onActivateTab(tabId);
    },
    [onActivateTab]
  );

  const clearTabDrag = useCallback((): void => {
    dropTargetRef.current = undefined;
    setDraggedTabId(undefined);
    setDropTarget(undefined);
  }, []);

  const updateDropTargetAt = useCallback(
    (clientX: number): void => {
      const dragState = pointerDragRef.current;
      if (!dragState?.dragging) {
        return;
      }

      const tabRects = tabs
        .map((tab) => {
          const element = tabElementRefs.current.get(tab.id);
          return element ? { id: tab.id, rect: element.getBoundingClientRect() } : undefined;
        })
        .filter((item): item is { id: string; rect: DOMRect } => Boolean(item));

      const otherTabRects = tabRects.filter((item) => item.id !== dragState.tabId);
      if (otherTabRects.length === 0) {
        return;
      }

      const insertionIndex = otherTabRects.findIndex((item) => clientX < item.rect.left + item.rect.width / 2);
      let target: { id: string; rect: DOMRect };
      let position: TabMovePosition;

      if (insertionIndex === -1) {
        target = otherTabRects[otherTabRects.length - 1];
        position = 'after';
      } else {
        target = otherTabRects[insertionIndex];
        position = 'before';
      }

      const nextDropTarget = { tabId: target.id, position };
      dropTargetRef.current = nextDropTarget;
      setDropTarget(nextDropTarget);
    },
    [tabs]
  );

  const handleTabPointerDown = useCallback((event: ReactPointerEvent<HTMLButtonElement>, tabId: string): void => {
    const target = event.target as HTMLElement;
    if (event.button !== 0 || target.closest('.tab-close, .tab-reconnect')) {
      return;
    }

    pointerDragRef.current = {
      tabId,
      pointerId: event.pointerId,
      startX: event.clientX,
      startY: event.clientY,
      dragging: false
    };
    event.currentTarget.setPointerCapture(event.pointerId);
  }, []);

  const handleTabPointerMove = useCallback(
    (event: ReactPointerEvent<HTMLButtonElement>): void => {
      const dragState = pointerDragRef.current;
      if (!dragState || dragState.pointerId !== event.pointerId) {
        return;
      }

      const deltaX = event.clientX - dragState.startX;
      const deltaY = event.clientY - dragState.startY;
      if (!dragState.dragging && Math.hypot(deltaX, deltaY) > 4) {
        dragState.dragging = true;
        suppressClickRef.current = true;
        setDraggedTabId(dragState.tabId);
      }

      if (!dragState.dragging) {
        return;
      }

      event.preventDefault();

      const scroller = scrollRef.current;
      if (scroller) {
        const scrollRect = scroller.getBoundingClientRect();
        if (event.clientX < scrollRect.left + 38) {
          scroller.scrollLeft -= 22;
        }
        if (event.clientX > scrollRect.right - 38) {
          scroller.scrollLeft += 22;
        }
      }

      updateDropTargetAt(event.clientX);
      requestAnimationFrame(updateScrollState);
    },
    [updateDropTargetAt, updateScrollState]
  );

  const handleTabPointerEnd = useCallback(
    (event: ReactPointerEvent<HTMLButtonElement>): void => {
      const dragState = pointerDragRef.current;
      if (!dragState || dragState.pointerId !== event.pointerId) {
        return;
      }

      if (event.currentTarget.hasPointerCapture(event.pointerId)) {
        event.currentTarget.releasePointerCapture(event.pointerId);
      }

      const wasDragging = dragState.dragging;
      const finalDropTarget = dropTargetRef.current;
      if (wasDragging && finalDropTarget) {
        onMoveTab(dragState.tabId, finalDropTarget.tabId, finalDropTarget.position);
      }

      pointerDragRef.current = null;
      clearTabDrag();
      updateScrollState();

      if (wasDragging) {
        window.setTimeout(() => {
          suppressClickRef.current = false;
        }, 0);
      }
    },
    [clearTabDrag, onMoveTab, updateScrollState]
  );

  useEffect(() => {
    updateScrollState();
    activeTabRef.current?.scrollIntoView({ block: 'nearest', inline: 'nearest' });
    requestAnimationFrame(updateScrollState);
  }, [activeTabId, tabs.length, updateScrollState]);

  useEffect(() => {
    const scroller = scrollRef.current;
    if (!scroller) {
      return undefined;
    }

    const resizeObserver = new ResizeObserver(updateScrollState);
    resizeObserver.observe(scroller);
    return () => resizeObserver.disconnect();
  }, [updateScrollState]);

  useEffect(() => {
    const closeMenu = (): void => setTabMenu(undefined);
    const closeOnEscape = (event: KeyboardEvent): void => {
      if (event.key === 'Escape') {
        setTabMenu(undefined);
      }
    };

    window.addEventListener('mousedown', closeMenu);
    window.addEventListener('keydown', closeOnEscape);
    return () => {
      window.removeEventListener('mousedown', closeMenu);
      window.removeEventListener('keydown', closeOnEscape);
    };
  }, []);

  const menuTab = tabMenu ? tabs.find((tab) => tab.id === tabMenu.tabId) : undefined;

  return (
    <div className="terminal-tab-strip">
      <button
        className="tab-scroll-button"
        disabled={!scrollState.canScrollLeft}
        onClick={() => scrollTabs(-1)}
        title="Scroll tabs left"
        aria-label="Scroll tabs left"
      >
        <ChevronLeft size={15} />
      </button>
      <div
        className={`terminal-tab-bar ${draggedTabId ? 'is-reordering' : ''}`}
        role="tablist"
        ref={scrollRef}
        onScroll={updateScrollState}
        onWheel={handleWheel}
      >
        {tabs.map((tab) => {
          const isActive = tab.id === activeTabId;
          const isDragSource = tab.id === draggedTabId;
          const dropPosition = dropTarget?.tabId === tab.id ? dropTarget.position : undefined;
          return (
            <button
              className={`terminal-tab ${isActive ? 'is-active' : ''} ${isDragSource ? 'is-drag-source' : ''} ${dropPosition ? `is-drop-${dropPosition}` : ''}`}
              key={tab.id}
              ref={(node) => {
                if (node) {
                  tabElementRefs.current.set(tab.id, node);
                } else {
                  tabElementRefs.current.delete(tab.id);
                }
                if (isActive) {
                  activeTabRef.current = node;
                }
              }}
              onClick={() => activateTab(tab.id)}
              onPointerDown={(event) => handleTabPointerDown(event, tab.id)}
              onPointerMove={handleTabPointerMove}
              onPointerUp={handleTabPointerEnd}
              onPointerCancel={handleTabPointerEnd}
              onContextMenu={(event) => {
                event.preventDefault();
                event.stopPropagation();
                setTabMenu({ tabId: tab.id, x: event.clientX, y: event.clientY });
              }}
              title={tab.status === 'disconnected' || tab.status === 'error' ? (tab.localProfile ? 'Click to restart shell' : 'Click to reconnect') : tab.title}
              role="tab"
              aria-selected={isActive}
            >
              <ConnectionIcon type={tab.session.connectionType} size={14} />
              <span>{tab.title}</span>
              <span className={`connection-dot ${tab.status}`} />
              {(tab.status === 'disconnected' || tab.status === 'error') && (
                <span
                  className="tab-reconnect"
                  onClick={(event) => {
                    event.stopPropagation();
                    onReconnect(tab.id);
                  }}
                  title={tab.localProfile ? 'Restart shell' : 'Reconnect'}
                >
                  <RotateCcw size={12} />
                </span>
              )}
              <span
                className="tab-close"
                onClick={(event) => {
                  event.stopPropagation();
                  onCloseTab(tab.id);
                }}
              >
                <X size={13} />
              </span>
            </button>
          );
        })}
      </div>
      <NewTerminalButton tabs={tabs} activeTabId={activeTabId} onActivateTab={onActivateTab}
        onNewTab={onNewTab} onNewLocalTab={onNewLocalTab} />
      <button
        className="tab-scroll-button"
        disabled={!scrollState.canScrollRight}
        onClick={() => scrollTabs(1)}
        title="Scroll tabs right"
        aria-label="Scroll tabs right"
      >
        <ChevronRight size={15} />
      </button>
      {tabMenu && menuTab && (
        <div
          className="terminal-tab-context-menu"
          style={{ left: tabMenu.x, top: tabMenu.y }}
          onMouseDown={(event) => event.stopPropagation()}
          role="menu"
        >
          <div className="tab-menu-heading">
            <TerminalSquare size={13} />
            <span>{menuTab.title}</span>
          </div>
          <button
            onClick={() => {
              onCopyTabLabel(menuTab.id);
              setTabMenu(undefined);
            }}
            type="button"
          >
            <ClipboardCopy size={13} />
            {menuTab.localProfile ? 'Copy tab label' : `Copy ${connectionLabel(menuTab.session.connectionType)} label`}
          </button>
          {!isDesktop(menuTab.session.connectionType) && <>
          <button
            onClick={() => {
              onCopyTabLog(menuTab.id);
              setTabMenu(undefined);
            }}
            type="button"
          >
            <FileText size={13} />
            Copy terminal log
          </button>
          <button
            onClick={() => {
              onSaveTabLog(menuTab.id);
              setTabMenu(undefined);
            }}
            type="button"
          >
            <Download size={13} />
            Save terminal log...
          </button>
          </>}
          <div className="tab-menu-separator" />
          <button
            onClick={() => {
              onDuplicateTab(menuTab.id);
              setTabMenu(undefined);
            }}
            type="button"
          >
            <Copy size={13} />
            Duplicate this tab
          </button>
          <button
            onClick={() => {
              onReconnect(menuTab.id);
              setTabMenu(undefined);
            }}
            type="button"
          >
            <RotateCcw size={13} />
            Reconnect
          </button>
          <button
            className="danger"
            onClick={() => {
              onCloseTab(menuTab.id);
              setTabMenu(undefined);
            }}
            type="button"
          >
            <X size={13} />
            Close tab
          </button>
        </div>
      )}
    </div>
  );
}

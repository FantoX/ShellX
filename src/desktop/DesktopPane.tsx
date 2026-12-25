import { useEffect, useEffectEvent, useLayoutEffect, useRef, useState } from 'react';
import { AppWindow, Keyboard, Monitor, RotateCcw } from 'lucide-react';
import type { DesktopSize } from '../host/types';
import { isEditableElementFocused, SessionMeta, SplitMenu } from '../terminal/PaneToolbar';
import type { TerminalTabState } from '../types';
import { captureInput, pressTogether } from './desktop-input';
import { desktopSize, desktopViewId, pictureScale, readChanges, showCursor, type DesktopChanges } from './desktop-picture';

interface DesktopPaneProps {
  tab: TerminalTabState;
  isVisible?: boolean;
  isFocused?: boolean;
  isSplitPane?: boolean;
  onReconnect: () => void;
  onSplitRight: () => void;
  onSplitDown: () => void;
  onFocusPane?: () => void;
}

/** The server needs a moment for a new size, so it only gets the last one of a drag. */
const resizeDelayMs = 400;
const isMac = /Mac/.test(navigator.userAgent);

export function DesktopPane({
  tab, isVisible = false, isFocused = false, isSplitPane = false, onReconnect, onSplitRight, onSplitDown, onFocusPane
}: DesktopPaneProps): JSX.Element {
  const viewRef = useRef<HTMLDivElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const cursorRef = useRef<Pick<DesktopChanges, 'cursor' | 'cursorPixels'>>({ cursor: null, cursorPixels: new Uint8ClampedArray() });
  const [box, setBox] = useState({ width: 0, height: 0, density: window.devicePixelRatio });
  const [picture, setPicture] = useState({ width: 0, height: 0 });
  const { connectionId, session, status } = tab;
  const connected = status === 'connected' && Boolean(connectionId);
  const waiting = status === 'connecting' || status === 'reconnecting';
  const sharesClipboard = session.desktop?.clipboard !== false;
  const followsTab = session.connectionType === 'rdp' && (session.desktop?.size ?? 'fit') === 'fit';
  const scale = picture.width > 0 && box.width > 0 ? pictureScale(box, picture, box.density) : 1;

  useLayoutEffect(() => {
    const view = viewRef.current;
    if (!view) return undefined;
    const measure = (): void => {
      const next = { width: view.clientWidth, height: view.clientHeight, density: window.devicePixelRatio };
      setBox((current) =>
        current.width === next.width && current.height === next.height && current.density === next.density ? current : next
      );
    };
    measure();
    const observer = new ResizeObserver(measure);
    observer.observe(view);
    // Another display can have other pixels in the same place.
    window.addEventListener('resize', measure);
    return () => {
      observer.disconnect();
      window.removeEventListener('resize', measure);
    };
  }, []);

  const paint = useEffectEvent((bytes: ArrayBuffer): void => {
    const canvas = canvasRef.current;
    const view = viewRef.current;
    const context = canvas?.getContext('2d', { alpha: false });
    if (!canvas || !view || !context) return;
    const changes = readChanges(bytes);
    if (canvas.width !== changes.width || canvas.height !== changes.height) {
      canvas.width = changes.width;
      canvas.height = changes.height;
      setPicture({ width: changes.width, height: changes.height });
    }
    for (const { area: [x, y, width, height], pixels } of changes.areas) {
      if (width > 0 && height > 0) context.putImageData(new ImageData(pixels, width, height), x, y);
    }
    if (changes.cursor) {
      cursorRef.current = changes;
      showCursor(view, changes, scale);
    }
  });

  useEffect(() => {
    if (viewRef.current) showCursor(viewRef.current, cursorRef.current, scale);
  }, [scale]);

  // A desktop that nobody sees costs nothing. Coming back asks for the whole picture.
  useEffect(() => {
    if (!isVisible || !connected || !connectionId) return undefined;
    const viewer = crypto.randomUUID();
    let watching = true;
    const watch = async (): Promise<void> => {
      while (watching) {
        try {
          const bytes = await window.shellx.screen.frame(connectionId, viewer);
          if (!watching) return;
          if (bytes.byteLength > 0) paint(bytes);
          await new Promise(requestAnimationFrame);
        } catch {
          // The end of a session arrives as its status. Anything else gets another try.
          await new Promise((resolve) => window.setTimeout(resolve, 1000));
        }
      }
    };
    void watch();
    return () => { watching = false; };
  }, [connected, connectionId, isVisible]);

  const requestedSizeRef = useRef<DesktopSize | undefined>(undefined);
  useEffect(() => { requestedSizeRef.current = undefined; }, [connectionId]);
  useEffect(() => {
    if (!followsTab || !connected || !connectionId || !isVisible || box.width === 0) return undefined;
    const timer = window.setTimeout(() => {
      const size = desktopSize(box, box.density);
      const last = requestedSizeRef.current;
      if (last && last.width === size.width && last.height === size.height && last.scale === size.scale) return;
      requestedSizeRef.current = size;
      window.shellx.screen.input(connectionId, [{ type: 'resize', ...size }]);
    }, resizeDelayMs);
    return () => window.clearTimeout(timer);
  }, [box, connected, connectionId, followsTab, isVisible]);

  useEffect(() => {
    const view = viewRef.current;
    const canvas = canvasRef.current;
    // A desktop that nobody sees must not get what is typed or copied.
    if (!isVisible || !connected || !connectionId || !view || !canvas) return undefined;
    return captureInput(view, {
      picture: canvas,
      size: () => canvas,
      sharesClipboard,
      mac: isMac,
      send: (events) => window.shellx.screen.input(connectionId, events)
    });
  }, [connected, connectionId, isVisible, sharesClipboard]);

  useEffect(() => {
    if (isVisible && isFocused && connected && !isEditableElementFocused()) viewRef.current?.focus({ preventScroll: true });
  }, [connected, isFocused, isVisible]);

  const press = (...keys: Parameters<typeof pressTogether>): void => {
    if (!connectionId) return;
    window.shellx.screen.input(connectionId, pressTogether(...keys));
    viewRef.current?.focus({ preventScroll: true });
  };

  return (
    <div
      className={`terminal-pane desktop-pane ${isVisible ? 'is-visible' : 'is-hidden'} ${isFocused ? 'is-active' : ''} ${isSplitPane ? 'is-split-pane' : ''}`}
      onPointerDown={() => onFocusPane?.()}
    >
      <div className="terminal-toolbar">
        <SessionMeta tab={tab} isFocused={isFocused} />
        <div className="terminal-actions">
          {connected ? (
            <>
              <button
                type="button"
                onClick={() => press(['ControlLeft', 'Control'], ['AltLeft', 'Alt'], ['Delete', 'Delete'])}
                title="Send Ctrl+Alt+Del to the remote desktop"
                aria-label="Send Ctrl+Alt+Del"
              >
                <Keyboard size={14} />
                <span>Ctrl+Alt+Del</span>
              </button>
              <button
                type="button"
                onClick={() => press(['MetaLeft', 'Meta'])}
                title="Press the Windows key on the remote desktop"
                aria-label="Send the Windows key"
              >
                <AppWindow size={14} />
                <span>Windows key</span>
              </button>
            </>
          ) : (
            <button type="button" onClick={onReconnect} title="Reconnect to this session">
              <RotateCcw size={14} />
              <span>Connect</span>
            </button>
          )}
          <SplitMenu onSplitRight={onSplitRight} onSplitDown={onSplitDown} />
        </div>
      </div>
      <div
        className="desktop-view"
        id={desktopViewId(tab.id)}
        ref={viewRef}
        tabIndex={connected && isVisible ? 0 : -1}
        role="application"
        aria-label={`Remote desktop of ${session.name}. Press Ctrl+Alt+Home to leave it.`}
      >
        <canvas
          ref={canvasRef}
          width={0}
          height={0}
          style={{ width: picture.width * scale, height: picture.height * scale }}
        />
        {!connected && (
          <div className="desktop-notice" role="status">
            <Monitor size={26} aria-hidden="true" />
            <strong>{waiting ? 'Connecting…' : status === 'error' ? 'Could not connect' : 'Not connected'}</strong>
            {!waiting && tab.notice && <span>{tab.notice}</span>}
            {!waiting && (
              <button type="button" className="primary-button" onClick={onReconnect}>
                <RotateCcw size={15} />
                Connect again
              </button>
            )}
          </div>
        )}
      </div>
    </div>
  );
}

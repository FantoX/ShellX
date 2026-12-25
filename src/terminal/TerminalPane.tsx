import { memo, useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react';
import type { MutableRefObject } from 'react';
import { FitAddon } from '@xterm/addon-fit';
import { SearchAddon } from '@xterm/addon-search';
import { Terminal } from '@xterm/xterm';
import { ChevronDown, FileSearch, PlugZap, RotateCcw, X } from 'lucide-react';
import { connectionLabel } from '../sessions/connection-kinds';
import type { ReportTerminalDirectory, TerminalTabState } from '../types';
import { isEditableElementFocused, SessionMeta, SplitMenu } from './PaneToolbar';

export interface TerminalPaneProps {
  tab: TerminalTabState;
  isVisible?: boolean;
  isFocused?: boolean;
  isSplitPane?: boolean;
  getInitialOutput?: () => string;
  fontSize: number;
  onFontSizeChange: (size: number) => void;
  sftpOpen: boolean;
  onToggleSftp: (tabId: string) => void;
  onTerminalDirectory: ReportTerminalDirectory;
  onReconnect: () => void;
  onSplitRight: () => void;
  onSplitDown: () => void;
  onClosePane?: () => void;
  onFocusPane?: () => void;
  onToggleKeepalive: () => void;
  onSetKeepaliveInterval: (intervalSeconds: number | null) => void;
  onCommandSubmitted: (command: string) => void;
}

interface PendingSubmittedCommand {
  id: string;
  rawCommand: string;
  fallbackCommand: string;
  submittedAt: number;
  timer: number;
}

const keepaliveIntervals = [15, 30, 60];
const terminalStopFlowControlPattern = /\u0013/g;

function TerminalPaneComponent({
  tab,
  isVisible = false,
  isFocused = false,
  isSplitPane = false,
  getInitialOutput,
  fontSize,
  onFontSizeChange,
  sftpOpen,
  onToggleSftp,
  onTerminalDirectory,
  onReconnect,
  onSplitRight,
  onSplitDown,
  onClosePane,
  onFocusPane,
  onToggleKeepalive,
  onSetKeepaliveInterval,
  onCommandSubmitted
}: TerminalPaneProps): JSX.Element {
  const terminalHostRef = useRef<HTMLDivElement | null>(null);
  const terminalRef = useRef<Terminal | null>(null);
  const fitAddonRef = useRef<FitAddon | null>(null);
  const previousStatusRef = useRef(tab.status);
  const commandBufferRef = useRef('');
  const connectionIdRef = useRef(tab.connectionId);
  const shellUsernameRef = useRef(tab.session.username);
  const userInputConnectionIdRef = useRef<string | undefined>(undefined);
  const fontSizeRef = useRef(fontSize);
  const isVisibleRef = useRef(isVisible);
  const isFocusedRef = useRef(isFocused);
  const onCommandSubmittedRef = useRef(onCommandSubmitted);
  const onFontSizeChangeRef = useRef(onFontSizeChange);
  const pendingFitRef = useRef(false);
  const fitFrameRef = useRef<number | undefined>(undefined);
  const delayedFitTimersRef = useRef<number[]>([]);
  const pasteTimersRef = useRef<number[]>([]);
  const pendingSubmittedCommandsRef = useRef<PendingSubmittedCommand[]>([]);
  const pendingTerminalWriteRef = useRef('');
  const terminalWriteConnectionIdRef = useRef(tab.connectionId);
  const readDirectoryFromOutputRef = useRef<((connectionId: string) => void) | undefined>(undefined);
  const terminalWriteFlushTimerRef = useRef<number | undefined>(undefined);
  const terminalFollowOutputRef = useRef(true);
  const secretInputModeRef = useRef(false);
  const outputLineRef = useRef('');
  const lastSentSizeRef = useRef({ cols: 0, rows: 0 });
  const keepaliveMenuRef = useRef<HTMLDivElement | null>(null);
  const [keepaliveMenuOpen, setKeepaliveMenuOpen] = useState(false);
  const [customInterval, setCustomInterval] = useState('');

  useEffect(() => {
    onCommandSubmittedRef.current = onCommandSubmitted;
  }, [onCommandSubmitted]);

  useEffect(() => {
    onFontSizeChangeRef.current = onFontSizeChange;
  }, [onFontSizeChange]);

  const refreshTerminalSurface = useCallback(
    (options: { clearTextureAtlas?: boolean } = {}): void => {
      const terminal = terminalRef.current;
      const host = terminalHostRef.current;
      if (!terminal || !host || !isVisibleRef.current) {
        return;
      }

      const bounds = host.getBoundingClientRect();
      if (bounds.width < 120 || bounds.height < 80) {
        pendingFitRef.current = true;
        return;
      }

      const rows = terminal.rows;
      if (rows < 1) {
        pendingFitRef.current = true;
        return;
      }

      if (options.clearTextureAtlas) {
        try {
          (terminal as Terminal & { clearTextureAtlas?: () => void }).clearTextureAtlas?.();
        } catch (err) {
          console.warn('Failed to clear terminal texture atlas', err);
        }
      }

      terminal.refresh(0, rows - 1);
    },
    []
  );

  const fitActiveTerminal = useCallback((clearTextureAtlas = false): void => {
    const terminal = terminalRef.current;
    const fitAddon = fitAddonRef.current;
    const host = terminalHostRef.current;
    if (!terminal || !fitAddon || !host) {
      return;
    }

    if (!isVisibleRef.current) {
      pendingFitRef.current = true;
      return;
    }

    const bounds = host.getBoundingClientRect();
    if (bounds.width < 120 || bounds.height < 80) {
      pendingFitRef.current = true;
      return;
    }

    fitAddon.fit();
    const cols = terminal.cols;
    const rows = terminal.rows;
    if (cols < 20 || rows < 6) {
      pendingFitRef.current = true;
      return;
    }

    refreshTerminalSurface({ clearTextureAtlas });
    const connectionId = connectionIdRef.current;
    const lastSentSize = lastSentSizeRef.current;
    if (!connectionId || (cols === lastSentSize.cols && rows === lastSentSize.rows)) {
      return;
    }

    lastSentSizeRef.current = { cols, rows };
    window.shellx.terminal.resize({ connectionId, cols, rows });
  }, [refreshTerminalSurface]);

  useEffect(() => {
    const closeMenus = (event: MouseEvent): void => {
      const target = event.target as Node;
      if (keepaliveMenuRef.current && !keepaliveMenuRef.current.contains(target)) {
        setKeepaliveMenuOpen(false);
      }
    };

    window.addEventListener('mousedown', closeMenus);
    return () => window.removeEventListener('mousedown', closeMenus);
  }, []);

  const clearDelayedFitTimers = useCallback((): void => {
    for (const timer of delayedFitTimersRef.current) {
      window.clearTimeout(timer);
    }
    delayedFitTimersRef.current = [];
  }, []);

  const scheduleFit = useCallback(
    (options: { delays?: number[]; clearTextureAtlas?: boolean } = {}): void => {
      const delays = options.delays ?? [];
      const clearTextureAtlas = options.clearTextureAtlas ?? false;

      if (!isVisibleRef.current) {
        pendingFitRef.current = true;
        if (fitFrameRef.current) {
          cancelAnimationFrame(fitFrameRef.current);
          fitFrameRef.current = undefined;
        }
        clearDelayedFitTimers();
        return;
      }

      if (fitFrameRef.current) {
        cancelAnimationFrame(fitFrameRef.current);
      }

      if (delays.length > 0) {
        clearDelayedFitTimers();
      }

      fitFrameRef.current = requestAnimationFrame(() => {
        fitFrameRef.current = undefined;
        fitActiveTerminal(clearTextureAtlas);
      });

      for (const delay of delays) {
        const timer = window.setTimeout(() => {
          delayedFitTimersRef.current = delayedFitTimersRef.current.filter((entry) => entry !== timer);
          fitActiveTerminal(clearTextureAtlas);
        }, delay);
        delayedFitTimersRef.current.push(timer);
      }
    },
    [clearDelayedFitTimers, fitActiveTerminal]
  );

  const handlePanePointerDown = useCallback((): void => {
    onFocusPane?.();
    if (!isVisibleRef.current) {
      pendingFitRef.current = true;
      return;
    }

    terminalRef.current?.focus();
    refreshTerminalSurface({ clearTextureAtlas: true });
  }, [onFocusPane, refreshTerminalSurface]);

  useEffect(() => {
    const repairVisibleTerminal = (): void => {
      if (isVisibleRef.current) {
        scheduleFit({ delays: [80, 240], clearTextureAtlas: true });
      }
    };

    const handleVisibilityChange = (): void => {
      if (document.visibilityState === 'visible') {
        repairVisibleTerminal();
      }
    };

    window.addEventListener('focus', repairVisibleTerminal);
    window.addEventListener('pageshow', repairVisibleTerminal);
    document.addEventListener('visibilitychange', handleVisibilityChange);
    return () => {
      window.removeEventListener('focus', repairVisibleTerminal);
      window.removeEventListener('pageshow', repairVisibleTerminal);
      document.removeEventListener('visibilitychange', handleVisibilityChange);
    };
  }, [scheduleFit]);

  useEffect(() => {
    if (!isVisible) {
      return undefined;
    }

    const repaintVisibleTerminal = (): void => {
      if (!isVisibleRef.current || document.visibilityState !== 'visible') {
        return;
      }

      refreshTerminalSurface({ clearTextureAtlas: true });
    };

    const timer = window.setInterval(repaintVisibleTerminal, 7000);
    return () => window.clearInterval(timer);
  }, [isVisible, refreshTerminalSurface]);

  const scheduleInitialTerminalFit = useCallback((): void => {
    scheduleFit({ delays: [80, 240], clearTextureAtlas: true });
  }, [scheduleFit]);

  const scheduleStandardFit = useCallback((): void => {
    scheduleFit();
  }, [scheduleFit]);

  const scheduleVisibleFit = useCallback((): void => {
    scheduleFit({ delays: [80, 240], clearTextureAtlas: true });
  }, [scheduleFit]);

  const scheduleFontFit = useCallback((): void => {
    scheduleFit({ delays: [80], clearTextureAtlas: true });
  }, [scheduleFit]);

  const schedulePostWriteFit = useCallback((): void => {
    if (isVisibleRef.current) {
      scheduleFit({ delays: [80], clearTextureAtlas: true });
    }
  }, [scheduleFit]);

  const flushTerminalWrite = useCallback((): void => {
    window.clearTimeout(terminalWriteFlushTimerRef.current);
    terminalWriteFlushTimerRef.current = undefined;
    const terminal = terminalRef.current;
    const data = pendingTerminalWriteRef.current;
    const connectionId = terminalWriteConnectionIdRef.current;
    pendingTerminalWriteRef.current = '';

    if (!terminal || !data || !connectionId) return;

    try {
      terminal.write(data, () => {
        readDirectoryFromOutputRef.current?.(connectionId);
        if (terminalFollowOutputRef.current && !terminal.hasSelection()) {
          terminal.scrollToBottom();
        }
      });
    } catch (error) {
      console.warn('Terminal write failed.', error);
    }
  }, []);

  const enqueueTerminalWrite = useCallback((data: string, connectionId: string): void => {
    if (!data) return;
    if (terminalWriteConnectionIdRef.current !== connectionId) {
      flushTerminalWrite();
      terminalWriteConnectionIdRef.current = connectionId;
      const exitAlternateScreen = terminalRef.current?.buffer.active.type === 'alternate' ? '\x1b[?1049l' : '';
      // Reset terminal modes only when the new stream produces output.
      pendingTerminalWriteRef.current = '\x18' + exitAlternateScreen + '\x1b[!p\r\n';
    }
    pendingTerminalWriteRef.current += data;

    if (terminalWriteFlushTimerRef.current === undefined) {
      terminalWriteFlushTimerRef.current = window.setTimeout(flushTerminalWrite, 0);
    }
  }, [flushTerminalWrite]);

  useEffect(() => {
    if (!terminalHostRef.current) {
      return undefined;
    }

    const background = getComputedStyle(terminalHostRef.current).getPropertyValue('--bg-base').trim();
    const terminal = new Terminal({
      cursorBlink: true,
      convertEol: true,
      wordSeparator: ' ()[]{}\',"`:$#',
      fontFamily: '"JetBrains Mono", "Cascadia Code", Consolas, monospace',
      fontSize: fontSizeRef.current,
      ignoreBracketedPasteMode: false,
      lineHeight: 1.22,
      scrollOnUserInput: true,
      smoothScrollDuration: 0,
      scrollback: 5000,
      allowTransparency: false,
      theme: {
        background,
        foreground: '#e6edf3',
        cursor: '#e6edf3',
        selectionBackground: '#264f78',
        black: background,
        red: '#ff6b61',
        green: '#3fb950',
        yellow: '#d29922',
        blue: '#58a6ff',
        magenta: '#d2bbff',
        cyan: '#a3c9ff',
        white: '#e6edf3',
        brightBlack: '#6e7681',
        brightRed: '#ffb4ab',
        brightGreen: '#56d364',
        brightYellow: '#e3b341',
        brightBlue: '#79c0ff',
        brightMagenta: '#d2a8ff',
        brightCyan: '#a5d6ff',
        brightWhite: '#ffffff'
      }
    });
    const fitAddon = new FitAddon();
    const searchAddon = new SearchAddon();
    terminal.loadAddon(fitAddon);
    terminal.loadAddon(searchAddon);
    terminal.open(terminalHostRef.current);
    const directoryTracking = trackShellDirectory(
      terminal, connectionIdRef, shellUsernameRef, userInputConnectionIdRef, onTerminalDirectory
    );
    readDirectoryFromOutputRef.current = directoryTracking.read;
    terminalRef.current = terminal;
    fitAddonRef.current = fitAddon;
    scheduleInitialTerminalFit();

    let replayingInitialOutput = false;
    const initialConnectionId = tab.connectionId;
    connectionIdRef.current = initialConnectionId;
    terminalWriteConnectionIdRef.current = initialConnectionId;
    shellUsernameRef.current = tab.session.username;
    if (!initialConnectionId) {
      terminal.writeln(`\x1b[33mNo ${connectionLabel(tab.session.connectionType)} stream is attached to this tab.\x1b[0m`);
      terminal.writeln('Use Save & Connect to start a real interactive terminal.');
      schedulePostWriteFit();
    } else {
      const initialOutput = getInitialOutput?.() ?? '';
      if (initialOutput.trim()) {
        // Replayed terminal queries must not send fresh control replies to the live shell.
        replayingInitialOutput = true;
        terminal.write(normalizeReplayText(initialOutput), () => {
          replayingInitialOutput = false;
          directoryTracking.read(initialConnectionId);
          schedulePostWriteFit();
        });
      }
    }

    const acceptsTerminalInput = (): boolean => isVisibleRef.current && (!isSplitPane || isFocusedRef.current);
    const dataDisposable = terminal.onData((data) => {
      if (replayingInitialOutput || !acceptsTerminalInput()) {
        return;
      }
      const sanitizedData = stripTerminalFlowControl(data);
      if (!sanitizedData) {
        return;
      }
      terminalFollowOutputRef.current = true;
      scrollTerminalToInputPrompt(terminal);
      captureSubmittedCommand(sanitizedData, commandBufferRef, pendingSubmittedCommandsRef, secretInputModeRef, onCommandSubmittedRef);
      if (connectionIdRef.current) {
        if (!sanitizedData.startsWith('\x1b')) userInputConnectionIdRef.current = connectionIdRef.current;
        window.shellx.terminal.sendInput(connectionIdRef.current, sanitizedData);
      }
    });

    const unsubscribeData = window.shellx.terminal.onData((event) => {
      if (event.connectionId === connectionIdRef.current) {
        observeRemoteOutputForCommandEcho(event.data, outputLineRef, pendingSubmittedCommandsRef, secretInputModeRef, onCommandSubmittedRef);
        enqueueTerminalWrite(event.data, event.connectionId);
      }
    });

    const resizeObserver = new ResizeObserver(() => scheduleStandardFit());
    resizeObserver.observe(terminalHostRef.current);

    const hostElement = terminalHostRef.current;
    const ownerDocument = hostElement.ownerDocument;

    const copySelectionToSystemClipboard = async (): Promise<void> => {
      const selection = terminal.getSelection();
      if (!selection) {
        return;
      }

      try {
        await window.shellx.clipboard.writeText(selection);
      } catch (err) {
        console.error('Auto-copy failed', err);
      }
    };

    const stopMouseSelection = (): void => {
      ownerDocument.removeEventListener('mouseup', handleMouseUp, true);
    };

    const handleMouseUp = (event: MouseEvent): void => {
      if (event.button === 0) {
        stopMouseSelection();
        void copySelectionToSystemClipboard();
      }
    };

    const handleMouseDown = (event: MouseEvent): void => {
      if (event.button === 0) {
        // The drag can finish outside the terminal, and the next click can clear its selection.
        ownerDocument.addEventListener('mouseup', handleMouseUp, true);
      }
    };

    const handleContextMenu = async (e: MouseEvent) => {
      e.preventDefault();
      if (terminal.hasSelection()) {
        await copySelectionToSystemClipboard();
        terminal.clearSelection();
        return;
      }
      try {
        const text = await window.shellx.clipboard.readText();
        sendPastedText(text);
      } catch (err) {
        console.error('Failed to read clipboard', err);
      }
    };

    const sendPastedText = (text: string): void => {
      if (text && acceptsTerminalInput() && connectionIdRef.current) {
        userInputConnectionIdRef.current = connectionIdRef.current;
        queueTerminalPaste(connectionIdRef.current, text, terminal, pasteTimersRef, (chunk) => {
          captureSubmittedCommand(chunk, commandBufferRef, pendingSubmittedCommandsRef, secretInputModeRef, onCommandSubmittedRef);
        });
      }
    };

    const handlePaste = (event: ClipboardEvent): void => {
      event.preventDefault();
      event.stopPropagation();
      const text = event.clipboardData?.getData('text/plain');
      if (text) {
        sendPastedText(text);
        return;
      }

      void window.shellx.clipboard
        .readText()
        .then(sendPastedText)
        .catch((err) => console.error('Failed to read clipboard', err));
    };
    
    hostElement.addEventListener('mousedown', handleMouseDown, true);
    window.addEventListener('blur', stopMouseSelection);
    hostElement.addEventListener('contextmenu', handleContextMenu, true);
    hostElement.addEventListener('paste', handlePaste, true);

    // Ctrl + Mouse wheel zoom (like VS Code / MobaXterm)
    const handleWheel = (e: WheelEvent): void => {
      if (e.ctrlKey || e.metaKey) {
        e.preventDefault();
        const delta = e.deltaY > 0 ? -1 : 1;
        onFontSizeChangeRef.current(Math.min(32, Math.max(8, fontSizeRef.current + delta)));
        return;
      }

      window.setTimeout(() => {
        if (!terminal.hasSelection()) {
          terminalFollowOutputRef.current = isTerminalAtLiveBottom(terminal);
        }
      }, 0);
    };
    hostElement.addEventListener('wheel', handleWheel, { passive: false });

    return () => {
      if (fitFrameRef.current) {
        cancelAnimationFrame(fitFrameRef.current);
        fitFrameRef.current = undefined;
      }
      clearDelayedFitTimers();
      hostElement.removeEventListener('mousedown', handleMouseDown, true);
      window.removeEventListener('blur', stopMouseSelection);
      stopMouseSelection();
      hostElement.removeEventListener('contextmenu', handleContextMenu, true);
      hostElement.removeEventListener('paste', handlePaste, true);
      hostElement.removeEventListener('wheel', handleWheel);
      for (const timer of pasteTimersRef.current) {
        window.clearTimeout(timer);
      }
      pasteTimersRef.current = [];
      for (const pending of pendingSubmittedCommandsRef.current) {
        window.clearTimeout(pending.timer);
      }
      pendingSubmittedCommandsRef.current = [];
      pendingTerminalWriteRef.current = '';
      readDirectoryFromOutputRef.current = undefined;
      if (terminalWriteFlushTimerRef.current !== undefined) {
        window.clearTimeout(terminalWriteFlushTimerRef.current);
        terminalWriteFlushTimerRef.current = undefined;
      }
      resizeObserver.disconnect();
      unsubscribeData();
      dataDisposable.dispose();
      directoryTracking.dispose();
      terminal.dispose();
      terminalRef.current = null;
      fitAddonRef.current = null;
    };
  }, [clearDelayedFitTimers, enqueueTerminalWrite, isSplitPane, onTerminalDirectory, scheduleInitialTerminalFit, schedulePostWriteFit, scheduleStandardFit]);

  useEffect(() => {
    shellUsernameRef.current = tab.session.username;
    if (connectionIdRef.current === tab.connectionId) return;
    connectionIdRef.current = tab.connectionId;
    if (tab.connectionId) {
      enqueueTerminalWrite(normalizeReplayText(getInitialOutput?.() ?? ''), tab.connectionId);
      lastSentSizeRef.current = { cols: 0, rows: 0 };
      scheduleInitialTerminalFit();
    }
  }, [enqueueTerminalWrite, getInitialOutput, scheduleInitialTerminalFit, tab.connectionId, tab.session.username]);

  useEffect(() => {
    const terminal = terminalRef.current;
    if (!terminal || previousStatusRef.current === tab.status) {
      return;
    }

    previousStatusRef.current = tab.status;
    if (tab.status === 'error') {
      if (!tab.suppressConnectionNotice) {
      terminal.writeln(`\r\n\x1b[31m${tab.localProfile ? 'Could not start the local shell.' : 'Connection failed.'} Check the bottom Output panel for details.\x1b[0m`);
      }
    }
    if (tab.status === 'disconnected') {
      if (!tab.suppressConnectionNotice) {
        terminal.writeln(`\r\n\x1b[33m${tab.localProfile ? 'Local shell exited.' : `${connectionLabel(tab.session.connectionType)} connection closed.`}\x1b[0m`);
      }
    }
  }, [tab.localProfile, tab.session.connectionType, tab.status, tab.suppressConnectionNotice]);

  // Update fontSize on existing terminal when it changes (without recreating)
  useEffect(() => {
    fontSizeRef.current = fontSize;
    const terminal = terminalRef.current;
    if (terminal) {
      terminal.options.fontSize = fontSize;
      scheduleFontFit();
    }
  }, [fontSize, scheduleFontFit]);

  useLayoutEffect(() => {
    isVisibleRef.current = isVisible;
    isFocusedRef.current = isFocused;
    if (isVisible && isFocused && !isEditableElementFocused()) {
      terminalRef.current?.focus();
    }
  }, [isFocused, isVisible]);

  useEffect(() => {
    if (isVisible) {
      const needsFit = pendingFitRef.current;
      pendingFitRef.current = false;
      requestAnimationFrame(() => {
        if (needsFit) {
          scheduleVisibleFit();
        } else {
          fitActiveTerminal(true);
        }
        if (isFocusedRef.current && !isEditableElementFocused()) {
          terminalRef.current?.focus();
        }
      });
      scheduleVisibleFit();
    } else {
      pendingFitRef.current = true;
      clearDelayedFitTimers();
    }
  }, [clearDelayedFitTimers, fitActiveTerminal, isFocused, isVisible, scheduleVisibleFit]);

  // A cable has no server behind it that could answer.
  const isSerial = tab.session.connectionType === 'serial';
  const keepaliveTitle = tab.session.keepAliveEnabled
    ? `Keepalive: ON. Click to choose interval or turn it off. Current interval ${tab.session.keepAliveIntervalSeconds}s.`
    : 'Keepalive: OFF. Click to choose an interval and turn it on.';
  const customKeepaliveSeconds = Number.parseInt(customInterval, 10);
  const customKeepaliveError =
    customInterval.trim().length === 0
      ? ''
      : Number.isNaN(customKeepaliveSeconds)
        ? 'Enter seconds'
        : customKeepaliveSeconds < 5
          ? 'Minimum 5s'
          : customKeepaliveSeconds > 3600
            ? 'Maximum 3600s'
            : '';
  const customKeepaliveReady = customInterval.trim().length > 0 && !customKeepaliveError;

  const submitCustomKeepalive = (): void => {
    if (!customKeepaliveReady) {
      return;
    }

    onSetKeepaliveInterval(customKeepaliveSeconds);
    setCustomInterval('');
    setKeepaliveMenuOpen(false);
  };

  return (
    <div
      className={`terminal-pane ${isVisible ? 'is-visible' : 'is-hidden'} ${isFocused ? 'is-active' : ''} ${isSplitPane ? 'is-split-pane' : ''}`}
      onPointerDown={handlePanePointerDown}
    >
      <div className="terminal-toolbar">
        <SessionMeta tab={tab} isFocused={isFocused} />
        {!tab.localProfile && !isSerial && <ResourceMeters tab={tab} />}
        <div className="terminal-actions">
          {(tab.localProfile ? tab.status === 'error' || tab.status === 'disconnected' : tab.status !== 'connected') && (
            <button onClick={onReconnect} title={tab.localProfile ? 'Restart this shell' : 'Reconnect to this session'}>
              <RotateCcw size={14} />
              <span>{tab.localProfile ? 'Restart' : 'Connect'}</span>
            </button>
          )}
          {!tab.localProfile && !isSerial && <div className="terminal-menu-anchor" ref={keepaliveMenuRef}>
            <div className={`toolbar-button-group keepalive-button-group ${tab.session.keepAliveEnabled ? 'is-active' : 'is-off'}`}>
              <button
                className="keepalive-action"
                onClick={() => onToggleKeepalive()}
                onContextMenu={(event) => {
                  event.preventDefault();
                  setKeepaliveMenuOpen((open) => !open);
                }}
                title={keepaliveTitle}
                aria-pressed={tab.session.keepAliveEnabled}
                type="button"
              >
                <PlugZap size={14} />
                <span>Keepalive {tab.session.keepAliveEnabled ? `${tab.session.keepAliveIntervalSeconds}s` : 'Off'}</span>
              </button>
              <button
                className="toolbar-menu-trigger"
                onClick={(event) => {
                  event.stopPropagation();
                  setKeepaliveMenuOpen((open) => !open);
                }}
                title="Choose keepalive interval"
                aria-label="Choose keepalive interval"
                aria-expanded={keepaliveMenuOpen}
                type="button"
              >
                <ChevronDown size={12} />
              </button>
            </div>
            {keepaliveMenuOpen && (
              <div className="terminal-popover keepalive-menu">
                <div className="keepalive-menu-label">Presets</div>
                {keepaliveIntervals.map((interval) => (
                  <button
                    key={interval}
                    className={tab.session.keepAliveEnabled && tab.session.keepAliveIntervalSeconds === interval ? 'is-selected' : ''}
                    onClick={() => {
                      onSetKeepaliveInterval(interval);
                      setKeepaliveMenuOpen(false);
                    }}
                    type="button"
                  >
                    {interval}s
                  </button>
                ))}
                <div className="keepalive-menu-separator" />
                <div className="keepalive-menu-label">Custom</div>
                <form
                  className="keepalive-custom-row"
                  onSubmit={(e) => {
                    e.preventDefault();
                    submitCustomKeepalive();
                  }}
                >
                  <input
                    type="number"
                    className="keepalive-custom-input"
                    min={5}
                    max={3600}
                    step={1}
                    inputMode="numeric"
                    placeholder="5-3600s"
                    value={customInterval}
                    onChange={(e) => setCustomInterval(e.target.value.replace(/[^\d]/g, '').slice(0, 4))}
                    aria-label="Custom keepalive interval in seconds"
                    aria-invalid={Boolean(customKeepaliveError)}
                    title={customKeepaliveError || 'Custom keepalive interval in seconds'}
                  />
                  <button
                    type="submit"
                    className="keepalive-custom-set"
                    disabled={!customKeepaliveReady}
                  >
                    Set
                  </button>
                  <small className={customKeepaliveError ? 'is-error' : ''}>
                    {customKeepaliveError || '5 seconds minimum'}
                  </small>
                </form>
                <div className="keepalive-menu-separator" />
                <button
                  className={!tab.session.keepAliveEnabled ? 'is-selected danger' : 'danger'}
                  onClick={() => {
                    onSetKeepaliveInterval(null);
                    setKeepaliveMenuOpen(false);
                  }}
                  type="button"
                >
                  Off
                </button>
              </div>
            )}
          </div>}
          <SplitMenu onSplitRight={onSplitRight} onSplitDown={onSplitDown} />
          {!tab.localProfile && !isSerial && <button
            onClick={() => onToggleSftp(tab.id)}
            disabled={(tab.session.connectionType ?? 'ssh') !== 'ssh'}
            aria-label="Toggle SFTP pane"
            aria-expanded={sftpOpen}
            aria-controls="workspace-sftp"
            title={(tab.session.connectionType ?? 'ssh') === 'ssh' ? (sftpOpen ? 'Close SFTP pane' : 'Show SFTP beside the terminal') : 'SFTP is only available for SSH sessions'}
            type="button"
          >
            <FileSearch size={14} />
            <span>SFTP</span>
          </button>}
          {isSplitPane && onClosePane && (
            <button className="close-pane-button" onClick={onClosePane} title="Close this pane">
              <X size={14} />
            </button>
          )}
        </div>
      </div>
      <div className="xterm-host" onFocus={() => {
        if (isVisibleRef.current && !isFocusedRef.current) onFocusPane?.();
      }}>
        <div className="xterm-frame" ref={terminalHostRef} />
      </div>
    </div>
  );
}

export const TerminalPane = memo(TerminalPaneComponent, areTerminalPanePropsEqual);

function areTerminalPanePropsEqual(previous: TerminalPaneProps, next: TerminalPaneProps): boolean {
  return (
    previous.tab === next.tab &&
    previous.isVisible === next.isVisible &&
    previous.isFocused === next.isFocused &&
    previous.isSplitPane === next.isSplitPane &&
    previous.sftpOpen === next.sftpOpen &&
    previous.onToggleSftp === next.onToggleSftp &&
    previous.onTerminalDirectory === next.onTerminalDirectory &&
    previous.fontSize === next.fontSize
  );
}

function trackShellDirectory(
  terminal: Terminal,
  connectionId: MutableRefObject<string | undefined>,
  username: MutableRefObject<string>,
  userInputConnectionId: MutableRefObject<string | undefined>,
  onDirectory: ReportTerminalDirectory
) {
  let trackedConnection: string | undefined;
  let reportedPath: string | undefined;
  let oscDirectory: string | undefined;
  let pendingOscDirectory: string | undefined;
  let promptHost: string | undefined;

  // Prefer OSC 7, which lets the shell report a path without sending input to the PTY.
  const osc = terminal.parser.registerOscHandler(7, (data) => {
    if (!data.startsWith('file://') || data.length > 8192 || /[\u0000-\u001f\u007f]/.test(data)) return false;
    try {
      const directory = new URL(data);
      const path = decodeURIComponent(directory.pathname);
      if (directory.protocol === 'file:' && !directory.search && !directory.hash &&
          path.startsWith('/') && isSafeTrackedDirectory(path)) {
        pendingOscDirectory = path;
      }
    } catch {
      // Ignore malformed shell metadata.
    }
    return true;
  });

  // Common SSH login prompts already expose the path when OSC 7 is unavailable.
  const read = (parsedConnectionId: string): void => {
    const nextOscDirectory = pendingOscDirectory;
    pendingOscDirectory = undefined;
    if (parsedConnectionId !== connectionId.current) return;
    if (trackedConnection !== parsedConnectionId) {
      trackedConnection = parsedConnectionId;
      reportedPath = undefined;
      oscDirectory = undefined;
      promptHost = undefined;
    }
    oscDirectory = nextOscDirectory ?? oscDirectory;

    const buffer = terminal.buffer.active;
    let index = buffer.baseY + buffer.cursorY;
    let line = buffer.getLine(index);
    let text = line?.translateToString(false, 0, buffer.cursorX) ?? '';
    while (line?.isWrapped && index > 0 && text.length < 4096) {
      line = buffer.getLine(--index);
      text = (line?.translateToString(false) ?? '') + text;
    }
    const match = buffer.type === 'normal' && /^([\w.-]+)@([\w.-]+):((?:\/[^\r\n]*|~(?:\/[^\r\n]*)?))[$#] +$/.exec(text);
    if (match) {
      const [, user, host, path] = match;
      if ((!username.current || username.current === user) && (!promptHost || promptHost === host) &&
          !/[$#] /.test(path) && isSafeTrackedDirectory(path)) {
        promptHost = host;
        reportedPath = oscDirectory ?? (path.startsWith('~') ? `.${path.slice(1)}` : path);
        onDirectory(parsedConnectionId, reportedPath, { userHasTyped: userInputConnectionId.current === parsedConnectionId });
        return;
      }
    }
    if (oscDirectory && oscDirectory !== reportedPath) {
      reportedPath = oscDirectory;
      onDirectory(parsedConnectionId, oscDirectory);
    }
  };

  return { read, dispose: () => osc.dispose() };
}

function isSafeTrackedDirectory(path: string): boolean {
  return path.length <= 4096 && !/[\u0000-\u001f\u007f-\u009f]/.test(path);
}

function normalizeReplayText(value: string): string {
  return value.includes('\r') ? value : value.replace(/\n/g, '\r\n');
}

export function stripTerminalFlowControl(value: string): string {
  return value.replace(terminalStopFlowControlPattern, '');
}

export function isTerminalAtLiveBottom(terminal: Pick<Terminal, 'buffer'>): boolean {
  const activeBuffer = terminal.buffer.active;
  return activeBuffer.baseY - activeBuffer.viewportY <= 1;
}

function ResourceMeters({ tab }: { tab: TerminalTabState }): JSX.Element {
  const metrics = tab.resourceMetrics;
  const cpuPercent = metrics?.cpuPercent ?? 0;
  const memoryPercent = metrics?.memoryPercent ?? 0;
  const memoryText = metrics
    ? `${formatMetricPercent(memoryPercent)} / ${formatMemory(metrics.memoryUsedMb, metrics.memoryTotalMb)}`
    : 'waiting';

  return (
    <div className={`resource-meters ${tab.status === 'connected' ? 'is-live' : 'is-idle'}`} aria-label="Remote CPU and memory usage">
      <div className="resource-meter" title={metrics ? `Remote CPU ${formatMetricPercent(cpuPercent)}` : 'Waiting for CPU metrics'}>
        <span className="resource-meter-label">CPU</span>
        <span className="resource-meter-track">
          <span className="resource-meter-fill cpu" style={{ width: `${cpuPercent}%` }} />
        </span>
        <strong>{metrics ? formatMetricPercent(cpuPercent) : '--'}</strong>
      </div>
      <div className="resource-meter" title={metrics ? `Remote memory ${memoryText}` : 'Waiting for memory metrics'}>
        <span className="resource-meter-label">RAM</span>
        <span className="resource-meter-track">
          <span className="resource-meter-fill ram" style={{ width: `${memoryPercent}%` }} />
        </span>
        <strong>{metrics ? formatMetricPercent(memoryPercent) : '--'}</strong>
      </div>
    </div>
  );
}

function formatMetricPercent(value: number): string {
  return `${Math.round(value)}%`;
}

function formatMemory(usedMb: number, totalMb: number): string {
  if (totalMb <= 0) {
    return 'n/a';
  }

  return `${Math.round(usedMb)} MB / ${Math.round(totalMb)} MB`;
}

function queueTerminalPaste(
  connectionId: string,
  text: string,
  terminal: Terminal,
  pasteTimersRef: MutableRefObject<number[]>,
  onInputChunk?: (chunk: string) => void
): void {
  const chunks = buildTerminalPasteChunks(text, terminal.modes.bracketedPasteMode);
  if (chunks.length === 0) {
    return;
  }

  scrollTerminalToInputPrompt(terminal);

  for (const timer of pasteTimersRef.current) {
    window.clearTimeout(timer);
  }
  pasteTimersRef.current = [];

  chunks.forEach((chunk, index) => {
    const timer = window.setTimeout(() => {
      onInputChunk?.(chunk);
      window.shellx.terminal.sendInput(connectionId, chunk);
      pasteTimersRef.current = pasteTimersRef.current.filter((candidate) => candidate !== timer);
    }, index * 28);
    pasteTimersRef.current.push(timer);
  });
}

function scrollTerminalToInputPrompt(terminal: Terminal): void {
  terminal.scrollToBottom();
}

function buildTerminalPasteChunks(text: string, bracketedPasteMode: boolean): string[] {
  const normalized = text.replace(/\r\n/g, '\n').replace(/\r/g, '\n');
  const pasteBody = normalized.replace(/\n+$/g, '');
  if (!pasteBody) {
    return [];
  }

  if (!pasteBody.includes('\n')) {
    return [pasteBody];
  }

  if (bracketedPasteMode) {
    return [`\u001b[200~${pasteBody.replace(/\n/g, '\r')}\u001b[201~`];
  }

  const lines = pasteBody.split('\n');
  const chunks: string[] = [];
  lines.forEach((line, index) => {
    chunks.push(index === lines.length - 1 ? line : `${line}\r`);
  });

  return chunks;
}

function captureSubmittedCommand(
  data: string,
  commandBufferRef: MutableRefObject<string>,
  pendingSubmittedCommandsRef: MutableRefObject<PendingSubmittedCommand[]>,
  secretInputModeRef: MutableRefObject<boolean>,
  onCommandSubmittedRef: MutableRefObject<(command: string) => void>
): void {
  data = captureBracketedPaste(data, commandBufferRef);
  if (data.length === 1) {
    const codePoint = data.charCodeAt(0);
    if ((codePoint >= 32 && codePoint !== 127) || data === '\t') {
      commandBufferRef.current += data;
      return;
    }
  }
  if (data.includes('\u001b')) {
    return;
  }

  for (const char of data) {
    if (char === '\r' || char === '\n') {
      const currentCommand = commandBufferRef.current.trimEnd();
      if (currentCommand.endsWith('\\')) {
        commandBufferRef.current = `${currentCommand.slice(0, -1)}\n`;
        continue;
      }

      const command = currentCommand.trim();
      commandBufferRef.current = '';
      if (secretInputModeRef.current) {
        secretInputModeRef.current = false;
        continue;
      }
      if (command.length > 0) {
        scheduleSubmittedCommand(command, pendingSubmittedCommandsRef, onCommandSubmittedRef);
      }
      continue;
    }

    if (char === '\u007F' || char === '\b') {
      commandBufferRef.current = commandBufferRef.current.slice(0, -1);
      continue;
    }

    if (char === '\u0003' || char === '\u0015') {
      commandBufferRef.current = '';
      continue;
    }

    if (char === '\t') {
      commandBufferRef.current += char;
      continue;
    }

    if (char === '\u001b' || char < ' ') {
      continue;
    }

    commandBufferRef.current += char;
  }
}

function captureBracketedPaste(data: string, commandBufferRef: MutableRefObject<string>): string {
  const startMarker = '\u001b[200~';
  const endMarker = '\u001b[201~';
  if (!data.includes(startMarker)) {
    return data;
  }

  let remaining = '';
  let searchOffset = 0;

  while (searchOffset < data.length) {
    const startIndex = data.indexOf(startMarker, searchOffset);
    if (startIndex < 0) {
      remaining += data.slice(searchOffset);
      break;
    }

    remaining += data.slice(searchOffset, startIndex);
    const contentStart = startIndex + startMarker.length;
    const endIndex = data.indexOf(endMarker, contentStart);
    if (endIndex < 0) {
      commandBufferRef.current += normalizePastedCommandText(data.slice(contentStart));
      break;
    }

    commandBufferRef.current += normalizePastedCommandText(data.slice(contentStart, endIndex));
    searchOffset = endIndex + endMarker.length;
  }

  return remaining;
}

function normalizePastedCommandText(text: string): string {
  return text.replace(/\r\n/g, '\n').replace(/[\r\n]/g, '\n');
}

function observeRemoteOutputForCommandEcho(
  data: string,
  outputLineRef: MutableRefObject<string>,
  pendingSubmittedCommandsRef: MutableRefObject<PendingSubmittedCommand[]>,
  secretInputModeRef: MutableRefObject<boolean>,
  onCommandSubmittedRef: MutableRefObject<(command: string) => void>
): void {
  const cleanText = stripTerminalControlSequences(data);
  // A slow line sends a prompt in pieces.
  outputLineRef.current = (outputLineRef.current + data).split('\n').at(-1)?.slice(-400) ?? '';
  if (looksLikeSecretPrompt(cleanText) || looksLikeSecretPrompt(stripTerminalControlSequences(outputLineRef.current))) {
    secretInputModeRef.current = true;
  }

  const echoedCommands = extractEchoedCommands(cleanText);
  if (echoedCommands.length === 0 || pendingSubmittedCommandsRef.current.length === 0) {
    return;
  }

  for (const echoedCommand of echoedCommands) {
    const pendingIndex = pendingSubmittedCommandsRef.current.findIndex((pending) =>
      echoedCommandMatchesPending(echoedCommand, pending.rawCommand, pending.fallbackCommand)
    );
    if (pendingIndex < 0) {
      continue;
    }

    const [pending] = pendingSubmittedCommandsRef.current.splice(pendingIndex, 1);
    window.clearTimeout(pending.timer);
    onCommandSubmittedRef.current(echoedCommand);
  }
}

function scheduleSubmittedCommand(
  rawCommand: string,
  pendingSubmittedCommandsRef: MutableRefObject<PendingSubmittedCommand[]>,
  onCommandSubmittedRef: MutableRefObject<(command: string) => void>
): void {
  const fallbackCommand = normalizeFallbackCommand(rawCommand);
  if (!fallbackCommand) {
    return;
  }

  const id = crypto.randomUUID();
  const timer = window.setTimeout(() => {
    const pendingIndex = pendingSubmittedCommandsRef.current.findIndex((pending) => pending.id === id);
    if (pendingIndex < 0) {
      return;
    }
    const [pending] = pendingSubmittedCommandsRef.current.splice(pendingIndex, 1);
    onCommandSubmittedRef.current(pending.fallbackCommand);
  }, 750);

  pendingSubmittedCommandsRef.current.push({
    id,
    rawCommand,
    fallbackCommand,
    submittedAt: Date.now(),
    timer
  });
}

function extractEchoedCommands(text: string): string[] {
  const lines = text
    .replace(/\r\n/g, '\n')
    .replace(/\r/g, '\n')
    .split('\n')
    .map((line) => line.trim())
    .filter(Boolean);

  const commands: string[] = [];
  for (const line of lines) {
    const command = extractCommandFromPromptLine(line);
    if (command) {
      commands.push(command);
    }
  }
  return commands;
}

function extractCommandFromPromptLine(line: string): string | undefined {
  const promptMarker = findLastPromptMarker(line);
  if (!promptMarker) {
    return undefined;
  }

  const promptPrefix = line.slice(0, promptMarker.index).trim();
  const command = line.slice(promptMarker.index + promptMarker.marker.length).trim();
  if (!promptPrefix || !command || command.length > 20000) {
    return undefined;
  }
  if (/^(ssh|telnet|raw tcp) terminal connected\b/i.test(promptPrefix)) {
    return undefined;
  }
  return command;
}

function findLastPromptMarker(line: string): { index: number; marker: string } | undefined {
  const markers = ['$ ', '# ', '> '];
  let best: { index: number; marker: string } | undefined;
  for (const marker of markers) {
    const index = line.lastIndexOf(marker);
    if (index > 0 && (!best || index > best.index)) {
      best = { index, marker };
    }
  }
  return best;
}

function echoedCommandMatchesPending(echoedCommand: string, rawCommand: string, fallbackCommand: string): boolean {
  const echoed = normalizeCommandForCompare(echoedCommand);
  const fallback = normalizeCommandForCompare(fallbackCommand);
  if (!echoed || !fallback) {
    return false;
  }
  if (echoed === fallback || echoed.startsWith(`${fallback} `) || fallback.startsWith(`${echoed} `)) {
    return true;
  }

  if (rawCommand.includes('\t')) {
    const tabPrefix = normalizeCommandForCompare(rawCommand.split('\t')[0] ?? '');
    const tabSuffix = normalizeCommandForCompare(rawCommand.split('\t').slice(1).join(''));
    if (tabPrefix && echoed.startsWith(tabPrefix)) {
      return !tabSuffix || echoed.includes(tabSuffix);
    }
  }

  const [echoedProgram] = echoed.split(/\s+/);
  const [fallbackProgram] = fallback.split(/\s+/);
  const commonPrefix = longestCommonPrefix(echoed, fallback);
  return Boolean(echoedProgram && echoedProgram === fallbackProgram && commonPrefix.length >= Math.min(6, fallback.length));
}

function normalizeFallbackCommand(command: string): string {
  return command.replace(/\t/g, '').replace(/[ \t]+\n/g, '\n').trim();
}

function normalizeCommandForCompare(command: string): string {
  return normalizeFallbackCommand(command).replace(/\s+/g, ' ');
}

function longestCommonPrefix(left: string, right: string): string {
  let index = 0;
  while (index < left.length && index < right.length && left[index] === right[index]) {
    index += 1;
  }
  return left.slice(0, index);
}

function stripTerminalControlSequences(value: string): string {
  return value
    .replace(/\u001b\[[0-?]*[ -/]*[@-~]/g, '')
    .replace(/\u001b\][^\u0007]*(?:\u0007|\u001b\\)/g, '')
    .replace(/\u001b[()][A-Za-z0-9]/g, '')
    .replace(/[\u0000-\u0008\u000b-\u001f\u007f]/g, '');
}

function looksLikeSecretPrompt(text: string): boolean {
  return /\b(password|passphrase|otp|one[- ]time|verification code|secret|token)\b[^:\n\r]{0,80}:\s*$/i.test(text.trim());
}

import { ChevronDown, CircleCheck, TerminalSquare } from 'lucide-react';
import type { PointerEvent as ReactPointerEvent } from 'react';
import type { ActivityId } from '../types';

interface BottomPanelProps {
  activeActivity: ActivityId;
  eventLog: string[];
  height: number;
  onResize: (height: number) => void;
  onCollapse: () => void;
}

const minPanelHeight = 96;
const maxPanelHeight = 520;

export function BottomPanel({ activeActivity, eventLog, height, onResize, onCollapse }: BottomPanelProps): JSX.Element {
  const startResize = (event: ReactPointerEvent<HTMLDivElement>): void => {
    event.currentTarget.setPointerCapture(event.pointerId);
    const startY = event.clientY;
    const startHeight = height;
    const maxHeight = Math.min(maxPanelHeight, Math.max(minPanelHeight, window.innerHeight - 240));

    const move = (moveEvent: PointerEvent): void => {
      const nextHeight = startHeight + startY - moveEvent.clientY;
      onResize(Math.min(maxHeight, Math.max(minPanelHeight, nextHeight)));
    };

    const stop = (): void => {
      window.removeEventListener('pointermove', move);
      window.removeEventListener('pointerup', stop);
    };

    window.addEventListener('pointermove', move);
    window.addEventListener('pointerup', stop);
  };

  return (
    <section className="bottom-panel" style={{ height }} aria-label="Output panel">
      <div className="bottom-resize-handle" onPointerDown={startResize} aria-label="Resize panel" />
      <div className="bottom-tabs">
        <button type="button" className="is-active" title="Connection and session events">
          <TerminalSquare size={14} />
          Output
        </button>
        <button
          type="button"
          className="bottom-collapse-button"
          onClick={onCollapse}
          title="Collapse panel (Ctrl+`)"
          aria-label="Collapse output panel"
        >
          <ChevronDown size={15} />
        </button>
      </div>
      <div className="bottom-content">
        <div className="event-list">
          <div className="event-line event-heading">
            <CircleCheck size={14} />
            <span>Activity: {activeActivity}</span>
            <span>Real-time connection events</span>
          </div>
          {eventLog.length === 0 ? (
            <div className="event-line" style={{ color: 'var(--outline)', fontStyle: 'italic' }}>
              <span>No events yet. Connect to a session to see output here.</span>
            </div>
          ) : (
            eventLog.map((line, index) => (
              <div className="event-line" key={`${line}-${index}`}>
                <span className="event-time">{new Date().toLocaleTimeString()}</span>
                <span>{line}</span>
              </div>
            ))
          )}
        </div>
      </div>
    </section>
  );
}

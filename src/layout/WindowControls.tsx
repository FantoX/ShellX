import { useEffect, useState } from 'react';
import { Copy, Minus, Square, X } from 'lucide-react';

export function WindowControls(): JSX.Element | null {
  const [isMaximized, setIsMaximized] = useState(false);
  const usesNativeControls = navigator.platform.toLowerCase().includes('mac');

  useEffect(() => {
    if (usesNativeControls) {
      return;
    }

    const controls = window.shellx.windowControls;
    void controls.isMaximized().then(setIsMaximized).catch(() => undefined);
    return controls.onMaximizedChange(setIsMaximized);
  }, [usesNativeControls]);

  if (usesNativeControls) {
    return null;
  }

  const controls = window.shellx.windowControls;
  return (
    <div className="window-controls" role="group" aria-label="Window controls">
      <button
        className="window-control-button"
        title="Minimize"
        aria-label="Minimize window"
        onClick={() => void controls.minimize()}
        type="button"
      >
        <Minus size={15} aria-hidden="true" />
      </button>
      <button
        className="window-control-button"
        title={isMaximized ? 'Restore' : 'Maximize'}
        aria-label={isMaximized ? 'Restore window' : 'Maximize window'}
        onClick={() => void controls.toggleMaximize().then(setIsMaximized).catch(() => undefined)}
        type="button"
      >
        {isMaximized ? <Copy size={13} aria-hidden="true" /> : <Square size={12} aria-hidden="true" />}
      </button>
      <button
        className="window-control-button close"
        title="Close to background. Right-click to exit."
        aria-label="Close window"
        onClick={() => void controls.close()}
        onContextMenu={(event) => {
          event.preventDefault();
          void controls.showExitMenu();
        }}
        type="button"
      >
        <X size={16} aria-hidden="true" />
      </button>
    </div>
  );
}

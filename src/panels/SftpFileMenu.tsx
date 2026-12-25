import { useLayoutEffect, useRef, type ReactNode } from 'react';
import { createPortal } from 'react-dom';

export function SftpFileMenu({ x, y, trigger, onClose, children }: {
  x: number;
  y: number;
  trigger: HTMLElement;
  onClose: () => void;
  children: ReactNode;
}): JSX.Element {
  const ref = useRef<HTMLDivElement>(null);

  useLayoutEffect(() => {
    const menu = ref.current;
    if (!menu) return;
    const fitMenu = (): void => {
      menu.style.left = Math.max(8, Math.min(x, window.innerWidth - menu.offsetWidth - 8)) + 'px';
      menu.style.top = Math.max(8, Math.min(y, window.innerHeight - menu.offsetHeight - 8)) + 'px';
    };
    const handleOutsideClick = (event: MouseEvent): void => {
      if (!menu.contains(event.target as Node)) onClose();
    };

    fitMenu();
    menu.querySelector<HTMLElement>('[role="menuitem"]:not(:disabled)')?.focus({ preventScroll: true });
    window.addEventListener('resize', fitMenu);
    document.addEventListener('mousedown', handleOutsideClick);
    return () => {
      window.removeEventListener('resize', fitMenu);
      document.removeEventListener('mousedown', handleOutsideClick);
    };
  }, [x, y, onClose]);

  return createPortal(
    <div
      ref={ref}
      className="terminal-tab-context-menu sftp-file-menu"
      role="menu"
      aria-label="Remote file actions"
      onKeyDown={(event) => {
        if (event.key === 'Escape') {
          event.stopPropagation();
          onClose();
          trigger.focus({ preventScroll: true });
          return;
        }
        const buttons = Array.from(ref.current?.querySelectorAll<HTMLButtonElement>('[role="menuitem"]:not(:disabled)') ?? []);
        const current = buttons.findIndex((button) => button === document.activeElement);
        let next: number;
        if (event.key === 'ArrowDown') next = (current + 1) % buttons.length;
        else if (event.key === 'ArrowUp') next = (Math.max(0, current) - 1 + buttons.length) % buttons.length;
        else if (event.key === 'Home') next = 0;
        else if (event.key === 'End') next = buttons.length - 1;
        else return;
        event.preventDefault();
        buttons[next]?.focus();
      }}
    >
      {children}
    </div>,
    document.body
  );
}

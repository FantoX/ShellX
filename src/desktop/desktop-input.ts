import type { DesktopInput } from '../host/types';

interface InputOptions {
  /** The part of the page that shows the desktop, inside of `view`. */
  picture: HTMLElement;
  /** The size of the remote desktop. */
  size: () => { width: number; height: number };
  sharesClipboard: boolean;
  /** Command keys send Control, so the usual Mac shortcuts work on the other side. */
  mac: boolean;
  send: (events: DesktopInput[]) => void;
}

const wheelSteps = (delta: number, mode: number): number => delta * (mode === 0 ? 1.2 : mode === 1 ? 40 : 120);
const clamp = (value: number, low: number, high: number): number => Math.min(high, Math.max(low, value));

/**
 * Sends the mouse and the keyboard to a remote desktop while `view` has the focus.
 * Nothing of it reaches the shortcuts of ShellX, except Ctrl+Alt+Home, which leaves the desktop.
 */
export function captureInput(view: HTMLElement, { picture, size, sharesClipboard, mac, send }: InputOptions): () => void {
  let move: DesktopInput | undefined;
  /** Where the pointer is. Mouse events only have whole CSS pixels, pointer events are exact. */
  let spot: DesktopInput | undefined;
  let frame: number | undefined;
  let focused = false;
  let locksKnown = false;
  const turned = { x: 0, y: 0 };

  const flush = (...events: DesktopInput[]): void => {
    if (frame !== undefined) cancelAnimationFrame(frame);
    frame = undefined;
    const all = move ? [move, ...events] : events;
    move = undefined;
    if (all.length > 0) send(all);
  };

  const stop = (event: Event): void => {
    event.preventDefault();
    event.stopPropagation();
  };

  /** Num Lock and the others may have changed while another window had the keyboard. */
  const locks = (event: MouseEvent | KeyboardEvent): DesktopInput[] => {
    if (locksKnown) return [];
    locksKnown = true;
    const on = (key: string): boolean => event.getModifierState(key);
    return [{ type: 'locks', scroll: on('ScrollLock'), num: on('NumLock'), caps: on('CapsLock') }];
  };

  const place = (event: MouseEvent): DesktopInput | undefined => {
    const { width, height } = size();
    const bounds = picture.getBoundingClientRect();
    if (width === 0 || height === 0 || bounds.width === 0 || bounds.height === 0) return undefined;
    // The browser draws the picture at whole pixels of the display. The little extra is for rounding errors.
    const density = window.devicePixelRatio;
    const at = (point: number, start: number, shown: number, length: number): number =>
      clamp(Math.floor(((point - Math.round(start * density) / density) * length) / shown + 0.01), 0, length - 1);
    return {
      type: 'move',
      x: at(event.clientX, bounds.left, bounds.width, width),
      y: at(event.clientY, bounds.top, bounds.height, height)
    };
  };

  const onFocus = (): void => {
    if (focused) return;
    focused = true;
    locksKnown = false;
    if (sharesClipboard) flush({ type: 'clipboard' });
  };
  // The other side must not keep a key pressed that is released somewhere else.
  const onBlur = (): void => {
    if (!focused) return;
    focused = false;
    flush({ type: 'release' });
  };

  const onKey = (event: KeyboardEvent): void => {
    stop(event);
    const down = event.type === 'keydown';
    let { code, key } = event;
    if (down && code === 'Home' && event.ctrlKey && event.altKey) {
      view.blur();
      return;
    }
    const command = code === 'MetaLeft' || code === 'MetaRight';
    if (command) {
      // Windows and Linux open their own menu with this key.
      if (!mac) return;
      code = code === 'MetaLeft' ? 'ControlLeft' : 'ControlRight';
      key = 'Control';
    }
    const events: DesktopInput[] = code.endsWith('Lock') ? [] : locks(event);
    events.push({ type: 'key', code, key, down });
    // A Mac does not report keys that are released before the Command key.
    if (command && !down) events.push({ type: 'release' });
    flush(...events);
  };

  const onPointerDown = (event: PointerEvent): void => {
    // Dragging goes on outside of the picture.
    view.setPointerCapture(event.pointerId);
    spot = place(event) ?? spot;
  };
  const onMove = (event: PointerEvent): void => {
    spot = place(event) ?? spot;
    move = spot;
    // One place for each drawing is enough.
    if (move && frame === undefined) frame = requestAnimationFrame(() => flush());
  };
  const onButton = (event: MouseEvent): void => {
    // Not stopped, because open menus close with it.
    event.preventDefault();
    const down = event.type === 'mousedown';
    if (down) view.focus({ preventScroll: true });
    const at = spot ?? place(event);
    if (!at) return;
    move = at;
    flush(...locks(event), { type: 'button', button: event.button, down });
  };
  const onWheel = (event: WheelEvent): void => {
    stop(event);
    turned.x += wheelSteps(event.deltaX, event.deltaMode);
    turned.y -= wheelSteps(event.deltaY, event.deltaMode);
    const events: DesktopInput[] = [];
    for (const axis of ['x', 'y'] as const) {
      const amount = clamp(Math.trunc(turned[axis]), -255, 255);
      if (amount === 0) continue;
      // Touchpads turn in small steps that add up.
      turned[axis] = (turned[axis] - amount) % 1;
      events.push({ type: 'wheel', vertical: axis === 'y', amount });
    }
    if (events.length > 0) flush(...events);
  };

  const listeners: Array<[string, (event: never) => void]> = [
    ['focus', onFocus], ['blur', onBlur], ['keydown', onKey], ['keyup', onKey], ['pointerdown', onPointerDown],
    ['pointermove', onMove], ['mousedown', onButton], ['mouseup', onButton], ['wheel', onWheel],
    ['contextmenu', stop], ['auxclick', stop], ['dragstart', stop]
  ];
  for (const [name, listener] of listeners) {
    view.addEventListener(name, listener as EventListener, { passive: false });
  }
  if (document.activeElement === view) onFocus();

  return () => {
    for (const [name, listener] of listeners) view.removeEventListener(name, listener as EventListener);
    move = undefined;
    onBlur();
  };
}

/** Presses keys together and lets go of them, for combinations that the computer keeps for itself. */
export function pressTogether(...keys: Array<[code: string, key: string]>): DesktopInput[] {
  return [
    ...keys.map(([code, key]): DesktopInput => ({ type: 'key', code, key, down: true })),
    { type: 'release' }
  ];
}

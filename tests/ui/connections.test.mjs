import assert from 'node:assert/strict';
import { test } from 'node:test';
import { load } from './load.mjs';

const { comesBack, formatEndpoint, formatSerial, isDesktop } = load('src/sessions/connection-kinds.ts');
const { describeTraffic, formatBytes, isLoopback, tunnelEnd, tunnelStart } = load('src/panels/tunnel-text.ts');
const { desktopSize, pictureScale, readChanges } = load('src/desktop/desktop-picture.ts');
const { captureInput, pressTogether } = load('src/desktop/desktop-input.ts');
const { getConnectedServerTabs } = load('src/terminal/server-targets.ts');

test('names the end of every kind of connection', () => {
  const at = (connectionType, port, host = 'h') => formatEndpoint({ connectionType, port, host });
  assert.deepEqual([at('ssh', 22), at('ssh', 2222), at('rdp', 3389), at('vnc', 5901), at('raw', 23), at('serial', 0, 'COM7'), formatEndpoint({ host: 'h', port: 22 })],
    ['h', 'h:2222', 'h', 'h:5901', 'h:23', 'COM7', 'h']);
  assert.equal(formatSerial({ baudRate: 115200, dataBits: 7, stopBits: 2, parity: 'even', flowControl: 'none' }), '115200 7E2');
  assert.deepEqual(['ssh', 'serial', 'rdp', 'vnc', undefined].map((type) => isDesktop(type)), [false, false, true, true, false]);
});

test('lost connections come back if nobody has to type a password', () => {
  const back = (connectionType, hasStoredCredentials) => comesBack({ connectionType, hasStoredCredentials });
  assert.deepEqual([back('ssh', true), back('ssh', false), back('rdp', false), back('serial'), back('vnc', false), back('telnet')], [true, false, false, true, true, false]);
});

test('commands for servers never go to a serial port or a desktop', () => {
  const tab = (connectionType) => ({ id: connectionType, title: connectionType, status: 'connected', connectionId: connectionType,
    session: { connectionType, host: connectionType, port: 1, environment: 'dev' } });
  assert.deepEqual(getConnectedServerTabs(['ssh', 'serial', 'rdp', 'vnc', 'telnet'].map(tab)).map(({ id }) => id), ['ssh', 'telnet']);
});

test('describes tunnels', () => {
  const tunnel = { kind: 'local', listenHost: '::1', listenPort: 8080, targetHost: 'db.internal', targetPort: 5432 };
  assert.deepEqual([tunnelStart(tunnel), tunnelEnd(tunnel), tunnelEnd({ ...tunnel, kind: 'dynamic' })],
    ['[::1]:8080', 'db.internal:5432', 'any address']);
  for (const [host, own] of [['127.0.0.1', true], [' localhost ', true], ['::1', true], ['0.0.0.0', false], ['127.0.0.1.example', false], ['::', false]]) assert.equal(isLoopback(host), own, host);
  assert.deepEqual([0, 999, 1000, 15_300, 999_999, 2_500_000_000].map(formatBytes), ['0 B', '999 B', '1.0 KB', '15.3 KB', '1000 KB', '2.5 GB']);
  const traffic = { connections: 1, totalConnections: 3, sentBytes: 10, receivedBytes: 2000 };
  assert.equal(describeTraffic(traffic), '1 open, 3 in total, 10 B sent, 2.0 KB received');
  assert.equal(describeTraffic({ ...traffic, totalConnections: 0 }), 'Waiting for connections');
});

test('reads the pictures of a desktop', () => {
  const about = new TextEncoder().encode(JSON.stringify({ width: 9, height: 7, cursor: { kind: 'image', width: 1, height: 1, x: 0, y: 0 }, areas: [[1, 2, 2, 1], [0, 0, 1, 1]] }));
  const bytes = new Uint8Array(4 + about.length + 16);
  new DataView(bytes.buffer).setUint32(0, about.length, true);
  bytes.set(about, 4);
  bytes.set(Array.from({ length: 16 }, (_, i) => i), 4 + about.length);
  const { width, height, areas, cursorPixels } = readChanges(bytes.buffer);
  assert.deepEqual([width, height], [9, 7]);
  assert.deepEqual(areas.map(({ area, pixels }) => [area, [...pixels]]), [[[1, 2, 2, 1], [0, 1, 2, 3, 4, 5, 6, 7]], [[0, 0, 1, 1], [8, 9, 10, 11]]]);
  assert.deepEqual([...cursorPixels], [12, 13, 14, 15]);
});

test('fits a desktop into its tab without blurring it', () => {
  assert.deepEqual(desktopSize({ width: 1001, height: 601 }, 1.25), { width: 1250, height: 751, scale: 125 });
  assert.deepEqual(desktopSize({ width: 10, height: 10 }, 1), { width: 200, height: 200, scale: 100 });
  assert.deepEqual(desktopSize({ width: 9000, height: 9000 }, 2), { width: 8192, height: 8192, scale: 200 });
  // One pixel of the desktop is one of the display, although the tab is a little larger.
  assert.equal(pictureScale({ width: 1001, height: 601 }, { width: 1250, height: 751 }, 1.25), 0.8);
  assert.equal(pictureScale({ width: 1000, height: 600 }, { width: 2000, height: 600 }, 1), 0.5);
  // A little too large is made smaller instead of cut off.
  assert.equal(pictureScale({ width: 955, height: 540 }, { width: 1920, height: 1080 }, 2), 955 / 1920);
  assert.equal(pictureScale({ width: 1000, height: 600 }, { width: 100, height: 60 }, 1), 1);
});

/** Stands in for the page: a picture of 100 by 50 at 10, 20 that shows a desktop of 200 by 100. */
function desktop(options = {}) {
  const listeners = {};
  const sent = [];
  const draw = [];
  Object.assign(globalThis, {
    window: { devicePixelRatio: 1 }, document: { activeElement: null },
    requestAnimationFrame: (run) => draw.push(run), cancelAnimationFrame: () => { draw.length = 0; }
  });
  const view = {
    addEventListener: (name, listener) => { listeners[name] = listener; }, removeEventListener: (name) => { delete listeners[name]; },
    focus: () => listeners.focus?.(), blur: () => listeners.blur?.(), setPointerCapture: () => {}
  };
  const picture = { getBoundingClientRect: () => ({ left: 10, top: 20, width: 100, height: 50 }) };
  const stop = captureInput(view, { picture, size: () => ({ width: 200, height: 100 }), sharesClipboard: true, mac: false, send: (events) => sent.push(...events), ...options });
  const fire = (type, event = {}) => {
    let kept = false;
    listeners[type]({ type, clientX: 0, clientY: 0, button: 0, deltaX: 0, deltaY: 0, deltaMode: 0, getModifierState: (key) => key === 'NumLock',
      preventDefault: () => { kept = true; }, stopPropagation: () => {}, ...event });
    return kept;
  };
  const taken = () => { draw.splice(0).forEach((run) => run()); return sent.splice(0); };
  return { fire, taken, stop, view, listeners };
}
const locks = { type: 'locks', scroll: false, num: true, caps: false };

test('the mouse points at the exact place of a desktop', () => {
  const { fire, taken } = desktop();
  fire('pointermove', { clientX: 11, clientY: 21 });
  fire('pointermove', { clientX: 60.5, clientY: 45.5 });
  assert.deepEqual(taken(), [{ type: 'move', x: 101, y: 51 }], 'only the last place of a drawing');
  // The mouse event itself has whole numbers.
  fire('mousedown', { clientX: 60, clientY: 45, button: 2 });
  assert.deepEqual(taken(), [{ type: 'clipboard' }, { type: 'move', x: 101, y: 51 }, locks, { type: 'button', button: 2, down: true }]);
  fire('pointermove', { clientX: 5000, clientY: -5 });
  fire('mouseup', { button: 2 });
  assert.deepEqual(taken(), [{ type: 'move', x: 199, y: 0 }, { type: 'button', button: 2, down: false }], 'dragging may leave the picture');
});

test('small steps of a touchpad add up to the wheel', () => {
  const { fire, taken } = desktop();
  for (let i = 0; i < 5; i += 1) fire('wheel', { deltaY: 0.25 });
  assert.deepEqual(taken(), [{ type: 'wheel', vertical: true, amount: -1 }]);
  fire('wheel', { deltaY: -100 });
  assert.deepEqual(taken().map(({ amount }) => amount > 118 && amount < 121), [true]);
  fire('wheel', { deltaX: 3, deltaMode: 1 });
  assert.deepEqual(taken(), [{ type: 'wheel', vertical: false, amount: 120 }]);
});

test('keys belong to the desktop, except the ones of this computer', () => {
  const { fire, taken, view, stop, listeners } = desktop();
  view.focus();
  assert.equal(fire('keydown', { code: 'KeyF', key: 'f' }), true);
  assert.deepEqual(taken(), [{ type: 'clipboard' }, locks, { type: 'key', code: 'KeyF', key: 'f', down: true }]);
  fire('keydown', { code: 'MetaLeft', key: 'Meta' });
  assert.deepEqual(taken(), [], 'Windows opens its own menu');
  fire('keydown', { code: 'Home', key: 'Home', ctrlKey: true, altKey: true });
  assert.deepEqual(taken(), [{ type: 'release' }], 'leaving lets go of all keys');
  stop();
  assert.deepEqual(Object.keys(listeners), []);

  const mac = desktop({ mac: true, sharesClipboard: false });
  mac.view.focus();
  mac.fire('keydown', { code: 'MetaLeft', key: 'Meta' });
  mac.fire('keyup', { code: 'MetaLeft', key: 'Meta' });
  assert.deepEqual(mac.taken(), [locks, { type: 'key', code: 'ControlLeft', key: 'Control', down: true },
    { type: 'key', code: 'ControlLeft', key: 'Control', down: false }, { type: 'release' }]);
  assert.deepEqual(pressTogether(['ControlLeft', 'Control'], ['Delete', 'Delete']).map(({ type, code }) => code ?? type), ['ControlLeft', 'Delete', 'release']);
});

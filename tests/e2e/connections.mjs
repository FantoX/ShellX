// Drives the connections beside plain terminals: SSH tunnels, X11 windows, remote
// desktops over VNC and RDP, and the list of serial ports. No serial port is opened.
// Run it through npm run test:e2e, or after npm run build:debug and build:test-servers.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createCipheriv, randomBytes, randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { existsSync } from 'node:fs';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { connect, createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { createInterface } from 'node:readline';
import { setTimeout as delay } from 'node:timers/promises';
import ssh from 'ssh2';
import { freePort, host, keyPair, launch, listen, onWindows } from './harness.mjs';

const dir = await mkdtemp(join(tmpdir(), 'shellx-connections-'));
const quote = JSON.stringify;
const answer = (name, value) => writeFile(join(dir, name + '-answer.txt'), value);
const clipboard = join(dir, 'clipboard.txt');
const cleanup = [];
const serve = async (visitor) => {
  const server = createServer((socket) => visitor(socket.on('error', () => {})));
  cleanup.push(() => server.close());
  return listen(server);
};
/** Says who answers, then repeats everything. */
const echo = (name) => serve((socket) => { socket.write(name + ':'); socket.pipe(socket); });

/** Sends bytes to a port of this computer and waits for the answer. */
async function ask(port, bytes, wanted) {
  const socket = connect(port, host);
  let answered = Buffer.alloc(0);
  try {
    await once(socket, 'connect');
    socket.write(bytes);
    for await (const data of socket.setTimeout(10000, () => socket.destroy(Error('No answer')))) {
      answered = Buffer.concat([answered, data]);
      if (answered.includes(wanted)) return answered;
    }
    throw Error(`Port ${port} closed after ${quote(answered.toString('latin1'))}`);
  } finally {
    socket.destroy();
  }
}

// An SSH server with tunnels in both directions and graphical programs.
const behind = await echo('behind the server');
const here = await echo('on this computer');
const visitors = [];
const sshServer = new ssh.Server({ hostKeys: [keyPair('ed25519').private] }, (client) => {
  const visitor = { client, x11: undefined, listening: new Map() };
  // The first visit only fetches the server key for the question about it.
  client.on('ready', () => visitors.push(visitor));
  client.on('error', () => {}).on('close', () => visitor.listening.forEach((server) => server.close()));
  client.on('authentication', (context) => context.method === 'password' && context.password === 'test-secret' ? context.accept() : context.reject(['password']));
  client.on('tcpip', (accept, reject, info) => {
    const target = connect(info.destPort, info.destIP === 'inner.invalid' ? host : info.destIP);
    target.once('connect', () => {
      const channel = accept();
      channel.on('error', () => {}).pipe(target).pipe(channel);
    }).once('error', () => reject());
  });
  client.on('request', (accept, reject, name, info) => {
    if (name === 'cancel-tcpip-forward') {
      visitor.listening.get(info.bindPort)?.close();
      return accept();
    }
    if (name !== 'tcpip-forward') return reject?.();
    const server = createServer((socket) => client.forwardOut(info.bindAddr, info.bindPort, socket.remoteAddress, socket.remotePort, (error, channel) => {
      if (error) return socket.destroy();
      channel.on('error', () => {}).pipe(socket.on('error', () => {})).pipe(channel);
    }));
    server.once('error', () => reject()).listen(info.bindPort, host, () => { visitor.listening.set(info.bindPort, server); accept(); });
  });
  client.on('session', (accept) => {
    const session = accept();
    session.on('pty', (accept) => accept?.());
    session.on('window-change', (accept) => accept?.());
    session.on('x11', (accept, _reject, info) => { visitor.x11 = info; accept?.(); });
    session.on('shell', (accept) => accept().on('error', () => {}).write('ready-from-ssh\r\n'));
  });
});
cleanup.push(() => sshServer.close());

// On Linux, the X server that shows ShellX itself also takes these programs.
const ownCookie = randomBytes(16);
const xClients = [];
const environment = {};
if (onWindows) {
  let port;
  do {
    port = await freePort();
  } while (port <= 6000);
  const xServer = createServer((socket) => socket.on('error', () => {}).once('data', (hello) => { xClients.push(hello); socket.write(Buffer.from([1, 0, 11, 0])); }));
  xServer.listen(port, host);
  await once(xServer, 'listening');
  cleanup.push(() => xServer.close());
  const text = (value) => { const bytes = Buffer.from(value); const length = Buffer.alloc(2); length.writeUInt16BE(bytes.length); return Buffer.concat([length, bytes]); };
  await writeFile(join(dir, 'Xauthority'), Buffer.concat([Buffer.from([1, 0]), text('here'), text(String(port - 6000)), text('MIT-MAGIC-COOKIE-1'), text(ownCookie)]));
  Object.assign(environment, { DISPLAY: `${host}:${port - 6000}`, XAUTHORITY: join(dir, 'Xauthority') });
}
/** A program on the server that opens a window. Resolves to the first answer of the X server. */
const openWindow = ({ client }, cookie) => new Promise((resolve) => client.x11(host, 6010, (error, channel) => {
  if (error) return resolve('refused');
  const name = Buffer.from('MIT-MAGIC-COOKIE-1\0\0');
  channel.on('error', () => {}).once('data', (data) => { resolve(data[0]); channel.destroy(); }).once('close', () => resolve('closed'));
  channel.write(Buffer.concat([Buffer.from([0x6c, 0, 11, 0, 0, 0, 18, 0, 16, 0, 0, 0]), name, cookie]));
}));

// A VNC server with a blue desktop. The keys G, R and C draw, resize and copy.
const vncPassword = 'vnc-pass';
const vnc = { keys: [], places: [], copied: [], signIns: [] };
const colors = { blue: [20, 60, 200, 255], green: [30, 200, 60, 255], red: [220, 30, 30, 255] };
function encrypt(password, challenge) {
  const key = Buffer.alloc(8);
  Buffer.from(password, 'latin1').copy(key);
  for (let i = 0; i < 8; i++) key[i] = parseInt(key[i].toString(2).padStart(8, '0').split('').reverse().join(''), 2);
  // Three times the same key is plain DES, which OpenSSL no longer offers.
  const cipher = createCipheriv('des-ede3-ecb', Buffer.concat([key, key, key]), null).setAutoPadding(false);
  return Buffer.concat([cipher.update(challenge), cipher.final()]);
}
const numbers = (...values) => { const bytes = Buffer.alloc(values.length * 2); values.forEach((value, i) => bytes.writeUInt16BE(value & 0xffff, i * 2)); return bytes; };
const long = (value) => { const bytes = Buffer.alloc(4); bytes.writeInt32BE(value); return bytes; };
async function vncVisit(socket) {
  let size = [640, 400];
  let asked = false;
  let waiting = [];
  const chunks = socket[Symbol.asyncIterator]();
  let buffered = Buffer.alloc(0);
  const read = async (count) => {
    while (buffered.length < count) {
      const { value, done } = await chunks.next();
      if (done) throw Error('closed');
      buffered = Buffer.concat([buffered, value]);
    }
    const part = buffered.subarray(0, count);
    buffered = buffered.subarray(count);
    return part;
  };
  const picture = (x, y, width, height, color) => Buffer.concat([numbers(x, y, width, height), long(0), Buffer.alloc(width * height * 4, Buffer.from(color))]);
  const flush = () => {
    if (!asked || waiting.length === 0) return;
    socket.write(Buffer.concat([Buffer.from([0, 0]), numbers(waiting.length), ...waiting]));
    asked = false;
    waiting = [];
  };
  socket.write('RFB 003.008\n');
  assert.equal(String(await read(12)), 'RFB 003.008\n');
  socket.write(Buffer.from([1, 2]));
  assert.equal((await read(1))[0], 2);
  const challenge = randomBytes(16);
  socket.write(challenge);
  const accepted = (await read(16)).equals(encrypt(vncPassword, challenge));
  vnc.signIns.push(accepted);
  if (!accepted) return socket.end(Buffer.concat([long(1), long(14), Buffer.from('Wrong password')]));
  socket.write(long(0));
  await read(1);
  socket.write(Buffer.concat([numbers(...size), Buffer.from([32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0]), long(3), Buffer.from('Lab')]));
  for (;;) {
    const kind = (await read(1))[0];
    if (kind === 0) await read(19);
    else if (kind === 2) await read((await read(3)).readUInt16BE(1) * 4);
    else if (kind === 3) {
      asked = true;
      if ((await read(9))[0] === 0) {
        // A mouse pointer of 8 by 8 opaque points, then the whole desktop.
        waiting = [Buffer.concat([numbers(2, 3, 8, 8), long(-239), Buffer.alloc(256, 90), Buffer.alloc(8, 255)]), picture(0, 0, ...size, colors.blue)];
      }
      flush();
    } else if (kind === 4) {
      const [down, , , ...key] = await read(7);
      const name = String.fromCharCode(Buffer.from(key).readUInt32BE());
      vnc.keys.push([name, down]);
      if (!down) continue;
      if (name === 'g') waiting.push(picture(200, 50, 40, 40, colors.green));
      if (name === 'r') { size = [800, 500]; waiting.push(Buffer.concat([numbers(0, 0, ...size), long(-223)])); }
      if (name === 'c') socket.write(Buffer.concat([Buffer.from([3, 0, 0, 0]), long(14), Buffer.from('größe from VNC', 'latin1')]));
      flush();
    } else if (kind === 5) {
      const place = await read(5);
      vnc.places.push([place[0], place.readUInt16BE(1), place.readUInt16BE(3)]);
    } else {
      assert.equal(kind, 6);
      vnc.copied.push((await read((await read(7)).readUInt32BE(3))).toString('latin1'));
    }
  }
}
const vncPort = await serve((socket) => vncVisit(socket).catch(() => socket.destroy()));

// The RDP server is a Rust program, because no other small one exists.
const rdpProgram = resolve('src-tauri/target/debug/examples/rdp-server' + (onWindows ? '.exe' : ''));
assert.ok(existsSync(rdpProgram), 'Build the RDP server first: npm run build:test-servers');
const rdp = spawn(rdpProgram, ['tester', 'rdp-pass'], { windowsHide: true, stdio: ['ignore', 'pipe', 'inherit'] });
cleanup.push(() => rdp.kill());
const rdpReports = [];
const rdpLines = createInterface({ input: rdp.stdout });
rdpLines.on('line', (line) => rdpReports.push(JSON.parse(line)));
await once(rdpLines, 'line');
const { port: rdpPort, fingerprint } = rdpReports[0];

const { run, call, wait, close } = await launch(dir, environment);
const press = (text, within = 'body') => wait(() => run(`(() => { const button = [...document.querySelector(${quote(within)})?.querySelectorAll('button') ?? []].find(b => !b.disabled && (b.textContent.trim() === ${quote(text)} || b.getAttribute('aria-label') === ${quote(text)})); button?.click(); return !!button; })()`), 'button ' + text);
const fill = (label, value, at = 0) => wait(() => run(`(() => {
  const box = [...document.querySelectorAll('.field')].filter(f => f.querySelector('span')?.textContent === ${quote(label)})[${at}]?.querySelector('input,select');
  if (!box) return false;
  Object.getOwnPropertyDescriptor(Object.getPrototypeOf(box), 'value').set.call(box, ${quote(String(value))});
  box.dispatchEvent(new Event(box.tagName === 'SELECT' ? 'change' : 'input', { bubbles: true }));
  return true;
})()`), 'field ' + label);
const open = (name) => wait(() => run(`(() => { const row = document.querySelector('[aria-label=${quote('Open ' + name)}]'); row?.dispatchEvent(new MouseEvent('dblclick', { bubbles: true })); return !!row; })()`), 'session ' + name);
/** The pane in front, with what it says about the connection. */
const pane = (code) => run(`(() => { const pane = document.querySelector('.terminal-pane.is-visible.is-active'); return pane && (${code}); })()`);
const status = (name, wanted) => wait(() => pane(`pane.querySelector('.terminal-session-name').textContent === ${quote(name)} && pane.querySelector('.connection-label').textContent === ${quote(wanted)}`), `${name} ${wanted}`);
const notice = async (pattern) => { await wait(async () => pattern.test(await pane(`pane.querySelector('.desktop-notice')?.textContent ?? ''`)), String(pattern)); };
const color = (x, y, wanted) => wait(async () => {
  const found = await pane(`[...pane.querySelector('canvas').getContext('2d').getImageData(${x}, ${y}, 1, 1).data]`);
  return found?.every((value, i) => Math.abs(value - wanted[i]) < 9);
}, `color ${wanted} at ${x},${y}`);
const size = (wanted) => wait(async () => quote(await pane(`[pane.querySelector('canvas').width, pane.querySelector('canvas').height]`)) === quote(wanted), 'desktop of ' + wanted);
const keyEvent = (type, key, code, more = {}) => `view.dispatchEvent(new KeyboardEvent('${type}', { key: '${key}', code: '${code}', bubbles: true, cancelable: true, ...${quote(more)} }));`;
const onView = (code) => run(`(() => { const view = document.querySelector('.terminal-pane.is-visible.is-active .desktop-view'); ${code} return true; })()`);
const type = (key, code) => onView(keyEvent('keydown', key, code) + keyEvent('keyup', key, code));
/** A window in the background gets no focus events of its own. */
const visit = () => onView(`view.focus(); view.dispatchEvent(new FocusEvent('blur')); view.dispatchEvent(new FocusEvent('focus'));`);
const mouse = (kind, x, y, button = 0) => onView(`const canvas = view.querySelector('canvas'); const at = canvas.getBoundingClientRect();
  const event = { button: ${button}, bubbles: true, cancelable: true,
    clientX: at.left + ${x + 0.5} * at.width / canvas.width, clientY: at.top + ${y + 0.5} * at.height / canvas.height };
  canvas.dispatchEvent(new PointerEvent('pointermove', event));
  canvas.dispatchEvent(new MouseEvent('${kind}', event));`);
const rows = () => run(`[...document.querySelectorAll('.tunnel-row')].map(row => row.innerText.replace(/\\s+/g, ' ').trim())`);
const row = (pattern) => wait(async () => (await rows()).find((text) => pattern.test(text)), String(pattern));

try {
  const profile = (name, connectionType, port, more = {}) => ({
    id: randomUUID(), name, connectionType, host, port, username: '', authType: 'password', groupName: 'Tests', environment: 'dev',
    keepAliveEnabled: false, keepAliveIntervalSeconds: 30, loggingEnabled: false, ...more
  });
  const tunnel = (kind, listenPort, targetPort, more = {}) => ({
    id: randomUUID(), kind, listenHost: host, listenPort, ...(kind !== 'dynamic' && { targetHost: host, targetPort }), autoStart: true, ...more
  });
  const [localPort, remotePort, socksPort, closedPort] = [await freePort(), await freePort(), await freePort(), await freePort()];
  const bastion = profile('Bastion', 'ssh', await listen(sshServer), { username: 'fixture', x11Forwarding: true, tunnels: [tunnel('local', localPort, behind)] });
  const lab = profile('Lab screen', 'vnc', vncPort);
  await call('security.setup', { password: 'ExampleVault!123', askForPasswordOnOpen: true });
  await call('session.save', { profile: bastion, credentials: { password: 'test-secret' } });
  await call('session.save', { profile: lab });
  for (const wrong of [{ listenPort: 0 }, { kind: 'odd' }, { targetHost: 'a b' }]) {
    await assert.rejects(call('session.save', { profile: { ...bastion, tunnels: [{ ...bastion.tunnels[0], ...wrong }] } }));
  }
  await run('localStorage.setItem("shellx.settings", JSON.stringify({ autoReconnectEnabled: true, autoReconnectIntervalSeconds: 2 })); location.reload(); true');
  await delay(800);
  await wait(() => run('!!document.querySelector(".session-row-open")'), 'the sessions');
  await run('window.states = []; window.shellx.terminal.onStatus((event) => states.push(event)); true');

  await answer('trust', 'yes');
  await open('Bastion');
  await status('Bastion', 'connected');
  await ask(localPort, 'through the tunnel', 'behind the server:through the tunnel');
  await press('Tunnels');
  await row(/^127\.0\.0\.1:\d+ to 127\.0\.0\.1:\d+ Local\. .*1 in total.*Starts with this session$/);

  await press('New');
  await fill('Kind', 'remote');
  await fill('Port', remotePort);
  await fill('Port', here, 1);
  await press('Add tunnel');
  await row(/Remote\. Waiting for connections/);
  await ask(remotePort, 'from the server', 'on this computer:from the server');
  await row(/Remote\. .*1 in total/);
  await press('New');
  await fill('Kind', 'dynamic');
  await fill('Port', localPort);
  await press('Add tunnel');
  // The port is taken, which the form says without losing what was typed.
  await wait(() => run(`[...document.querySelectorAll('.tunnel-problem')].some(p => /already in use/.test(p.textContent))`), 'the busy port');
  await press(`Edit tunnel ${host}:${localPort}`, '.tunnel-row:last-child');
  await fill('Port', socksPort);
  await press('Save tunnel');
  await press(`Start tunnel ${host}:${socksPort}`);
  await row(/SOCKS proxy\. Waiting/);
  const name = Buffer.from('inner.invalid');
  const greeting = Buffer.from([5, 1, 0]);
  const request = (port) => Buffer.concat([greeting, Buffer.from([5, 1, 0, 3, name.length]), name, numbers(port)]);
  await ask(socksPort, Buffer.concat([request(behind), Buffer.from('by name')]), 'behind the server:by name');
  assert.notEqual((await ask(socksPort, request(closedPort), Buffer.from([5, 0, 5])))[3], 0);
  await row(/SOCKS proxy\. .*could not connect to inner\.invalid/);
  console.log('Local, remote and SOCKS tunnels carry connections and explain problems');

  const saved = (await call('session.list')).find(({ id }) => id === bastion.id);
  assert.deepEqual(saved.tunnels.map(({ kind, listenPort }) => [kind, listenPort]), [['local', localPort], ['remote', remotePort], ['dynamic', socksPort]]);
  const second = randomUUID();
  await call('session.connect', { ...saved, connectionId: second });
  const carried = (await call('tunnel.list', second)).map(({ listenPort, status }) => [listenPort, status]);
  assert.deepEqual(carried.sort(), [localPort, remotePort, socksPort].map((port) => [port, 'running']).sort(), 'a second tab sees the tunnels of the first one');
  await call('tunnel.stop', second, saved.tunnels[0].id);
  await row(/Local\. Not running/);
  await call('session.disconnect', second);
  await assert.rejects(ask(localPort, 'x', 'x'), { code: 'ECONNREFUSED' });
  await press(`Delete tunnel ${host}:${remotePort}`);
  assert.match(await wait(() => readFile(join(dir, 'question-prompt.txt'), 'utf8').catch(() => ''), 'the question'), /Delete the tunnel/);
  await delay(300);
  assert.ok(await run(`!!document.querySelector('[aria-label="Delete tunnel ${host}:${remotePort}"]')`), 'a no keeps the tunnel');
  await writeFile(join(dir, 'question-answer.txt'), 'yes');
  await press(`Delete tunnel ${host}:${remotePort}`);
  await wait(async () => (await rows()).length === 2, 'the deleted tunnel');
  await assert.rejects(ask(remotePort, 'x', 'x'), { code: 'ECONNREFUSED' });
  // A lost connection comes back with everything that starts with the session.
  await run('states.length = 0; true');
  visitors[0].client.end();
  await wait(() => run('states.some(e => e.status === "connected")'), 'the reconnect');
  await ask(localPort, 'again', 'behind the server:again');
  await ask(socksPort, Buffer.concat([request(behind), Buffer.from('again')]), 'behind the server:again');
  console.log('Tunnels are saved, stopped, deleted and started again after a lost connection');

  const visitor = visitors.at(-1);
  assert.equal(visitor.x11.protocol, 'MIT-MAGIC-COOKIE-1');
  const cookie = Buffer.from(String(visitor.x11.cookie), 'hex');
  assert.equal(cookie.length, 16);
  assert.equal(await openWindow(visitor, cookie), 1, 'the X server accepts the program');
  if (onWindows) {
    assert.ok(xClients[0].subarray(-16).equals(ownCookie) && !xClients[0].includes(cookie), 'the X server gets its own cookie');
  }
  assert.equal(await openWindow(visitor, randomBytes(16)), 'closed');
  assert.equal(xClients.length, onWindows ? 1 : 0);
  const plain = randomUUID();
  await call('session.connect', { ...saved, x11Forwarding: false, connectionId: plain });
  assert.equal(visitors.at(-1).x11, undefined);
  assert.equal(await openWindow(visitors.at(-1), cookie), 'refused');
  await call('session.disconnect', plain);
  console.log('Windows of the server reach the X server of this computer, and only with the right cookie');

  await press('Sessions');
  await open('Lab screen');
  await fill('Password', 'wrong');
  await press('Connect Once');
  await notice(/did not accept the password: Wrong password/);
  await delay(2500);
  assert.deepEqual(vnc.signIns, [false], 'a wrong password is not tried again');
  await writeFile(clipboard, 'from this computer: größe');
  await press('Connect again');
  await fill('Password', vncPassword);
  await press('Connect Once');
  await status('Lab screen', 'connected');
  await size([640, 400]);
  await color(10, 10, colors.blue);
  await color(639, 399, colors.blue);
  assert.match(await pane(`pane.querySelector('.desktop-view').style.cursor`), /url\("data:image\/png/);
  await visit();
  await wait(() => vnc.copied.length > 0, 'the text for the server');
  assert.equal(vnc.copied[0], 'from this computer: größe');
  await type('g', 'KeyG');
  await color(210, 60, colors.green);
  await color(10, 10, colors.blue);
  assert.deepEqual(vnc.keys, [['g', 1], ['g', 0]]);
  await type('c', 'KeyC');
  await wait(async () => (await readFile(clipboard, 'utf8')) === 'größe from VNC', 'the text of the server');
  await mouse('mousedown', 210, 60);
  await mouse('mouseup', 210, 60);
  await wait(() => vnc.places.some(([buttons]) => buttons === 1), 'the click');
  assert.deepEqual(vnc.places.filter(([buttons]) => buttons === 1).at(-1), [1, 210, 60]);
  await type('r', 'KeyR');
  await size([800, 500]);
  await color(799, 499, colors.blue);
  console.log('VNC shows the desktop, takes keys, mouse and clipboard, and follows a new size');

  await press('New Session');
  await fill('Session Name', 'Office');
  await fill('Connection Method', 'rdp');
  await fill('Host / IP Address', host);
  await fill('Port', rdpPort);
  await fill('Username', 'tester');
  await fill('Password', 'rdp-pass');
  await press('Save & Connect');
  await notice(/The certificate was not trusted/);
  const question = await readFile(join(dir, 'certificate-prompt.txt'), 'utf8');
  assert.ok(question.includes(fingerprint) && question.includes(`${host}:${rdpPort}`), question);
  await answer('certificate', 'yes');
  await writeFile(clipboard, 'for the office');
  await press('Connect again');
  await status('Office', 'connected');
  await rm(join(dir, 'certificate-answer.txt'));
  await color(10, 10, colors.blue);
  await color(70, 70, colors.red);
  const fits = () => pane(`(() => { const view = pane.querySelector('.desktop-view'); const canvas = view.querySelector('canvas'); return Math.abs(canvas.width - view.clientWidth * devicePixelRatio) < 3 && Math.abs(canvas.height - view.clientHeight * devicePixelRatio) < 3; })()`);
  assert.ok(await fits(), 'the desktop fills the tab');
  const reported = (test, label) => wait(() => rdpReports.find(test), label);
  await visit();
  await reported(({ clipboard }) => clipboard === 'for the office', 'the text for the server');
  await type('g', 'KeyG');
  await color(260, 70, colors.green);
  await type('c', 'KeyC');
  await wait(async () => (await readFile(clipboard, 'utf8')).replace('\r', '') === 'from the server: größe €\nsecond line', 'the text of the server');
  await mouse('mousedown', 70, 70);
  await mouse('mouseup', 70, 70);
  await reported(({ mouse }) => /^Button { x: 70, y: 70, button: Left, pressed: true/.test(mouse), 'the click');
  await press('Send Ctrl+Alt+Del', '.terminal-pane.is-visible.is-active');
  await reported(({ key }) => /Pressed .*code: 83, extended: true/.test(key), 'Ctrl+Alt+Del');
  await onView(`view.style.maxHeight = '400px'; view.style.maxWidth = '700px';`);
  await reported(({ resize }) => resize, 'the new size');
  await wait(fits, 'the desktop in its new size');
  await color(70, 70, colors.red);
  await run('states.length = 0; true');
  await type('l', 'KeyL');
  await wait(() => run('states.some(e => e.status === "disconnected") && states.at(-1).status === "connected"'), 'the way back after a lost connection');
  await status('Office', 'connected');
  await color(70, 70, colors.red);
  // The server takes one visitor at a time.
  await type('l', 'KeyL');
  await assert.rejects(call('session.connect', { ...profile('Office', 'rdp', rdpPort, { username: 'tester' }), password: 'wrong', connectionId: randomUUID() }), /did not accept/);
  await status('Office', 'connected');
  const office = (await call('session.list')).find(({ name }) => name === 'Office');
  assert.deepEqual([office.connectionType, office.username, office.hasStoredCredentials, office.desktop], ['rdp', 'tester', true, { size: 'fit', clipboard: true }]);
  console.log('RDP asks for the certificate, shows the desktop, takes keys, mouse and clipboard, and resizes');

  const ports = await call('serial.listPorts');
  assert.ok(Array.isArray(ports) && ports.every((port) => typeof port === 'string'));
  const missing = onWindows ? 'COM250' : '/dev/ttyUSB250';
  const serial = (port) => call('session.connect', { ...profile('Console', 'serial', 0), host: port, connectionId: randomUUID() });
  await assert.rejects(serial(missing), new RegExp(`${missing} is not there`));
  for (const other of [onWindows ? '\\\\.\\PhysicalDrive0' : '/dev/../etc/passwd', 'server.invalid']) await assert.rejects(serial(other), /not a serial port/);
  await press('New Session');
  await fill('Session Name', 'Switch');
  await fill('Connection Method', 'serial');
  // Nothing is saved or opened, whatever this computer suggests.
  await fill('Serial Port', 'server.invalid');
  await press('Save Configuration');
  await wait(() => run(`/server\\.invalid is not a serial port/.test(document.querySelector('.form-error')?.textContent)`), 'the reason in the form');
  await press('Close connection form');
  await call('session.save', { profile: { ...profile('Switch', 'serial', 0), host: missing, serial: { baudRate: 115200, dataBits: 7, stopBits: 2, parity: 'even', flowControl: 'rtscts' } } });
  assert.deepEqual((await call('session.list')).find(({ name }) => name === 'Switch').serial,
    { baudRate: 115200, dataBits: 7, stopBits: 2, parity: 'even', flowControl: 'rtscts' });
  console.log('Serial ports are listed, and nothing else can be opened as one');
} catch (error) {
  console.error(error);
  console.error('Page:', await run('document.body.innerText.slice(0, 1500)').catch(() => 'gone'));
  process.exitCode = 1;
} finally {
  await close();
  for (const clean of cleanup) clean();
  visitors.forEach(({ client }) => client.end());
  await rm(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 300 });
}
process.exit();

// Shared parts of the end-to-end tests. Debug builds only: a fixture folder replaces
// the user's data, dialogs and known_hosts. Windows is driven through WebView2's
// debugging port, Linux through WebKitWebDriver.
import { execFileSync, spawn } from 'node:child_process';
import { createCipheriv, createHash, createHmac, generateKeyPairSync } from 'node:crypto';
import { once } from 'node:events';
import { existsSync, readdirSync, rmdirSync } from 'node:fs';
import { createServer } from 'node:net';
import { basename, join, resolve } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import ssh from 'ssh2';

export const host = '127.0.0.1';
export const onWindows = process.platform === 'win32';
export const listen = async server => {
  server.listen(0, host);
  await once(server, 'listening');
  return server.address().port;
};

// Remote commands run in a real shell, so the real scripts are tested.
export const bash = !onWindows ? '/bin/bash' : [process.env.ProgramFiles, process.env.LOCALAPPDATA && join(process.env.LOCALAPPDATA, 'Programs')]
  .filter(Boolean).map(root => join(root, 'Git', 'usr', 'bin', 'bash.exe')).find(existsSync);
export const posix = path => !onWindows ? path : path.replaceAll('\\', '/').replace(/^([A-Z]):/i, (_, drive) => '/' + drive.toLowerCase());

// ssh2 drops a leading zero byte, so about 1 in 256 of its Ed25519 keys is malformed.
export const keyPair = (type, options) => {
  for (;;) {
    const pair = ssh.utils.generateKeyPairSync(type, options);
    if (!(ssh.utils.parseKey(pair.public) instanceof Error)) return pair;
  }
};

/** A new Ed25519 key in the encrypted file format of PuTTY (version 2). */
export const puttyKey = (passphrase) => {
  const { privateKey } = generateKeyPairSync('ed25519');
  const { d, x } = privateKey.export({ format: 'jwk' });
  const string = (data) => {
    const bytes = Buffer.from(data);
    const length = Buffer.alloc(4);
    length.writeUInt32BE(bytes.length);
    return Buffer.concat([length, bytes]);
  };
  const sha1 = (...parts) => createHash('sha1').update(Buffer.concat(parts.map(part => Buffer.from(part)))).digest();
  const open = Buffer.concat([string('ssh-ed25519'), string(Buffer.from(x, 'base64url'))]);
  const seed = string(Buffer.from(d, 'base64url'));
  const secret = Buffer.concat([seed, sha1(seed).subarray(0, -seed.length & 15)]);
  const key = Buffer.concat([sha1([0, 0, 0, 0], passphrase), sha1([0, 0, 0, 1], passphrase)]).subarray(0, 32);
  const cipher = createCipheriv('aes-256-cbc', key, Buffer.alloc(16)).setAutoPadding(false);
  const mac = createHmac('sha1', sha1('putty-private-key-file-mac-key', passphrase))
    .update(Buffer.concat(['ssh-ed25519', 'aes256-cbc', 'test', open, secret].map(string))).digest('hex');
  const lines = (data) => data.toString('base64').match(/.{1,64}/g);
  const file = ['PuTTY-User-Key-File-2: ssh-ed25519', 'Encryption: aes256-cbc', 'Comment: test',
    `Public-Lines: ${lines(open).length}`, ...lines(open),
    `Private-Lines: ${lines(secret).length}`, ...lines(Buffer.concat([cipher.update(secret), cipher.final()])), `Private-MAC: ${mac}`, ''];
  return { private: file.join('\r\n'), public: `ssh-ed25519 ${open.toString('base64')}` };
};

// SHELLX_TEST_APP names an installed debug build instead.
const binary = resolve(process.env.SHELLX_TEST_APP ?? 'src-tauri/target/debug/shellx-native' + (onWindows ? '.exe' : ''));
const start = (dir, env) => {
  const app = spawn(binary, [], {
    windowsHide: true, stdio: 'inherit',
    env: { ...process.env, SHELLX_NATIVE_FIXTURE_DIR: dir, WEBVIEW2_USER_DATA_FOLDER: join(dir, 'webview'), ...env }
  });
  // Tauri also creates an empty folder for the app identity of the test.
  const local = process.env.LOCALAPPDATA;
  if (onWindows) app.once('exit', () => readdirSync(local)
    .filter(name => name.startsWith('com.fantox.') && name.endsWith('.' + basename(dir)))
    .forEach(name => { try { rmdirSync(join(local, name)); } catch { /* In use by a second copy. */ } }));
  return app;
};
// Looks for the ShellX window itself, because the process also owns helper windows.
export const windowVisible = pid => execFileSync('powershell.exe', ['-NoProfile', '-Command', `
  Add-Type -Namespace Test -Name Windows -MemberDefinition '
    public delegate bool Each(System.IntPtr window, System.IntPtr unused);
    [DllImport("user32.dll")] public static extern bool EnumWindows(Each each, System.IntPtr unused);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(System.IntPtr window);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(System.IntPtr window, out uint pid);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern int GetWindowText(System.IntPtr window, System.Text.StringBuilder text, int size);
    public static string Find(uint wanted, string title) {
      string found = "missing";
      EnumWindows((window, unused) => {
        uint owner; GetWindowThreadProcessId(window, out owner);
        var text = new System.Text.StringBuilder(200); GetWindowText(window, text, 200);
        if (owner == wanted && text.ToString() == title) found = IsWindowVisible(window) ? "visible" : "hidden";
        return true;
      }, System.IntPtr.Zero);
      return found;
    }'
  [Test.Windows]::Find(${pid}, 'ShellX')`], { encoding: 'utf8', windowsHide: true }).trim();
// Starts ShellX again while it runs, and returns the exit code of the new process.
export const startAgain = async dir => {
  const app = start(dir, {});
  const [code] = await Promise.race([once(app, 'exit'), delay(15000, ['still running'], { ref: false })]);
  if (code === 'still running') app.kill();
  return code;
};

export async function launch(dir, env = {}) {
  if (!onWindows) return launchWithWebDriver(dir, env);
  const debugPort = await freePort();
  const app = start(dir, { SHELLX_TEST_DEBUG_PORT: String(debugPort), ...env });
  return control(app, debugPort, url => url.includes('tauri.localhost'));
}

// Runs without a debugging port, so the page is asked again and again for results.
async function launchWithWebDriver(dir, env) {
  const port = await freePort();
  const app = spawn('WebKitWebDriver', ['--port=' + port], { stdio: ['ignore', 'inherit', 'inherit'], detached: true,
    env: { ...process.env, SHELLX_NATIVE_FIXTURE_DIR: dir, XDG_DATA_HOME: join(dir, 'webview'), XDG_CACHE_HOME: join(dir, 'webview'),
      TAURI_AUTOMATION: 'true', TAURI_WEBVIEW_AUTOMATION: 'true', ...env } });
  const request = async (method, path, body) => {
    const response = await fetch(`http://${host}:${port}${path}`, { method, body: body && JSON.stringify(body) });
    const { value } = await response.json();
    if (value?.error) throw Error(value.error + ': ' + value.message);
    return value;
  };
  const wait = waiting(app);
  let session;
  const close = async () => {
    if (session) await request('DELETE', '/session/' + session).catch(() => {});
    if (app.exitCode !== null || app.signalCode) return;
    const closed = once(app, 'exit');
    process.kill(-app.pid, 'SIGKILL');
    await closed;
  };
  try {
    await wait(() => fetch(`http://${host}:${port}/status`).then(() => true, () => false), 'WebKitWebDriver');
    ({ sessionId: session } = await request('POST', '/session',
      { capabilities: { alwaysMatch: { 'webkitgtk:browserOptions': { binary, args: [] } } } }));
    const execute = script => request('POST', `/session/${session}/execute/sync`, { script, args: [] });
    let count = 0;
    const run = async expression => {
      const id = ++count;
      await execute(`const all = window.__results ??= {}; const own = all[${id}] = {};
        Promise.resolve().then(() => { ${asFunctionBody(expression)} })
          .then(value => { own.value = value ?? null; own.done = true; }, error => { own.error = String(error?.message ?? error); own.done = true; });`);
      for (const until = Date.now() + 45000; Date.now() < until; await delay(25)) {
        const result = await execute(`const own = window.__results?.[${id}]; if (own?.done) delete window.__results[${id}]; return own ?? null;`);
        if (!result) return undefined; // The page was loaded again.
        if (result.error !== undefined) throw Error(result.error);
        if (result.done) return result.value;
      }
      throw Error('Timeout running ' + expression.slice(0, 200));
    };
    const pid = Number(execFileSync('pgrep', ['-P', String(app.pid), '-f', 'shellx-native'], { encoding: 'utf8' }).split('\n')[0]);
    return await ready({ app: { get exitCode() { return app.exitCode; }, pid }, wait, run, close });
  } catch (error) {
    await close();
    throw error;
  }
}
// The debugging port returns the value of the last statement. A script has to say so.
function asFunctionBody(code) {
  const valid = body => { try { new Function(body); return true; } catch { return false; } };
  const whole = `return (${code}\n);`;
  if (valid(whole)) return whole;
  for (let at = code.lastIndexOf(';'); at > 0; at = code.lastIndexOf(';', at - 1)) {
    const split = `${code.slice(0, at)}; return (${code.slice(at + 1)}\n);`;
    if (code.slice(at + 1).trim() && valid(split)) return split;
  }
  throw Error('Cannot run ' + code);
}

// Processes with this name that ShellX started itself.
export const childrenOf = (pid, name) => onWindows
  ? execFileSync('powershell.exe', ['-NoProfile', '-Command',
      `Get-CimInstance Win32_Process -Filter "ParentProcessId=${pid} AND Name='${name}'" | Select-Object -ExpandProperty ProcessId`],
    { encoding: 'utf8', windowsHide: true }).trim()
  : execFileSync('sh', ['-c', `pgrep -P ${pid} -x '${name}' || true`], { encoding: 'utf8' }).trim();

export const freePort = async () => {
  const reservation = createServer();
  const port = await listen(reservation);
  reservation.close();
  return port;
};

const waiting = app => async (fn, label) => {
  for (let i = 0; i < 250; i++) {
    if (app.exitCode !== null) throw Error('ShellX exited ' + app.exitCode);
    const result = await fn();
    if (result) return result;
    await delay(120);
  }
  throw Error('Timeout waiting for ' + label);
};
async function ready(shellx) {
  // The page starts only after the host settled what to do with older data.
  await shellx.wait(() => shellx.run('!!window.shellx && document.getElementById("root")?.childElementCount > 0'), 'the start screen');
  shellx.call = (name, ...args) => shellx.run('window.shellx.' + name + '(...' + JSON.stringify(args) + ')');
  return shellx;
}

// Drives the page of a running app through the debugging port of its browser engine.
export async function control(app, debugPort, isPage) {
  let socket;
  const wait = waiting(app);
  const close = async () => {
    socket?.close();
    if (app.exitCode !== null) return;
    const closed = once(app, 'exit');
    const task = spawn('taskkill.exe', ['/PID', String(app.pid), '/T', '/F'], { windowsHide: true });
    await once(task, 'exit');
    await closed;
    // On a busy computer its browser ends later, and until then a new start finds the data in use.
    const alive = () => fetch(`http://${host}:${debugPort}/json/version`).then(() => true, () => false);
    for (let i = 0; i < 100 && await alive(); i++) await delay(100);
  };
  let send;
  const attach = async () => {
    const pages = await (await fetch(`http://${host}:${debugPort}/json/list`)).json();
    const page = pages.find(x => x.type === 'page' && isPage(x.url));
    if (!page) return false;
    socket = new WebSocket(page.webSocketDebuggerUrl);
    await once(socket, 'open');
    let seq = 0;
    const pending = new Map();
    socket.onmessage = ({ data }) => {
      const msg = JSON.parse(data);
      if (msg.id) { pending.get(msg.id)?.(msg); pending.delete(msg.id); }
      else if (msg.method === 'Runtime.exceptionThrown') console.error(msg.params.exceptionDetails.exception?.description);
    };
    send = (method, params, limit = 45000) => new Promise((resolve, reject) => {
      const id = ++seq;
      const timer = setTimeout(() => reject(Error('Timeout ' + method)), limit);
      pending.set(id, msg => { clearTimeout(timer); resolve(msg); });
      socket.send(JSON.stringify({ id, method, params }));
    });
    await send('Runtime.enable', {}, 3000);
    const { result } = await send('Runtime.evaluate', { expression: 'location.href' }, 3000);
    return isPage(result.result.value);
  };
  try {
    // The page replaces an empty one while the app starts. Whoever is attached to the
    // empty one gets no more answers, so attach again until the page itself answers.
    await wait(() => attach().catch(() => false).then(attached => { if (!attached) socket?.close(); return attached; }), 'the page');
    const run = async expression => {
      const res = await send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true });
      if (res.result?.exceptionDetails) throw Error(res.result.exceptionDetails.exception?.description ?? res.result.exceptionDetails.text);
      if (res.error) throw Error(res.error.message);
      return res.result.result.value;
    };
    return await ready({ app, wait, run, close });
  } catch (error) {
    await close();
    throw error;
  }
}

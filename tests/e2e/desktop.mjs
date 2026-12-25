// Real windows, dialogs, tray and WSL. Windows only. It
// opens windows on the desktop, so leave the mouse and keyboard alone meanwhile.
import assert from 'node:assert/strict';
import { execFile, execFileSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { existsSync, realpathSync } from 'node:fs';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { promisify } from 'node:util';
import ssh from 'ssh2';
import { host, keyPair, launch, listen } from './harness.mjs';

const dir = await mkdtemp(join(tmpdir(), 'shellx-native-desktop-'));
const [yes, no] = ['6', '7'];
const desktop = async (pid, action, title, value = '') => JSON.parse((await promisify(execFile)('powershell.exe',
  ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', resolve('tests/e2e/desktop.ps1'), '-ProcessId', pid, '-Action', action, '-Title', title,
    ...(value ? ['-Value', value] : [])], { windowsHide: true })).stdout);

const server = new ssh.Server({ hostKeys: [keyPair('ed25519').private] }, client => client
  .on('error', () => {})
  .on('authentication', context => context.accept())
  .on('ready', () => client.on('session', accept => accept()
    .on('pty', accept => accept())
    .on('shell', accept => accept().write('ready')))));
const port = await listen(server);

let shellx;
try {
  // An old vault makes the first question appear before the page starts.
  await mkdir(join(dir, 'electron'));
  await writeFile(join(dir, 'electron', 'shellx-secure-vault.json'), '{}');
  for (const name of ['upgrade', 'trust', 'overwrite']) await writeFile(join(dir, name + '-answer.txt'), 'ask');
  const starting = launch(dir);
  await delay(1500);
  const pid = Number(execFileSync('powershell.exe', ['-NoProfile', '-Command',
    `(Get-Process shellx-native | Sort-Object StartTime | Select-Object -Last 1).Id`], { encoding: 'utf8' }));
  const upgrade = await desktop(pid, 'answer', 'Continue with your ShellX data?', no);
  assert.equal(upgrade.default, Number(yes));
  assert.match(upgrade.text, /master password stays the same/);
  shellx = await starting;
  assert.equal(shellx.app.pid, pid);
  const { call, run, wait } = shellx;
  assert.equal((await call('security.status')).configured, false, 'No starts empty');
  console.log('The offer to bring old data along is a real dialog, and No starts empty');

  const first = await desktop(pid, 'window', 'ShellX');
  assert.ok(first.visible && first.maximized, JSON.stringify(first));
  // Windows lets a maximized window reach a few pixels over the edge. Without a title bar it must not.
  assert.ok(first.size.every((length, i) => Math.abs(length - first.work[i]) <= 16 * first.scale), JSON.stringify(first));
  assert.deepEqual(await run('[innerWidth, innerHeight].map(n => Math.round(n * devicePixelRatio))').then(inner => inner.map((n, i) => n <= first.work[i])), [true, true]);
  assert.equal(await call('windowControls.isMaximized'), true);
  assert.equal(await call('windowControls.toggleMaximize'), false);
  const normal = await desktop(pid, 'window', 'ShellX');
  const wanted = first.work.map((length, i) => Math.min(Math.floor(length / first.scale * 0.9), [1440, 920][i]) * first.scale);
  assert.ok(normal.size.every((length, i) => Math.abs(length - wanted[i]) <= 20 * first.scale), JSON.stringify([normal, wanted]));
  console.log('The window opens maximized and returns to', normal.size.join(' x '));

  await call('windowControls.close');
  assert.equal((await desktop(pid, 'window', 'ShellX')).visible, false);
  assert.equal(await readFile(join(dir, 'notice.txt'), 'utf8'), 'Reopen ShellX from the system tray.');
  await desktop(pid, 'tray', '');
  await wait(async () => (await desktop(pid, 'window', 'ShellX')).visible, 'the window');
  console.log('A click on the tray icon brings the window back');

  // ---- Server keys ----
  await call('security.setup', { password: 'ExampleVault!123', askForPasswordOnOpen: true });
  const profile = { id: randomUUID(), name: 'Fixture', host, port, connectionType: 'ssh', username: 'me', authType: 'password', environment: 'dev',
    groupName: 'Fixture', loggingEnabled: false, keepAliveEnabled: false, keepAliveIntervalSeconds: 30 };
  const connect = () => call('session.connect', { ...profile, connectionId: randomUUID(), password: 'x', cols: 80, rows: 24 }).then(() => 'connected', e => e.message);
  await run('window.lines = []; window.shellx.terminal.onData(e => lines.push(e.data)); window.shellx.terminal.onError(e => lines.push(e.message)); true');
  const known = join(dir, '.ssh', 'known_hosts');
  let connecting = connect();
  const trust = await desktop(pid, 'answer', 'Trust this server?', no);
  assert.equal(trust.default, Number(no), 'Enter must not trust a server');
  assert.match(trust.text, /SHA256:[\w+/]{43}/);
  assert.match(await connecting + await run('lines.join()'), /not trusted/);
  assert.ok(!existsSync(known) || !(await readFile(known, 'utf8')).includes(String(port)));
  connecting = connect();
  await desktop(pid, 'answer', 'Trust this server?', yes);
  await connecting;
  await wait(() => run('lines.some(t => t.includes("ready"))'), 'the shell');
  assert.ok((await readFile(known, 'utf8')).includes(String(port)));
  console.log('The trust dialog shows the fingerprint, and No is its default');

  // ---- File dialogs ----
  await writeFile(join(dir, 'real-pickers'), '');
  await writeFile(join(dir, 'my key'), 'x');
  let picking = call('dialog.selectPrivateKey');
  const during = await desktop(pid, 'window', 'ShellX');
  await desktop(pid, 'file', 'Select SSH private key');
  assert.equal(await picking, null);
  assert.equal(during.enabled, false, 'the dialog belongs to the window');
  picking = call('dialog.selectPrivateKey');
  await desktop(pid, 'file', 'Select SSH private key', join(dir, 'my key'));
  assert.equal((await picking).toLowerCase(), join(realpathSync.native(dir), 'my key').toLowerCase());
  console.log('The Windows file dialog returns the chosen file, or nothing after Cancel');

  // ---- WSL ----
  const wsl = (await call('terminal.listLocalProfiles')).filter(p => /^wsl:/.test(p.id));
  const target = wsl.find(p => p.id === 'wsl:' + process.env.SHELLX_TEST_WSL);
  if (target) {
    const connectionId = randomUUID();
    await run('lines.length = 0; true');
    await call('terminal.startLocal', { profileId: target.id, connectionId, cols: 100, rows: 30 });
    await delay(300);
    await run(`window.shellx.terminal.sendInput("${connectionId}", "\\u001b[1;1R"); true`);
    await delay(4000);
    await run(`window.shellx.terminal.sendInput("${connectionId}", "echo wsl-$((6*7))-$(uname -s)\\r"); true`);
    await wait(() => run('lines.join("").includes("wsl-42-Linux")'), 'WSL');
    await call('terminal.stopLocal', connectionId);
    console.log('A WSL tab runs commands in', target.id);
  } else console.log('WSL tab skipped. Set SHELLX_TEST_WSL to a distribution to test it.');
} catch (error) {
  console.error(error);
  process.exitCode = 1;
} finally {
  await shellx?.close();
  server.close();
  await rm(dir, { recursive: true, force: true, maxRetries: 20, retryDelay: 500 }).catch(e => console.error('Left behind:', dir, e.message));
}
process.exit();

// The first start of ShellX: tour, optional master password and import from other
// programs. Run it after npm run build:debug.
import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { launch } from './harness.mjs';

const dir = await mkdtemp(join(tmpdir(), 'shellx-first-start-'));
const password = 'ExampleVault!123';
const bookmark = (name, fields) => `${name}=#109#${fields}#MobaFont%10#0# #-1`;
await mkdir(join(dir, 'import', 'putty'), { recursive: true });
await writeFile(join(dir, 'import', 'MobaXterm.ini'), ['[Bookmarks]', 'SubRep=', 'ImgNum=42', bookmark('gateway', '0%gate.invalid%22%admin%'),
  bookmark('desktop', '4%desk.invalid%3389%admin%'), bookmark('files', '6%files.invalid%21%admin%'), '[Bookmarks_1]', 'SubRep=Shop\\Production', bookmark('web', '0%web.invalid%2200%<default>%'), ''].join('\r\n'));
await writeFile(join(dir, 'import', 'putty', 'web%20copy'), 'HostName=web.invalid\nProtocol=ssh\nPortNumber=2200\n');
await writeFile(join(dir, 'import', 'chosen'), `Windows Registry Editor Version 5.00\r\n
[HKEY_CURRENT_USER\\Software\\SimonTatham\\PuTTY\\Sessions\\from%20a%20file]\r\n"HostName"="file.invalid"\r\n"PortNumber"=dword:00000016\r\n"Protocol"="ssh"\r\n`);

let shellx, run, call, wait;
const open = async () => { shellx = await launch(dir); ({ run, call, wait } = shellx); };
const quote = JSON.stringify;
const press = (text) => wait(() => run(`(() => { const button = [...document.querySelectorAll('button')].find(b => !b.disabled && (b.textContent.trim() === ${quote(text)} || b.getAttribute('aria-label') === ${quote(text)})); button?.click(); return !!button; })()`), 'button ' + text);
const title = (text) => wait(() => run(`[...document.querySelectorAll('h1,h2')].some(e => e.textContent === ${quote(text)})`), 'title ' + text);
const type = (index, text) => run(`(() => { const box = document.querySelectorAll('input[type="password"]')[${index}]; Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(box, ${quote(text)}); box.dispatchEvent(new Event('input', { bubbles: true })); return true; })()`);
const rows = () => run(`[...document.querySelectorAll('.import-row:not(.import-source-head)')].map(r => [r.querySelector('.import-name').firstChild.textContent, r.querySelector('input').checked])`);
const names = async () => (await call('session.list')).map(s => s.name);

try {
  await open();
  await title('Welcome to ShellX');
  for (let i = 0; i < 3; i++) await press('Next');
  await press('Back');
  await press('Next');
  await press('Set Up ShellX');
  await title('Create Master Password');
  const { canUseAutoUnlock } = await call('security.status');
  if (canUseAutoUnlock) {
    await press('Skip for Now');
  } else {
    // Without a protected place for the key, a password is needed.
    assert.equal(await run(`[...document.querySelectorAll('button')].find(b => b.textContent.trim() === 'Skip for Now').disabled`), true);
    await assert.rejects(call('security.setup', { password: null, askForPasswordOnOpen: false }), /encryption is unavailable/);
    await type(0, password);
    await type(1, password);
    await press('Create Secure Vault');
  }
  console.log('The tour leads to the master password' + (canUseAutoUnlock ? ', which can be skipped' : ''));

  await title('Import Your Connections');
  await wait(async () => (await rows()).length === 4, 'the connections');
  assert.deepEqual(await rows(), [['gateway', true], ['desktop', true], ['web', true], ['web copy', false]]);
  assert.match(await run(`document.querySelector('.import-skipped').textContent`), /files.*FTP/);
  // Another file must not bring back what the person left out.
  const tick = (name) => run(`[...document.querySelectorAll('.import-row')].find(r => r.querySelector('.import-name')?.firstChild.textContent === ${quote(name)}).querySelector('input').click();true`);
  await tick('gateway');
  await press('Choose File...');
  await wait(async () => (await rows()).length === 5, 'the connection of the file');
  assert.deepEqual(await rows(), [['gateway', false], ['desktop', true], ['web', true], ['web copy', false], ['from a file', true]]);
  await tick('gateway');
  await press('Import 4 Connections');
  await wait(() => run(`document.querySelectorAll('.session-row').length === 4`), 'the saved sessions');
  const saved = await call('session.list');
  assert.deepEqual(saved.map(s => [s.name, s.connectionType, s.host, s.port, s.username, s.groupName, s.environment]), [
    ['gateway', 'ssh', 'gate.invalid', 22, 'admin', 'MobaXterm', 'custom'],
    ['desktop', 'rdp', 'desk.invalid', 3389, 'admin', 'MobaXterm', 'custom'],
    ['web', 'ssh', 'web.invalid', 2200, '', 'Shop / Production', 'prod'],
    ['from a file', 'ssh', 'file.invalid', 22, '', 'PuTTY', 'custom']
  ]);
  await press('Import from MobaXterm or PuTTY');
  await title('Import Connections');
  await wait(async () => (await rows()).length === 4, 'the connections again');
  assert.ok((await rows()).every(([, chosen]) => !chosen), 'nothing is imported twice by accident');
  await press('Close');
  console.log('Connections of MobaXterm and PuTTY are imported');

  if (canUseAutoUnlock) {
    assert.equal((await call('security.status')).hasPassword, false);
    await assert.rejects(call('security.lock'), /master password first/);
    await shellx.close();
    await open();
    await wait(() => run(`document.querySelectorAll('.session-row').length === 4`), 'the sessions after a restart');
    await shellx.close();
    // A key that cannot be read must not lead to losing it.
    const key = join(dir, 'shellx.key');
    const good = await readFile(key);
    await writeFile(key, 'damaged');
    await open();
    await title('ShellX Could Not Open Your Data');
    await press('Try Again');
    await wait(() => run(`!!document.querySelector('.master-error')`), 'the reason');
    await writeFile(key, good);
    await press('Try Again');
    await wait(async () => (await call('security.status')).unlocked, 'the vault');
    await press('Settings');
    await press('Set Master Password');
    await title('Set Master Password');
    await type(0, password);
    await type(1, password);
    await run(`[...document.querySelectorAll('.set-password-modal button')].find(b => b.textContent.trim() === 'Set Master Password').click();true`);
    await wait(async () => (await call('security.status')).hasPassword, 'the new password');
    assert.equal(existsSync(key), false);
    console.log('ShellX opens without a password until one is set');
  }
  await shellx.close();
  await open();
  await title('Unlock ShellX');
  await assert.rejects(call('security.unlock', ''));
  await type(0, password);
  await press('Unlock Vault');
  await wait(() => run(`document.querySelectorAll('.session-row').length === 4`), 'the sessions behind the password');
  assert.equal((await names()).length, 4);
  console.log('The master password protects the imported sessions');

  const question = join(dir, 'question-prompt.txt');
  await press('Settings');
  await press('Reset App Data');
  await wait(() => existsSync(question), 'the question');
  await delay(500);
  assert.equal((await names()).length, 4, 'a no keeps everything');
  await writeFile(join(dir, 'question-answer.txt'), 'yes');
  await press('Reset App Data');
  await wait(async () => !(await call('security.status')).configured, 'the empty vault');
  console.log('App data is only reset after a yes');
} catch (error) {
  console.error(error);
  process.exitCode = 1;
} finally {
  await shellx?.close();
  await rm(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 300 });
}

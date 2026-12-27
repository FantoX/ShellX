// Finding, downloading and installing a newer version, against releases of its own. The
// setup program is not started, only noted. Run it after npm run build:debug.
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { existsSync } from 'node:fs';
import { mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { host, launch, listen } from './harness.mjs';

const dir = await mkdtemp(join(tmpdir(), 'shellx-updates-'));
const { version: current } = JSON.parse(await readFile('package.json', 'utf8'));
const next = '99.10.0';
const kind = { win32: { x64: 'x64-setup.exe', arm64: 'arm64-setup.exe', ia32: 'x86-setup.exe' }, linux: { x64: 'amd64.deb', arm64: 'arm64.deb' } }[process.platform][process.arch];
const setup = randomBytes(3_000_000);
const ownFolder = join(dir, 'updates');

// The same answers as GitHub: a redirect to the newest release, and one to the storage.
const releases = { latest: current, mode: 'normal', asked: 0 };
let finish;
const server = createServer((request, response) => {
  const moved = (location) => response.writeHead(302, { location }).end();
  if (request.url === '/releases/latest') {
    releases.asked++;
    if (releases.mode === 'down') return response.writeHead(503).end();
    if (releases.mode === 'elsewhere') return moved('http://localhost:1/releases/tag/v' + next);
    return moved('/releases/tag/v' + releases.latest);
  }
  if (request.url === '/releases/tag/v' + releases.latest) return response.end();
  if (request.url === `/releases/download/v${next}/ShellX_${next}_${kind}` && releases.mode !== 'no package') return moved('/storage/setup');
  if (request.url !== '/storage/setup') return response.writeHead(404).end();
  response.writeHead(200, { 'content-length': setup.length });
  if (request.method === 'HEAD') return response.end();
  response.write(setup.subarray(0, setup.length / 2));
  finish = () => releases.mode === 'cut' ? response.destroy() : response.end(setup.subarray(setup.length / 2));
});
const environment = { SHELLX_TEST_RELEASES: `http://${host}:${await listen(server)}/releases` };

let shellx, run, call, wait;
const quote = JSON.stringify;
const open = async () => {
  shellx = await launch(dir, environment);
  ({ run, call, wait } = shellx);
  if (!(await call('security.status')).configured) {
    await call('security.setup', { password: 'ExampleVault!123', askForPasswordOnOpen: true });
    await run('location.reload();true');
    await delay(800);
  } else {
    await call('security.unlock', 'ExampleVault!123');
    await run('location.reload();true');
    await delay(800);
  }
  await wait(() => run(`!!document.querySelector('.title-actions')`), 'the workspace');
};
const click = (selector) => wait(() => run(`(() => { const button = document.querySelector(${quote(selector)}); if (!button || button.disabled) return false; button.click(); return true; })()`), selector);
const about = async () => { if (!await run(`!!document.querySelector('.about-dialog')`)) await click('button[title^="About ShellX"]'); };
const text = (selector) => run(`document.querySelector(${quote(selector)})?.textContent ?? null`);
const button = (label) => wait(async () => await text('.title-update') === label, 'the button ' + label);
const status = (pattern) => wait(async () => pattern.test(await text('.about-update-card span') ?? ''), 'the status ' + pattern);
const check = async (pattern) => {
  await about();
  const before = releases.asked;
  await click('.about-update-card button');
  await wait(() => releases.asked > before, 'the question');
  await status(pattern);
};

try {
  await open();
  await about();
  await status(new RegExp(`^ShellX ${current.replaceAll('.', '\\.')} is the newest version\\.$`));
  assert.equal(await text('.title-update'), null);
  assert.ok(releases.asked >= 1, 'ShellX asks at the start');
  releases.latest = '0.0.9';
  await check(/is the newest version/);
  releases.latest = 'tomorrow';
  await check(/is the newest version/);
  releases.latest = next;
  releases.mode = 'no package';
  await check(/is the newest version/);
  releases.mode = 'down';
  await check(/HTTP 503/);
  releases.mode = 'elsewhere';
  await check(/could not reach GitHub.*unknown address/);
  assert.equal(await text('.title-update'), null);
  console.log('Without a newer version for this system there is no update button');

  releases.mode = 'normal';
  await check(new RegExp(`^ShellX 99\\.10\\.0 is available\\. You have ${current.replaceAll('.', '\\.')}\\.$`));
  assert.equal(await text('.title-update'), 'Download Update');
  await click('.title-update');
  await delay(300);
  assert.equal(await text('.title-update'), 'Download Update');
  assert.equal(finish, undefined, 'the browser downloads it');
  await assert.rejects(call('update.download'), /cannot update itself/);
  await assert.rejects(call('update.install'), /Download the update first/);
  console.log('A copy without a setup program leads to the release');

  // ---- An installed copy ----
  await shellx.close();
  await writeFile(join(dir, 'installed'), '');
  await open();
  await button('Update');
  releases.mode = 'cut';
  await click('.title-update');
  await button('Downloading 50%');
  assert.equal(await run(`document.querySelector('.title-update').disabled`), true);
  await assert.rejects(call('update.download'), /already downloading/);
  finish();
  await status(/could not reach GitHub/);
  await button('Update');
  releases.mode = 'normal';
  const download = async () => {
    await click('.title-update');
    await button('Downloading 50%');
    finish();
    await button('Restart to Update');
  };
  await download();
  const [file] = await readdir(ownFolder);
  assert.equal(file, `ShellX_${next}_${kind}`);
  assert.deepEqual(await readFile(join(ownFolder, file)), setup);
  await run('location.reload();true');
  await delay(800);
  await button('Restart to Update');
  console.log('The new version is downloaded once, and a broken download is not used');

  await writeFile(join(ownFolder, file), 'something else');
  await click('.title-update');
  await status(/was changed/);
  await button('Update');
  assert.equal(existsSync(join(dir, 'setup-started.txt')), false);
  await download();
  await click('.about-close');

  // Restarting ends what is open, so ShellX asks.
  await click('button[aria-label="Terminal options"]');
  await wait(() => run(`(() => { const items = [...document.querySelectorAll('.new-terminal-menu button')]; const shell = items.find(b => /^(Command Prompt|bash)/i.test(b.textContent.trim())); shell?.click(); return !!shell; })()`), 'a local shell');
  await wait(() => run(`!!document.querySelector('.xterm')`), 'the local terminal');
  await click('.title-update');
  assert.match(await wait(() => readFile(join(dir, 'question-prompt.txt'), 'utf8').catch(() => ''), 'the question'), /closes all connections/);
  await delay(300);
  assert.equal(await text('.title-update'), 'Restart to Update');
  assert.equal(existsSync(join(dir, 'setup-started.txt')), false);
  await writeFile(join(dir, 'question-answer.txt'), 'yes');
  const { pid } = shellx.app;
  await run(`setTimeout(() => document.querySelector('.title-update').click(), 100);true`);
  const running = () => { try { process.kill(pid, 0); return true; } catch { return false; } };
  for (let i = 0; i < 100 && running(); i++) await delay(100);
  assert.equal(running(), false, 'ShellX ends for its setup program');
  assert.equal(await readFile(join(dir, 'setup-started.txt'), 'utf8'), `${file} /P /UPDATE /R`);
  await shellx.close();
  console.log('Restart to Update starts the setup program');

  // ---- After the update ----
  releases.latest = current;
  await open();
  await about();
  await status(/is the newest version/);
  assert.equal(await text('.title-update'), null);
  assert.equal(existsSync(ownFolder), false, 'the setup program is removed');
  await click('.about-close');
  await click('button[aria-label="Open settings"]');
  await wait(() => run(`(() => { const line = [...document.querySelectorAll('.settings-toggle-line')].find(l => l.textContent.includes('updates automatically')); line?.querySelector('input').click(); return !!line; })()`), 'the setting');
  await wait(() => run(`JSON.parse(localStorage.getItem('shellx.settings') ?? '{}').checkForUpdates === false`), 'the saved setting');
  const { asked } = releases;
  await run('location.reload();true');
  await delay(800);
  await about();
  await status(/has not looked/);
  await delay(500);
  assert.equal(releases.asked, asked, 'the setting stops the automatic check');
  await check(/is the newest version/);
  console.log('ShellX only checks by itself if the setting allows it');
} catch (error) {
  console.error(error);
  process.exitCode = 1;
} finally {
  await shellx?.close();
  server.closeAllConnections();
  server.close();
  await once(server, 'close');
  await rm(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 300 });
}

// Drives ShellX against real OpenSSH servers from openssh-servers.sh, whose
// output is expected in SHELLX_TEST_SERVERS (a file name). SHELLX_TEST_HOST is optional.
import assert from 'node:assert/strict';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { existsSync, realpathSync } from 'node:fs';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { connect, createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { launch, listen } from './harness.mjs';

const servers = JSON.parse(await readFile(process.env.SHELLX_TEST_SERVERS, 'utf8'));
const host = process.env.SHELLX_TEST_HOST ?? '127.0.0.1';
const dir = await mkdtemp(join(realpathSync.native(tmpdir()), 'shellx-openssh-test-'));
await mkdir(join(dir, 'downloads'));
const payload = randomBytes(24 * 1024 * 1024);
await writeFile(join(dir, 'upload.bin'), payload);
await writeFile(join(dir, 'client-key'), servers.privateKey);
await writeFile(join(dir, 'trust-answer.txt'), 'yes');
const sha = data => createHash('sha256').update(data).digest('hex');
const closing = [];

// A line with 120 ms per direction and about 2 MB/s.
const slowLine = async port => {
  const proxy = createServer(near => {
    const far = connect(port, host);
    for (const [from, to] of [[near, far], [far, near]]) {
      let free = 0;
      const waiting = [];
      from.on('data', data => {
        const now = Date.now();
        free = Math.max(free, now) + data.length / 2000;
        if (free - now > 200) { from.pause(); setTimeout(() => from.resume(), free - now - 200); }
        // Timers alone could swap two small pieces.
        waiting.push(data);
        setTimeout(() => { const next = waiting.shift(); if (to.writable) to.write(next); }, free - now + 120);
      });
      from.on('error', () => {}).on('close', () => setTimeout(() => to.destroy(), 200));
    }
  });
  closing.push(() => proxy.close());
  return listen(proxy);
};

let shellx;
try {
  shellx = await launch(dir);
  const { call, run, wait } = shellx;
  await call('security.setup', { password: 'ExampleVault!123', askForPasswordOnOpen: true });
  await run(`window.out={};window.transfers=[];window.statuses=[];
    window.shellx.terminal.onData(e=>{out[e.connectionId]=((out[e.connectionId]||'')+e.data).slice(-200000)});
    window.shellx.terminal.onStatus(e=>statuses.push(e));window.shellx.sftp.onProgress(e=>transfers.push(e));true`);
  const received = (key, text) => wait(() => run(`(out["${key}"]||"").includes(${JSON.stringify(text)})`), text);
  const type = (key, text) => run(`window.shellx.terminal.sendInput("${key}",${JSON.stringify(text)});true`);
  const open = async (username, port, more = {}, credentials = { password: servers.password }) => {
    const profile = { id: randomUUID(), name: `${username}:${port}`, host, port, connectionType: 'ssh', username, authType: 'password', environment: 'dev',
      groupName: 'Fixture', loggingEnabled: false, keepAliveEnabled: true, keepAliveIntervalSeconds: 15, ...more };
    await call('session.save', { profile, credentials });
    const connectionId = randomUUID();
    await call('session.connect', { ...profile, connectionId, cols: 100, rows: 30 });
    await type(connectionId, 'echo "up-$((6*7))"\r');
    await received(connectionId, 'up-42');
    return connectionId;
  };
  // Runs in the terminal and returns what the command printed between two marks.
  let marks = 0;
  const shell = async (id, command) => {
    const mark = 'm' + ++marks;
    await type(id, `printf '\\n${mark}''<'; ${command}; printf '>''${mark}\\n'\r`);
    await received(id, `>${mark}`);
    return (await run(`out["${id}"]`)).split(`${mark}<`).at(-1).split(`>${mark}`)[0].replaceAll('\r', '').trim();
  };

  // Only files and folders from ShellX's own dialogs can be used.
  const [upload] = await call('dialog.showOpenDialog', { properties: ['openFile', 'multiSelections'] });
  const [folder] = await call('dialog.showOpenDialog', { properties: ['openDirectory'] });
  const one = await open('sx-one', 2201);
  await assert.rejects(open('sx-one', 2201, {}, { password: 'wrong' }), /[Aa]uth/);
  const byKey = await open('sx-one', 2201, { authType: 'privateKey' }, { privateKeyPath: join(dir, 'client-key'), passphrase: servers.passphrase });
  await call('session.disconnect', byKey);
  const two = await open('sx-two', 2202);
  const three = await open('sx-three', 2203);
  console.log('Password and encrypted key logins, on servers with Ed25519, ECDSA and RSA keys');

  assert.equal(await shell(one, 'stty size'), '30 100');
  await run(`window.shellx.terminal.resize({connectionId:"${one}",cols:132,rows:43});true`);
  await delay(300);
  assert.equal(await shell(one, 'stty size'), '43 132');
  await type(one, 'seq 1 300000; echo flood-$((6*7))\r');
  await delay(50);
  await received(one, 'flood-42');
  await type(one, 'sleep 60\r');
  await delay(300);
  await type(one, '\u0003');
  assert.equal(await shell(one, 'echo after'), 'after');
  console.log('Terminal: resize, 2 MB of output, and Ctrl+C');

  const cleanUp = id => shell(id, 'rm -rf up.bin tree copy.bin "it\'s \u00fc.txt" incoming; mkdir incoming; ls -a | grep -c shellx');
  for (const id of [one, two, three]) assert.equal(await cleanUp(id), '0');
  const rate = (bytes, since) => `${(bytes / 1048576 / ((Date.now() - since) / 1000)).toFixed(1)} MB/s`;
  for (const [id, home, method] of [[one, '/home/sx-one', 'sftp'], [two, '/home/sx-two', 'sftp'], [three, '/home/sx-three', 'ssh-shell']]) {
    let since = Date.now();
    await call('sftp.upload', id, upload, home + '/up.bin', randomUUID());
    const up = rate(payload.length, since);
    assert.equal(await shell(id, 'sha256sum up.bin | cut -c1-64'), sha(payload));
    const file = join(folder, 'up.bin');
    since = Date.now();
    await call('sftp.download', id, home + '/up.bin', file, randomUUID());
    console.log(`Files over ${method}: 24 MB up ${up}, down ${rate(payload.length, since)}`);
    assert.equal(sha(await readFile(file)), sha(payload));
    await rm(file);
    await shell(id, `mkdir -p "tree/in ner"; echo deep > "tree/in ner/it's \u00fc.txt"; ln -s ../up.bin tree/link; chmod 640 "tree/in ner/it's \u00fc.txt"`);
    const listing = await call('sftp.list', id, home + '/tree');
    assert.equal(listing.accessMethod, method);
    assert.deepEqual(listing.items.map(i => i.name).sort(), ['in ner', 'link']);
  }

  const relay = (from, to, name, itemType, more) => call('sftp.relay', { transferId: randomUUID(), sourceConnectionId: from[0], destinationConnectionId: to[0],
    sourcePath: `${from[1]}/${name}`, sourceName: name, destinationDirectory: `${to[1]}/incoming`, itemType, conflictPolicy: 'ask', preferDirect: true,
    preservePermissions: true, preserveTimestamps: true, ...more });
  const [first, second, third] = [[one, '/home/sx-one'], [two, '/home/sx-two'], [three, '/home/sx-three']];
  const lastRun = () => run('(()=>{const id=transfers.at(-1).id;return transfers.filter(e=>e.id===id).map(e=>e.relayMode+":"+e.relayPhase+(e.fallbackReason?" "+e.fallbackReason:""))})()');
  const direct = randomUUID();
  await relay(first, second, 'up.bin', 'file', { transferId: direct });
  const phases = await run(`transfers.filter(e=>e.id==="${direct}").map(e=>e.relayMode+":"+e.relayPhase+(e.fallbackReason?" "+e.fallbackReason:""))`);
  assert.ok(phases.includes('direct:completed'), [...new Set(phases)].join(', '));
  assert.equal(await shell(two, 'sha256sum incoming/up.bin | cut -c1-64'), sha(payload));
  // The one-time key and the temporary files are gone again.
  assert.equal(await shell(two, 'cat .ssh/authorized_keys 2>/dev/null | grep -c shellx; ls -a ~ incoming | grep -ci shellx'), '0\n0');
  assert.equal(await shell(one, 'ls -a | grep -ci shellx; grep -c . .ssh/authorized_keys'), '0\n1');
  await relay(first, second, 'tree', 'directory');
  assert.equal(await shell(two, `cat "incoming/tree/in ner/it's \u00fc.txt"; stat -c %a "incoming/tree/in ner/it's \u00fc.txt"`), 'deep\n640', String([...new Set(await lastRun())]));
  console.log('Direct copy of a file and a folder between two real servers, with nothing left behind');
  await relay(second, third, 'up.bin', 'file', { preferDirect: false });
  assert.equal(await shell(three, 'sha256sum incoming/up.bin | cut -c1-64'), sha(payload));
  await relay(third, first, 'tree', 'directory', { preferDirect: false });
  assert.equal(await shell(one, `cat "incoming/tree/in ner/it's \u00fc.txt"`), 'deep');
  console.log('Relays through this computer to and from a server without SFTP');

  const metrics = await wait(() => call('session.metrics', two).catch(e => { if (!/skipped while/.test(e.message)) throw e; }), 'metrics');
  assert.ok(metrics.cpuCount > 0 && metrics.memory?.totalBytes !== 0 && metrics.hostname, JSON.stringify(metrics));
  await type(one, 'sleep 777 & echo pid-$!-\r');
  await received(one, '-\r\n');
  const pid = Number(await wait(async () => (await run(`out["${one}"]`)).match(/pid-(\d+)-/)?.[1], 'a process'));
  const list = await call('session.processes', { connectionId: two, limit: 50, sortBy: 'cpu' });
  assert.ok(list.processes.length > 3 && list.processes.every(p => p.pid > 0 && p.user));
  await call('session.killProcess', { connectionId: one, pid, signal: 'TERM' });
  assert.equal(await shell(one, `kill -0 ${pid} 2>/dev/null && echo alive || echo gone`), 'gone');
  await assert.rejects(call('session.killProcess', { connectionId: two, pid: 1, signal: 'KILL' }));
  const scan = await call('scanner.scan', { connectionIds: [one, two, three], mode: 'quick' });
  assert.deepEqual(scan.targets.map(t => ['ready', 'partial'].includes(t.status)), [true, true, true], JSON.stringify(scan.targets.map(t => [t.status, t.error])));
  assert.ok(scan.targets.some(t => t.ports?.some(p => p.port === 2201)), JSON.stringify(scan.targets[0].ports));
  console.log('Metrics, processes, signals, and a scan that finds the servers themselves');
  const target = connectionId => ({ connectionId, tabId: 'tab', sessionId: 'session', sessionName: 'Server', host, username: 'x', environment: 'dev' });
  const [{ batchId }] = await call('bulk.execute', { command: 'id -un', targets: [one, two, three].map(target), timeoutSeconds: 20, concurrency: 3, stopOnError: true });
  const jobs = await wait(async () => { const all = (await call('bulk.list')).filter(j => j.batchId === batchId); return all.every(j => j.endedAt) && all; }, 'bulk');
  assert.deepEqual(jobs.map(j => j.stdout.trim()).sort(), ['sx-one', 'sx-three', 'sx-two']);
  console.log('One command on three servers');

  if (servers.dropbear) {
    const four = await open('sx-two', 2204);
    await call('sftp.upload', four, upload, '/home/sx-two/copy.bin', randomUUID());
    assert.equal(await shell(four, 'sha256sum copy.bin | cut -c1-64'), sha(payload));
    await call('session.disconnect', four);
    console.log('Dropbear: login, terminal and upload');
  }

  // ---- A slow line ----
  const slow = await open('sx-one', await slowLine(2201));
  let since = Date.now();
  await type(slow, 'echo echoed-$((6*7))\r');
  await received(slow, 'echoed-42');
  const echo = Date.now() - since;
  since = Date.now();
  const slowId = randomUUID(), part = join(folder, 'up.bin');
  const slowDownload = call('sftp.download', slow, '/home/sx-one/up.bin', part, slowId);
  await delay(3000);
  const busy = Date.now();
  await type(slow, 'echo during-$((6*7))\r');
  await received(slow, 'during-42');
  const loaded = Date.now() - busy;
  await slowDownload;
  assert.equal(sha(await readFile(part)), sha(payload));
  console.log(`Slow line (240 ms, 2 MB/s): echo ${echo} ms, ${loaded} ms during a download at ${rate(payload.length, since)}`);

  // ---- The server ends the connection ----
  await shell(two, 'true');
  await call('bulk.execute', { command: 'kill -9 $PPID', targets: [target(two)], timeoutSeconds: 10, concurrency: 1, stopOnError: true }).catch(() => {});
  await wait(() => run(`statuses.some(e=>e.connectionId==="${two}" && e.status==="disconnected")`), 'a lost connection');
  // The page then connects again under a new number.
  const again = await open('sx-two', 2202);
  assert.ok((await call('sftp.list', again, '/home/sx-two')).items.some(i => i.name === 'incoming'));
  console.log('A dropped connection is reported, and a new one works');
  for (const id of [one, again, three]) await cleanUp(id);
} catch (error) {
  console.error(error);
  process.exitCode = 1;
} finally {
  await shellx?.close();
  for (const close of closing) close();
  await rm(dir, { recursive: true, force: true, maxRetries: 20, retryDelay: 500 }).catch(e => console.error('Left behind:', dir, e.message));
}
process.exit();

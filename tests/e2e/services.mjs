// Drives the services around the terminal: servers without SFTP, direct copies between
// servers, bulk commands, AI, import and restart. Run it through npm run test:e2e, or
// after npm run build:debug. It can run beside the other test.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createCipheriv, randomBytes, randomUUID, scryptSync } from 'node:crypto';
import { constants, existsSync, realpathSync } from 'node:fs';
import { chmod, lstat, mkdir, mkdtemp, open, readdir, readFile, rename, rm, rmdir, stat, unlink, utimes, writeFile } from 'node:fs/promises';
import { createServer as createHttpServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import ssh from 'ssh2';
import { bash, host, keyPair, launch, listen, onWindows, posix, startAgain, windowVisible } from './harness.mjs';

assert.ok(bash, 'This test needs Git for Windows');
// The temporary folder can have a short Windows name, which the shell resolves.
const dir = await mkdtemp(join(realpathSync.native(tmpdir()), 'shellx-services-test-'));
const cleanup = [];
const password = 'ExampleVault!123';
const payload = Buffer.from(Array.from({ length: 3_300_001 }, (_, i) => (i * 7 + (i >> 9)) % 251));
await mkdir(join(dir, 'downloads'));
await writeFile(join(dir, 'upload.bin'), payload);

// Commands that a test machine lacks, or that would reach the network.
const bin = join(dir, 'remote-bin');
await mkdir(bin);
await writeFile(join(bin, 'nc'), '#!/bin/sh\nexit 0\n');
await writeFile(join(bin, 'hostname'), '#!/bin/sh\necho 10.9.8.7\n');
// The scripts leave a timer behind that cleans up after 15 minutes.
await writeFile(join(bin, 'sleep'), '#!/bin/sh\n[ "$1" = 900 ] && set -- 20\nexec /usr/bin/sleep "$1"\n');
// Stands in for the network and sshd between the two servers.
await writeFile(join(bin, 'ssh'), `#!/bin/bash
key= known= strict= port=22
while [ $# -gt 0 ]; do
  case "$1" in
    -T) ;;
    -p) port=$2; shift;;
    -i) key=$2; shift;;
    -oStrictHostKeyChecking=*) strict=\${1#*=};;
    -oUserKnownHostsFile=*) known=\${1#*=};;
    -o*) ;;
    *) break;;
  esac
  shift
done
echo "$1 port=$port strict=$strict key=\${key:+yes}" >> "$HOME/ssh-calls"
[ "$strict" = yes ] || { echo 'unknown host accepted' >&2; exit 99; }
[ -e "$HOME/offline" ] && { echo 'connect: Connection refused' >&2; exit 255; }
if [ -z "$key" ]; then
  [ -e "$HOME/trusted" ] || { echo 'Permission denied (publickey).' >&2; exit 255; }
  command=$2
else
  /usr/bin/ssh-keygen -F "[10.9.8.7]:$port" -f "$known" > /dev/null || { echo 'Host key verification failed.' >&2; exit 255; }
  line=$(grep -F "$(cut -d' ' -f2 "$key.pub")" "$PEER_HOME/.ssh/authorized_keys") || { echo 'Permission denied (publickey).' >&2; exit 255; }
  case "$line" in command=*no-port-forwarding*no-pty*) ;; *) echo 'unrestricted key' >&2; exit 98;; esac
  command=$(printf '%s' "$line" | sed 's/^command="\\(.*\\)",no-agent-forwarding.*/\\1/; s/\\\\"/"/g; s/\\\\\\\\/\\\\/g')
fi
export HOME=$PEER_HOME
if [ -e "$HOME/truncate" ]; then head -c 1000 | sh -c "$command"; exit 0; fi
exec sh -c "$command"
`);

for (const name of await readdir(bin)) await chmod(join(bin, name), 0o755);

// An SSH server whose shell and SFTP share a real folder.
const windows = path => !onWindows ? path : path.replace(/^\/([a-z])(?=\/|$)/i, '$1:');
// ssh2 cannot name every valid combination, such as exclusive without truncate.
const openFlags = flags => ((flags & 3) === 3 ? constants.O_RDWR : flags & 2 ? constants.O_WRONLY : constants.O_RDONLY)
  | (flags & 8 ? constants.O_CREAT : 0) | (flags & 16 ? constants.O_TRUNC : 0) | (flags & 32 ? constants.O_EXCL : 0);
let commands = 0;
let subsystems = 0;
async function server(name, { sftp }) {
  const home = join(dir, name);
  await mkdir(home);
  await writeFile(join(home, '.profile'), `PATH="${posix(bin)}:$PATH"\n`);
  const state = { home, peer: home, shell: undefined };
  const runCommand = async (command, channel) => {
    const file = join(dir, `command-${++commands}.sh`);
    await writeFile(file, command);
    const child = spawn(bash, [file.replaceAll('\\', '/')], {
      cwd: home, windowsHide: true,
      env: { ...process.env, PATH: `${posix(bin)}:/usr/bin:/bin`, HOME: posix(home), PEER_HOME: posix(state.peer), TMPDIR: posix(home), MSYSTEM: 'MSYS', CHERE_INVOKING: '1' }
    });
    // Closing the channel ends the input, as sshd does.
    channel.on('error', () => {}).on('close', () => child.stdin.destroy());
    child.stdin.on('error', () => {});
    channel.pipe(child.stdin);
    child.stdout.on('data', data => { if (!channel.write(data)) { child.stdout.pause(); channel.once('drain', () => child.stdout.resume()); } });
    child.stderr.on('data', data => channel.stderr.write(data));
    child.on('close', code => { channel.exit(code ?? 1); channel.end(); });
  };
  const files = accept => {
    const channel = accept();
    const wire = Object.create(channel._protocol);
    const channelData = channel._protocol.channelData.bind(channel._protocol);
    wire.channelData = (id, data) => {
      if (data.equals(Buffer.from([0, 0, 0, 5, 2, 0, 0, 0, 3]))) {
        const tag = Buffer.from('posix-rename@openssh.com');
        const extra = Buffer.concat([Buffer.from([0, 0, 0, tag.length]), tag, Buffer.from([0, 0, 0, 1, 49])]);
        data = Buffer.concat([data, extra]);
        // ssh2 does not know about these bytes. The client drops what exceeds its window.
        channel.outgoing.window -= extra.length;
        data.writeUInt32BE(data.length - 4);
      }
      return channelData(id, data);
    };
    channel._protocol = wire;
    const handles = new Map();
    channel.on('error', () => {}).on('close', () => { for (const open of handles.values()) void open.close?.().catch(() => {}); });
    state.sftp = channel;
    state.sftpOpened = (state.sftpOpened ?? 0) + 1;
    let next = 0;
    const handle = value => { const id = Buffer.alloc(4); id.writeUInt32BE(++next); handles.set(next, value); return id; };
    const attrs = s => ({ mode: s.mode, size: s.size, uid: 1000, gid: 1000, atime: Math.floor(s.atimeMs / 1000), mtime: Math.floor(s.mtimeMs / 1000) });
    const on = (event, work) => channel.on(event, async (id, ...args) => {
      try { await work(id, ...args); } catch (e) { channel.status(id, e.code === 'ENOENT' ? 2 : 4, e.message); }
    });
    const ok = id => channel.status(id, 0);
    on('REALPATH', (id, path) => { const full = path.startsWith('/') ? path : posix(home); channel.name(id, [{ filename: full, longname: full, attrs: {} }]); });
    on('STAT', async (id, path) => channel.attrs(id, attrs(await stat(windows(path)))));
    on('LSTAT', async (id, path) => channel.attrs(id, attrs(await lstat(windows(path)))));
    on('OPEN', async (id, path, flags) => channel.handle(id, handle(await open(windows(path), openFlags(flags)))));
    on('FSTAT', async (id, h) => channel.attrs(id, attrs(await handles.get(h.readUInt32BE()).stat())));
    on('READ', async (id, h, offset, length) => {
      const { bytesRead, buffer } = await handles.get(h.readUInt32BE()).read(Buffer.alloc(length), 0, length, offset);
      return bytesRead ? channel.data(id, buffer.subarray(0, bytesRead)) : channel.status(id, 1);
    });
    on('WRITE', async (id, h, offset, data) => { await handles.get(h.readUInt32BE()).write(data, 0, data.length, offset); ok(id); });
    on('CLOSE', async (id, h) => { await handles.get(h.readUInt32BE()).close?.(); handles.delete(h.readUInt32BE()); ok(id); });
    on('OPENDIR', async (id, path) => channel.handle(id, handle({ path: windows(path), names: await readdir(windows(path)) })));
    on('READDIR', async (id, h) => {
      const folder = handles.get(h.readUInt32BE());
      if (!folder.names.length) return channel.status(id, 1);
      const names = folder.names.splice(0);
      channel.name(id, await Promise.all(names.map(async filename => ({ filename, longname: filename, attrs: attrs(await lstat(join(folder.path, filename))) }))));
    });
    on('MKDIR', async (id, path) => { await mkdir(windows(path)); ok(id); });
    on('RMDIR', async (id, path) => { await rmdir(windows(path)); ok(id); });
    on('REMOVE', async (id, path) => { await unlink(windows(path)); ok(id); });
    on('RENAME', async (id, from, to) => { if (existsSync(windows(to))) return channel.status(id, 4); await rename(windows(from), windows(to)); ok(id); });
    on('SETSTAT', async (id, path, values) => {
      if (values.mtime !== undefined) await utimes(windows(path), values.atime, values.mtime);
      if (values.mode !== undefined && !(await stat(windows(path))).isDirectory()) await chmod(windows(path), values.mode);
      ok(id);
    });
    on('EXTENDED', async (id, name, bytes) => {
      if (name !== 'posix-rename@openssh.com') return channel.status(id, 8);
      const end = 4 + bytes.readUInt32BE(0);
      await rename(windows(bytes.toString('utf8', 4, end)), windows(bytes.toString('utf8', end + 4)));
      ok(id);
    });
  };
  const instance = new ssh.Server({ hostKeys: [keyPair('ed25519').private] }, client => {
    client.on('error', () => {});
    client.on('authentication', ctx => ctx.method === 'password' && ctx.password === 'test-secret' ? ctx.accept() : ctx.reject());
    client.on('ready', () => client.on('session', accept => {
      const session = accept();
      session.on('pty', accept => accept());
      session.on('shell', accept => {
        state.shell = accept();
        state.shell.on('error', () => {}).on('data', data => state.shell.write(data));
        state.shell.write('ready\r\n');
      });
      session.on('exec', (accept, _reject, info) => { void runCommand(info.command, accept()); });
      session.on('subsystem', (_accept, reject) => { subsystems++; reject(); });
      if (sftp) session.on('sftp', files);
    }));
  });
  state.port = await listen(instance);
  cleanup.push(() => instance.close());
  return state;
}

const profileFor = (name, port) => ({ id: randomUUID(), name, host, port, connectionType: 'ssh', username: 'fixture', authType: 'password',
  environment: 'dev', groupName: 'Fixture', loggingEnabled: false, keepAliveEnabled: false, keepAliveIntervalSeconds: 30 });

// A vault as ShellX 0.1, which ran on Electron, wrote it, with made-up data.
const electronVault = join(dir, 'electron', 'shellx-secure-vault.json');
await mkdir(join(dir, 'electron'));
const imported = { ...profileFor('From Electron', 22), host: 'imported.invalid' };
{
  const salt = randomBytes(32), iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', scryptSync(password, salt, 32, { N: 32768, r: 8, p: 1, maxmem: 67108864 }), iv);
  cipher.setAAD(Buffer.from('ShellX secure session vault v1'));
  const sealed = Buffer.concat([cipher.update(JSON.stringify({ version: 1, sessions: [imported],
    credentials: { [imported.id]: { password: 'imported-canary' } }, fileAccessMethods: {} })), cipher.final()]);
  await writeFile(electronVault, JSON.stringify({ version: 1, askForPasswordOnOpen: true,
    kdf: { name: 'scrypt', salt: salt.toString('base64'), N: 32768, r: 8, p: 1, keyLength: 32, maxmem: 67108864 },
    cipher: { name: 'aes-256-gcm', iv: iv.toString('base64'), tag: cipher.getAuthTag().toString('base64') },
    encryptedPayload: sealed.toString('base64') }));
}
const electronBefore = await readFile(electronVault, 'utf8');
await writeFile(join(dir, 'upgrade-answer.txt'), 'yes');
await writeFile(join(dir, 'trust-answer.txt'), 'yes');

// The shells of the Windows package, once npm run dist has prepared them.
const cache = resolve('.cache/local-shell');
const bundled = existsSync(cache) && (await readdir(cache)).find(name => /^package-git-/.test(name) && name.includes(`-${process.arch}-`) && !name.endsWith('.staging'));
const environment = bundled ? { SHELLX_DEV_LOCAL_SHELL: join(cache, bundled) } : {};
// Packages leave out empty folders, so ShellX has to create these.
const emptyFolders = bundled ? ['shm', 'mqueue'].map(name => join(cache, bundled, 'dev', name)) : [];
for (const folder of emptyFolders) await rm(folder, { recursive: true, force: true });
let shellx;
try {
  const [plain, first, second] = await Promise.all([server('no-sftp', { sftp: false }), server('first', { sftp: true }), server('second', { sftp: true })]);
  first.peer = second.home;
  shellx = await launch(dir, environment);
  let { run, call, wait } = shellx;
  assert.match(await readFile(join(dir, 'upgrade-prompt.txt'), 'utf8'), /earlier version/);
  await rm(join(dir, 'upgrade-prompt.txt'));
  // The password screen asks for the password of the old vault.
  assert.deepEqual((({ configured, unlocked }) => [configured, unlocked])(await call('security.status')), [true, false]);
  await assert.rejects(call('security.unlock', password + '4'));
  assert.equal(existsSync(join(dir, 'shellx.vault')), false);
  await call('security.unlock', password);
  const sessions = await call('session.list');
  assert.deepEqual(sessions.map(s => [s.name, s.host, s.hasStoredCredentials]), [['From Electron', 'imported.invalid', true]]);
  assert.equal(await readFile(electronVault, 'utf8'), electronBefore);
  assert.ok(!(await readFile(join(dir, 'shellx.vault'))).includes('imported-canary'));
  console.log('Sessions copied once from the Electron vault, which stayed unchanged');

  await run(`window.out={};window.transfers=[];window.jobs=[];
    window.shellx.terminal.onData(e=>{out[e.connectionId]=(out[e.connectionId]||'')+e.data});
    window.shellx.sftp.onProgress(e=>transfers.push(e));window.shellx.bulk?.onJobUpdate?.(e=>jobs.push(e));true`);
  const received = (key, text) => wait(() => run(`(out["${key}"]||"").includes(${JSON.stringify(text)})`), text);
  const type = (key, text) => run(`window.shellx.terminal.sendInput("${key}",${JSON.stringify(text)});true`);
  const event = (key, status) => wait(() => run(`transfers.find(e=>e.id==="${key}" && e.status==="${status}")`), status);
  const connectTo = async (name, port) => {
    const profile = profileFor(name, port);
    await call('session.save', { profile, credentials: { password: 'test-secret' } });
    const connectionId = randomUUID();
    await call('session.connect', { ...profile, connectionId, cols: 100, rows: 30 });
    await received(connectionId, 'ready');
    return connectionId;
  };

  // ---- A server without an SFTP subsystem ----
  const shellOnly = await connectTo('No SFTP', plain.port);
  const base = posix(plain.home);
  const odd = "it's $(touch pwned) & \u00fc.txt";
  await writeFile(join(plain.home, odd), 'odd');
  const listing = await call('sftp.list', shellOnly, '.');
  assert.equal(listing.accessMethod, 'ssh-shell');
  assert.equal(listing.path, base);
  const item = listing.items.find(entry => entry.name === odd);
  assert.deepEqual([item.type, item.size], ['file', 3]);
  assert.equal(existsSync(join(plain.home, 'pwned')), false);
  await call('sftp.mkdir', shellOnly, base + '/box');
  await assert.rejects(call('sftp.mkdir', shellOnly, base + '/box'));
  await call('sftp.createFile', shellOnly, base + '/box/a');
  await assert.rejects(call('sftp.createFile', shellOnly, base + '/box/a'));
  await call('sftp.createFile', shellOnly, base + '/box/b');
  await assert.rejects(call('sftp.rename', shellOnly, base + '/box/a', base + '/box/b'));
  await call('sftp.rename', shellOnly, base + '/box/a', base + '/box/c d');
  await call('sftp.changePermissions', shellOnly, base + '/box/b', 0o600);
  assert.equal(await call('sftp.entryType', shellOnly, base + '/box'), 'directory');
  await assert.rejects(call('sftp.delete', shellOnly, base + '/box', true));
  for (const name of ['b', 'c d']) await call('sftp.delete', shellOnly, `${base}/box/${name}`, false);
  await call('sftp.delete', shellOnly, base + '/box', true);
  assert.equal(existsSync(join(plain.home, 'box')), false);
  console.log('Files without SFTP: listing, odd names, create, rename, permissions and delete passed');

  const [upload] = await call('dialog.showOpenDialog', { properties: ['openFile', 'multiSelections'] });
  const [folder] = await call('dialog.showOpenDialog', { properties: ['openDirectory'] });
  await call('sftp.upload', shellOnly, upload, base + '/copy.bin', randomUUID());
  assert.deepEqual(await readFile(join(plain.home, 'copy.bin')), payload);
  // Paused halfway, the terminal of the same connection has to stay usable.
  const paused = randomUUID();
  await run(`window.pausing=window.shellx.sftp.onProgress(e=>{if(e.id==="${paused}" && e.status==="progress" && e.transferredBytes>0) window.shellx.sftp.pauseTransfer("${paused}")});true`);
  const download = call('sftp.download', shellOnly, base + '/copy.bin', join(folder, 'copy.bin'), paused);
  await call('sftp.pauseTransfer', paused).catch(() => false);
  await event(paused, 'paused');
  await delay(1500);
  await type(shellOnly, 'while-paused');
  await received(shellOnly, 'while-paused');
  assert.equal((await call('sftp.list', shellOnly, '.')).path, base);
  assert.equal(existsSync(join(folder, 'copy.bin')), false);
  await run('window.pausing();true');
  await call('sftp.resumeTransfer', paused);
  await download;
  assert.deepEqual(await readFile(join(folder, 'copy.bin')), payload);
  await assert.rejects(call('sftp.upload', shellOnly, upload, base + '/copy.bin', randomUUID()), /declined/);
  const leftovers = async home => (await readdir(home)).filter(name => /shellx/.test(name));
  const stopping = randomUUID();
  const stopped = call('sftp.upload', shellOnly, upload, base + '/cancelled.bin', stopping).then(() => null, e => e);
  await wait(() => call('sftp.pauseTransfer', stopping), 'upload to pause');
  await call('sftp.cancelTransfer', stopping);
  assert.match((await stopped).message, /cancelled/);
  assert.equal(existsSync(join(plain.home, 'cancelled.bin')), false);
  await wait(async () => !(await leftovers(plain.home)).length, 'temporary folder removed');
  console.log('Files without SFTP: binary round trip, pause beside a live terminal, and cancel passed');

  await writeFile(join(plain.home, 'notes.txt'), 'one');
  await writeFile(join(dir, 'compare.txt'), 'local');
  assert.deepEqual(await call('sftp.compareFile', shellOnly, base + '/notes.txt'), { sourceText: 'one', targetText: 'local', targetName: 'compare.txt' });
  const edited = await call('shell.prepareOpenTempPath', 'notes.txt');
  await call('sftp.download', shellOnly, base + '/notes.txt', edited, randomUUID());
  await call('sftp.watchOpenFile', shellOnly, edited, base + '/notes.txt', 'notes.txt');
  await writeFile(edited, 'two');
  await wait(async () => await readFile(join(plain.home, 'notes.txt'), 'utf8') === 'two', 'editor save');
  // Same size and no exact time in ls: only the content shows the difference.
  await delay(1500);
  await writeFile(join(plain.home, 'notes.txt'), 'six');
  await writeFile(edited, 'ten');
  await wait(() => run('transfers.some(e=>e.status==="error" && /Remote file changed/.test(e.error))'), 'editor conflict');
  assert.equal(await readFile(join(plain.home, 'notes.txt'), 'utf8'), 'six');
  const attempts = subsystems;
  await call('session.reconnect', shellOnly);
  assert.equal((await call('sftp.list', shellOnly, '.')).accessMethod, 'ssh-shell');
  assert.equal(subsystems, attempts, 'the working method is remembered');
  console.log('Files without SFTP: compare, editor saves with conflict check, and remembered method passed');

  // ---- Copies between servers ----
  const from = await connectTo('First', first.port);
  const to = await connectTo('Second', second.port);
  const [source, target] = [posix(first.home), posix(second.home)];
  await writeFile(join(first.home, 'big.bin'), payload);
  await utimes(join(first.home, 'big.bin'), 1_600_000_000, 1_600_000_000);
  const relay = options => call('sftp.relay', { transferId: randomUUID(), sourceConnectionId: from, destinationConnectionId: to,
    sourcePath: source + '/big.bin', sourceName: 'big.bin', destinationDirectory: target, itemType: 'file', conflictPolicy: 'ask',
    preferDirect: true, preservePermissions: true, preserveTimestamps: true, ...options });
  const phases = id => run(`transfers.filter(e=>e.id==="${id}").map(e=>e.relayMode+':'+e.relayPhase)`);
  const authorized = join(second.home, '.ssh', 'authorized_keys');
  await mkdir(join(second.home, '.ssh'));
  await writeFile(authorized, 'ssh-ed25519 AAAA someone@else\n');
  const untouched = async () => {
    assert.equal(await readFile(authorized, 'utf8'), 'ssh-ed25519 AAAA someone@else\n');
    assert.deepEqual([await leftovers(first.home), await leftovers(second.home)], [[], []]);
  };
  // A server may end SFTP and keep the shell. The next request opens it again.
  await call('sftp.list', from, source);
  first.sftp.end();
  await delay(500);
  assert.ok((await call('sftp.list', from, source)).items.some(entry => entry.name === 'big.bin'));
  assert.equal(first.sftpOpened, 2);
  console.log('SFTP opens again after the server ended it');
  const direct = randomUUID();
  await relay({ transferId: direct });
  assert.deepEqual(await readFile(join(second.home, 'big.bin')), payload);
  assert.equal(Math.floor((await stat(join(second.home, 'big.bin'))).mtimeMs / 1000), 1_600_000_000);
  const seen = await phases(direct);
  for (const phase of ['direct:probing', 'direct:authorizing', 'direct:transferring', 'direct:finalizing', 'direct:completed']) assert.ok(seen.includes(phase), `${phase} in ${seen}`);
  assert.equal(seen.some(phase => phase.startsWith('relay:') && !/queued/.test(phase)), false, String(seen));
  const calls = await readFile(join(first.home, 'ssh-calls'), 'utf8');
  assert.match(calls, new RegExp(`fixture@10\\.9\\.8\\.7 port=${second.port} strict=yes key=yes`));
  await untouched();
  console.log('Direct copy with a one-time key, a pinned host key and full cleanup passed');

  await mkdir(join(first.home, 'tree', 'inner folder'), { recursive: true });
  await writeFile(join(first.home, 'tree', 'inner folder', odd), 'deep');
  await writeFile(join(first.home, 'tree', 'empty'), '');
  const treeRelay = { sourcePath: source + '/tree', sourceName: 'tree', itemType: 'directory' };
  await writeFile(join(first.home, 'trusted'), '');
  const trusted = randomUUID();
  await relay({ ...treeRelay, transferId: trusted });
  assert.equal(await readFile(join(second.home, 'tree', 'inner folder', odd), 'utf8'), 'deep');
  assert.equal((await phases(trusted)).includes('direct:authorizing'), false);
  await rm(join(first.home, 'trusted'));
  await untouched();
  console.log('Direct folder copy over existing trust passed');

  // Each failure must end in a complete copy through the relay.
  for (const [flag, home, reason] of [['offline', first.home, /not reachable/], ['truncate', second.home, /verification failed/]]) {
    await writeFile(join(home, flag), '');
    const id = randomUUID();
    await relay({ transferId: id, conflictPolicy: 'overwrite' });
    await rm(join(home, flag));
    assert.deepEqual(await readFile(join(second.home, 'big.bin')), payload);
    assert.match(await run(`transfers.filter(e=>e.id==="${id}").at(-1).fallbackReason`), reason);
    assert.ok((await phases(id)).includes('relay:fallback'));
    await untouched();
  }
  await call('sftp.relay', { transferId: randomUUID(), sourceConnectionId: from, destinationConnectionId: shellOnly, sourcePath: source + '/tree', sourceName: 'tree',
    destinationDirectory: base, itemType: 'directory', conflictPolicy: 'ask', preferDirect: true, preservePermissions: true, preserveTimestamps: true });
  assert.equal(await readFile(join(plain.home, 'tree', 'inner folder', odd), 'utf8'), 'deep');
  await call('sftp.relay', { transferId: randomUUID(), sourceConnectionId: shellOnly, destinationConnectionId: to, sourcePath: base + '/copy.bin', sourceName: 'copy.bin',
    destinationDirectory: target, itemType: 'file', conflictPolicy: 'ask', preferDirect: true, preservePermissions: false, preserveTimestamps: false });
  assert.deepEqual(await readFile(join(second.home, 'copy.bin')), payload);
  assert.deepEqual(await leftovers(plain.home), []);
  console.log('Fallback to the relay, and relays from and to a server without SFTP passed');

  // ---- One command on several servers ----
  const bulkTarget = connectionId => ({ connectionId, tabId: 'tab', sessionId: 'session', sessionName: 'Server', host, username: 'fixture', environment: 'dev' });
  const settled = async batch => {
    await wait(async () => (await call('bulk.list')).filter(job => job.batchId === batch).every(job => job.endedAt), 'bulk jobs');
    return (await call('bulk.list')).filter(job => job.batchId === batch);
  };
  const execute = (command, options = {}) => call('bulk.execute', { command, targets: [from, to].map(bulkTarget), timeoutSeconds: 20, concurrency: 1, stopOnError: true, ...options });
  let batch = (await execute('echo "in $(basename "$HOME")"'))[0].batchId;
  assert.deepEqual((await settled(batch)).map(job => [job.status, job.stdout, job.exitCode]).sort(), [['completed', 'in first\n', 0], ['completed', 'in second\n', 0]]);
  batch = (await execute('echo broken >&2; exit 3'))[0].batchId;
  assert.deepEqual((await settled(batch)).map(job => [job.status, job.error]).sort(), [['cancelled', 'Skipped because a previous target failed.'], ['error', 'broken']]);
  const long = await execute('sleep 15', { concurrency: 2 });
  await wait(async () => (await call('bulk.list')).filter(job => job.batchId === long[0].batchId).every(job => job.status === 'running'), 'running jobs');
  for (const job of long) assert.equal(await call('bulk.cancel', job.id), true);
  assert.deepEqual((await settled(long[0].batchId)).map(job => job.error), ['Cancelled by user.', 'Cancelled by user.']);
  await assert.rejects(execute('true', { concurrency: 17 }), /concurrency/);
  console.log('Bulk commands: output, stop after a failure, and cancel passed');

  // ---- AI ----
  const requests = [];
  const ai = createHttpServer((request, response) => {
    let body = '';
    request.on('data', data => { body += data; }).on('end', () => {
      requests.push({ url: request.url, key: request.headers.authorization, body });
      if (request.url.endsWith('/models')) return response.end(JSON.stringify({ data: [{ id: 'local-model' }] }));
      if (request.url.startsWith('/moved')) return response.writeHead(307, { location: 'http://localhost:1/steal' }).end();
      response.writeHead(200, { 'content-type': 'text/event-stream' });
      const words = ['Hel', 'lo \u20ac', '!'].map(content => `data: ${JSON.stringify({ choices: [{ delta: { content } }] })}\n\n`).join('') + 'data: [DONE]\n\n';
      const bytes = Buffer.from(words);
      const cut = bytes.indexOf(0x82); // inside the euro sign
      response.write(bytes.subarray(0, cut));
      setTimeout(() => response.end(bytes.subarray(cut)), 60);
    });
  });
  const aiPort = await listen(ai);
  cleanup.push(() => ai.close());
  const now = new Date().toISOString();
  const aiProfile = { id: randomUUID(), name: 'Local', provider: 'openai', baseUrl: `http://${host}:${aiPort}/v1`, model: 'local-model', contextLineCount: 50, temperature: 0.2,
    maxTokens: 512, historyTokenLimit: 4096, stream: true, agenticMode: false, createdAt: now, updatedAt: now };
  const shown = await call('ai.saveProfile', { profile: aiProfile, apiKey: 'key-canary' });
  assert.ok(!JSON.stringify(shown).includes('key-canary'));
  assert.ok(!(await readFile(join(dir, 'shellx.vault'))).includes('key-canary'));
  assert.ok(JSON.stringify(await call('ai.listModels', aiProfile.id)).includes('local-model'));
  assert.equal(requests[0].key, 'Bearer key-canary');
  await run('window.deltas=[];window.shellx.ai.onStream(e=>deltas.push(e));true');
  const chat = requestId => ({ requestId, profileId: aiProfile.id, messages: [{ role: 'user', content: 'Hi' }],
    terminalContext: { lines: [], maxLines: 50 } });
  const reply = await call('ai.chat', chat('r1'));
  assert.equal(reply.content, 'Hello \u20ac!');
  assert.equal(await run('deltas.filter(e=>e.requestId==="r1").map(e=>e.delta||"").join("")'), 'Hello \u20ac!');
  await call('ai.saveProfile', { profile: { ...aiProfile, baseUrl: `http://${host}:${aiPort}/moved` } });
  await assert.rejects(call('ai.chat', chat('r2')));
  await call('ai.saveProfile', { profile: { ...aiProfile, baseUrl: `http://localhost:${aiPort}/v1` } });
  requests.length = 0;
  await call('ai.chat', chat('r3')).catch(() => undefined);
  assert.ok(!JSON.stringify(requests).includes('key-canary'), 'a key never follows the profile to another address');
  console.log('AI models, streaming and key protection passed');

  // ---- Local shells ----
  const profiles = await call('terminal.listLocalProfiles');
  const kinds = profiles.map(p => p.id);
  assert.ok(!onWindows || (kinds.includes('cmd') && kinds.includes('powershell')), String(kinds));
  assert.ok(kinds.length > 0);
  for (const { id } of profiles.filter(p => /bash|zsh/i.test(p.id) && p.kind !== 'admin')) {
    const connectionId = randomUUID();
    await call('terminal.startLocal', { profileId: id, connectionId, cols: 100, rows: 30 });
    await delay(300);
    // ConPTY asks for the cursor position first.
    if (onWindows) await type(connectionId, '\u001b[1;1R');
    await delay(1500);
    await type(connectionId, 'echo "shell-$((6*7))"\r');
    await received(connectionId, 'shell-42');
    await call('terminal.stopLocal', connectionId);
  }
  assert.ok(emptyFolders.every(existsSync), 'the bundled shells find their empty folders');
  console.log('Local shells started:', kinds.join(', '));

  // ---- Second start ----
  await call('windowControls.close');
  if (onWindows) assert.equal(windowVisible(shellx.app.pid), 'hidden', 'closing hides the window');
  assert.equal(await startAgain(dir), 0, 'a second copy ends at once');
  if (onWindows) assert.equal(windowVisible(shellx.app.pid), 'visible', 'and shows the first one');
  assert.equal((await call('security.status')).unlocked, true);
  console.log('Only one copy runs');

  // ---- Restart ----
  const status = await call('security.setAskForPasswordOnOpen', false);
  assert.equal(status.askForPasswordOnOpen, false);
  await shellx.close();
  shellx = await launch(dir, environment);
  ({ run, call, wait } = shellx);
  await wait(async () => (await call('security.status')).unlocked, 'automatic unlock');
  assert.equal((await call('session.list')).length, 4);
  assert.equal(existsSync(join(dir, 'upgrade-prompt.txt')), false, 'the old data is offered once');
  await call('security.setAskForPasswordOnOpen', true);
  assert.equal(existsSync(join(dir, 'shellx.key')), false);
  await shellx.close();
  shellx = await launch(dir, environment);
  ({ run, call, wait } = shellx);
  assert.equal((await call('security.status')).unlocked, false);
  await call('security.unlock', password);
  assert.equal((await call('session.list')).length, 4);
  console.log('Automatic unlock follows the setting across restarts');
} catch (error) {
  console.error(error);
  process.exitCode = 1;
} finally {
  await shellx?.close();
  for (const stop of cleanup) stop();
  await rm(dir, { recursive: true, force: true, maxRetries: 20, retryDelay: 500 }).catch(e => console.error('Left behind:', dir, e.message));
}
process.exit();

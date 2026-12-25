// Drives the real app: vault, terminals, server keys, files, transfers and output
// under load. Run it through npm run test:e2e, or after npm run build:debug.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { randomUUID, createHash } from 'node:crypto';
import { chmod, mkdir, mkdtemp, readFile, writeFile, rename, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { existsSync } from 'node:fs';
import { createServer, connect } from 'node:net';
import { setTimeout as delay } from 'node:timers/promises';
import ssh from 'ssh2';
import { bash, childrenOf, host, keyPair, launch, listen, onWindows, posix, puttyKey } from './harness.mjs';

const dir = await mkdtemp(join(tmpdir(), 'shellx-native-test-'));
const tcp = createServer(socket => socket.on('error', () => {}).pipe(socket));
const rawPort = await listen(tcp);
const privateKey = ssh.utils.generateKeyPairSync('rsa',{bits:2048}).private;
let activeShell;
let pty, dimensions;
let releaseListing, releaseWrite, holdWrite;
const entries = new Map();
const payload = Buffer.from(Array.from({length: 524301}, (_, i) => i % 251));
await mkdir(join(dir, 'downloads'));
await writeFile(join(dir, 'upload.bin'), payload);
await writeFile(join(dir, 'compare.txt'), 'local');
let auth = 0;
let commands = 0;
let flood;
let muteShell = false;
let inputBytes = 0;
assert.ok(bash, 'This test needs Git for Windows');
const home = join(dir, 'remote-home');
await mkdir(home);
// Git's ps has no -eo. Reading /proc instead takes seconds with Git's slow forks.
await mkdir(join(dir, 'remote-bin'));
await writeFile(join(dir, 'remote-bin', 'ps'), `#!/bin/sh
echo '    1     0 root     Ss    0.1  0.2  1000  2000    01:00 init            /sbin/init splash'
echo '   42     1 deploy   R     9.5  1.0  3000  4000    00:10 node            node server.js --port 80'
`);
// Without nc, every closed port costs a second on Windows.
await writeFile(join(dir, 'remote-bin', 'nc'), `#!/bin/sh
for port; do :; done
[ "$port" = 22 ]
`);
for(const name of ['ps','nc']) await chmod(join(dir,'remote-bin',name),0o755);
// A login shell sets PATH again, so this has to be where a user would put it.
await writeFile(join(home, '.profile'), `PATH="${posix(join(dir, 'remote-bin'))}:$PATH"\n`);
let execDelay = 0;
async function runCommand(command, channel) {
  const file = join(dir, `command-${++commands}.sh`);
  await writeFile(file, command);
  if (execDelay) await delay(execDelay);
  const child = spawn(bash, [file.replaceAll('\\', '/')], { cwd: home, windowsHide: true,
    env: { ...process.env, PATH: '/usr/bin:/bin', HOME: home, MSYSTEM: 'MSYS', CHERE_INVOKING: '1' } });
  channel.on('error', () => {}).on('close', () => child.kill());
  child.stdin.on('error', () => {});
  channel.pipe(child.stdin);
  child.stdout.on('data', data => channel.write(data));
  child.stderr.on('data', data => channel.stderr.write(data));
  child.on('close', code => { channel.exit(code ?? 1); channel.end(); });
}
let keepalives = 0;
const extra = [];
const userKey = keyPair('ed25519', {cipher:'aes256-ctr',passphrase:'fixture-only'});
const ppk = puttyKey('fixture-only');
const clientKeys = [userKey, ppk].map(pair => ssh.utils.parseKey(pair.public));
const fixture = key => new ssh.Server({hostKeys:[key],debug:s=>{
  if (s.includes('Inbound: GLOBAL_REQUEST (keepalive@openssh.com)')) keepalives++;
  if (s.includes('Handshake: Host key format:')) console.log(s);
}}, client => {
  client.on('error', err => console.log('SSH fixture:', err.message));
  client.on('authentication', ctx => {
    auth++;
    if (ctx.method === 'password' && ctx.password === 'test-secret') ctx.accept();
    else if(ctx.method === 'publickey' && clientKeys.some(key => ctx.key.data.equals(key.getPublicSSH())
      && (!ctx.signature || key.verify(ctx.blob,ctx.signature)===true))) ctx.accept();
    else ctx.reject();
  });
  client.on('ready', () => client.on('session', accept => {
    const session = accept();
    session.on('pty', (accept, _reject, info) => { pty=info; accept(); });
    session.on('window-change', (accept, _reject, info) => { dimensions=info; accept?.(); });
    session.on('shell', accept => {
      const stream = accept();
      activeShell = stream;
      stream.on('error', () => {});
      stream.on('data', data => {
        inputBytes += data.length;
        if (!muteShell) stream.write(data);
        if (data.length < 20 && String(data).includes('\x03')) flood?.stop();
      });
      stream.write('ready-from-ssh\r\n');
    });
    session.on('exec', (accept, _reject, info) => { void runCommand(info.command, accept()); });
    session.on('sftp', accept => {
      const sftp = accept();
      // ssh2's fixture server advertises no extensions. Add POSIX rename to
      // this test channel's VERSION response to exercise atomic replacement.
      const wire = Object.create(sftp._protocol);
      const channelData = sftp._protocol.channelData.bind(sftp._protocol);
      wire.channelData = (channel, data) => {
        if (data.equals(Buffer.from([0,0,0,5,2,0,0,0,3]))) {
          const tag = Buffer.from('posix-rename@openssh.com');
          const extra = Buffer.concat([Buffer.from([0,0,0,tag.length]), tag, Buffer.from([0,0,0,1,49])]);
          data = Buffer.concat([data, extra]);
          // ssh2 does not know about these bytes. The client drops what exceeds its window.
          sftp.outgoing.window -= extra.length;
          data.writeUInt32BE(data.length - 4);
        }
        return channelData(channel,data);
      };
      sftp._protocol=wire;
      sftp.on('EXTENDED',(id,ext,bytes)=>{
        if(ext!=='posix-rename@openssh.com') return sftp.status(id,8);
        const end=4+bytes.readUInt32BE(0);
        const old=bytes.toString('utf8',4,end);
        const target=bytes.toString('utf8',end+4);
        if(!entries.has(old)||!entries.has(target)) return sftp.status(id,2);
        entries.set(target,entries.get(old));
        entries.delete(old);
        sftp.status(id,0);
      });
      let sent = false;
      const attrs = { mode: 0o100644, size: 12, uid: 100, gid: 200, mtime: 1000, atime: 1000 };
      sftp.on('REALPATH', id => sftp.name(id,[{filename:'/home',longname:'/home',attrs:{...attrs,mode:0o40755}}]));
      sftp.on('STAT', (id,name) => {
        if (name === '/deferred') releaseListing = () => sftp.attrs(id,attrs);
        else if (entries.has(name)) stat(id,name);
        else sftp.attrs(id,attrs);
      });
      const stat = (id, name) => {
        const entry = entries.get(String(name));
        if (!entry) return sftp.status(id, 2);
        sftp.attrs(id, {...attrs, mode:entry.mode, size:entry.data.length + (entry.short ? 1 : 0)});
      };
      sftp.on('LSTAT', stat);
      sftp.on('FSTAT', stat);
      sftp.on('MKDIR', (id, name) => {
        entries.set(name, {mode:0o40755, data:Buffer.alloc(0)});
        sftp.status(id, 0);
      });
      sftp.on('RMDIR', (id, name) => {
        if ([...entries.keys()].some(k => k.startsWith(name+'/'))) return sftp.status(id, 4);
        sftp.status(id, entries.delete(name) ? 0 : 2);
      });
      sftp.on('REMOVE', (id, name) => sftp.status(id, entries.delete(name) ? 0 : 2));
      sftp.on('RENAME', (id, old, name) => {
        if (!entries.has(old) || entries.has(name)) return sftp.status(id, 4);
        for(const key of [...entries.keys()]){
          if(key===old || key.startsWith(old+'/')){
            entries.set(name+key.slice(old.length),entries.get(key));
            entries.delete(key);
          }
        }
        sftp.status(id, 0);
      });
      sftp.on('SETSTAT', (id, name, values) => {
        const entry=entries.get(name);
        if(values.mode!==undefined) entry.mode=(entry.mode & 0o170000) | values.mode;
        entry.mtime=values.mtime;
        sftp.status(id, 0);
      });
      sftp.on('OPEN', (id, name, flags) => {
        if (entries.has(name) && (flags & 32)) return sftp.status(id, 4);
        if (flags & 8) entries.set(name,{mode:0o100600,data:Buffer.alloc(0)});
        if (!entries.has(name)) return sftp.status(id, 2);
        sftp.handle(id,Buffer.from(name));
      });
      sftp.on('WRITE', (id, handle, offset, data) => {
        const entry = entries.get(String(handle));
        if (offset !== entry.data.length) return sftp.status(id,4);
        entry.data = Buffer.concat([entry.data,data]);
        if (holdWrite) {
          holdWrite=false;
          releaseWrite=()=>sftp.status(id,0);
        } else sftp.status(id,0);
      });
      sftp.on('READ', (id, handle, offset, len) => {
        const data=entries.get(String(handle)).data;
        if (offset >= data.length) return sftp.status(id,1);
        sftp.data(id,data.subarray(offset,offset+len));
      });
      sftp.on('OPENDIR', (id,path) => {sent=false;sftp.handle(id,Buffer.from(path));});
      sftp.on('READDIR', (id,handle) => {
        if(sent) return sftp.status(id,1);
        sent = true;
        if(String(handle)==='/tree'){
          sftp.name(id,[{filename:'item',longname:'item',attrs}]);
          return;
        }
        sftp.name(id,[{filename:'preview.txt',longname:'preview.txt',attrs}]);
      });
      sftp.on('CLOSE', id => sftp.status(id,0));
    });
  }));
});
const server=fixture(privateKey);
const port = await listen(server);
const { app, wait, run, call, close } = await launch(dir);
try {
  assert.equal((await call('security.status')).configured,false);
  await wait(()=>run('!!document.querySelector("h1")'),'vault UI');
  assert.equal(await run('typeof process'), 'undefined');
  const id=randomUUID();
  const profile={id,name:'Fixture',host,port,connectionType:'ssh',username:'fixture',authType:'password',environment:'dev',groupName:'Fixture',
    loggingEnabled:false,keepAliveEnabled:false,keepAliveIntervalSeconds:30};
  const password='ExampleVault!123';
  await assert.rejects(call('session.list'),/locked/);
  await call('security.setup',{password,askForPasswordOnOpen:true});
  await run('location.reload();true');
  await delay(800);
  await wait(()=>run('!!document.querySelector(".sidebar-empty-state")'),'the empty sidebar');
  assert.ok(await run('(()=>{const list=document.querySelector(".session-tree");return list.scrollWidth<=list.clientWidth})()'),'the empty sidebar scrolls sideways');
  const saved=await call('session.save',{profile,credentials:{password:'test-secret'}});
  assert.equal(saved[0].hasStoredCredentials,true);
  assert.ok(!JSON.stringify(saved).includes('test-secret'));
  assert.ok(!(await readFile(join(dir,'shellx.vault'))).includes('test-secret'));
  await call('security.lock');
  await assert.rejects(call('security.unlock','incorrect'),/Wrong password/);
  await call('security.unlock',password);
  assert.deepEqual(await call('session.list'),saved);
  await run('localStorage.setItem("shellx.settings", JSON.stringify({autoReconnectEnabled:true,autoReconnectIntervalSeconds:2}));location.reload();true');
  await delay(800);
  await wait(()=>run('!!document.querySelector(".session-row-open")'),'workspace');
  console.log('Vault setup, session persistence, lock, rejection and unlock passed');
  await run('window.out={};window.shellx.terminal.onData(e=>{out[e.connectionId]=(out[e.connectionId]||"")+e.data});true');
  const received=(key,text)=>wait(()=>run('(out["'+key+'"]||"").includes("'+text+'")'),text);
  const local=randomUUID();
  await assert.rejects(call('terminal.startLocal',{profileId:'unknown',connectionId:local}),/Unavailable/);
  const shell=onWindows?'cmd':(await call('terminal.listLocalProfiles'))[0].id;
  await call('terminal.startLocal',{profileId:shell,connectionId:local,cols:100,rows:30});
  // ConPTY asks for the cursor position first.
  if(onWindows) await run('window.shellx.terminal.sendInput("'+local+'","\\x1b[1;1R");true');
  await delay(800);
  await run('window.shellx.terminal.sendInput("'+local+'","echo LOCAL'+(onWindows?'%OS%':'$(uname)')+'\\r");true');
  await received(local,'LOCAL'+(onWindows?'Windows_NT':'Linux'));
  const shellChildren = () => childrenOf(app.pid,onWindows?'cmd.exe':'bash');
  assert.ok(shellChildren());
  await call('terminal.stopLocal',local);
  await wait(()=>!shellChildren(),'stopped local shell');
  console.log('Local shell command passed');
  const raw=randomUUID();
  await call('session.connect',{...profile,connectionType:'raw',port:rawPort,connectionId:raw});
  await run('window.shellx.terminal.sendInput("'+raw+'","tcp-marker");true');
  await received(raw,'tcp-marker');
  await assert.rejects(call('session.setKeepalive',raw,true,5),/requires SSH/);
  await call('session.disconnect',raw);
  await assert.rejects(call('session.reconnect',raw),/No active/);
  let telnetInput=Buffer.alloc(0);
  const telnetServer=createServer(async socket=>{
    socket.on('error',()=>{}).on('data',data=>{telnetInput=Buffer.concat([telnetInput,data]);});
    socket.write(Buffer.from([255,251,1,255])); // WILL ECHO, then half a command
    await delay(60);
    socket.write(Buffer.concat([Buffer.from([253,31]),Buffer.from('telnet-ready\r\n')]));
  });
  extra.push(telnetServer);
  const telnet=randomUUID();
  await call('session.connect',{...profile,connectionType:'telnet',port:await listen(telnetServer),connectionId:telnet});
  await received(telnet,'telnet-ready');
  await run('window.shellx.terminal.sendInput("'+telnet+'","user\\r");true');
  await wait(()=>telnetInput.includes('user\r\n'),'telnet input');
  assert.deepEqual([...telnetInput.subarray(0,6)],[255,254,1,255,252,31]);
  assert.equal(await run('out["'+telnet+'"]'),'telnet-ready\r\n');
  await call('session.disconnect',telnet);
  console.log('Raw TCP and Telnet negotiation passed');
  const remote=randomUUID();
  const request={...profile,connectionId:remote,cols:100,rows:30};
  let waitingSocket;
  const hanging=createServer(s=>{waitingSocket=s;s.on('error',()=>{});s.resume();});
  extra.push(hanging);
  const hangingId=randomUUID();
  const opening=assert.rejects(call('session.connect',{...request,password:'test-secret',port:await listen(hanging),connectionId:hangingId}));
  await wait(()=>waitingSocket,'opening socket');
  await call('session.disconnect',hangingId);
  await opening;
  await wait(()=>waitingSocket.destroyed,'handshake cancellation');
  const known=join(dir,'.ssh','known_hosts');
  const key=ssh.utils.parseKey(privateKey);
  const answer=(name,value)=>writeFile(join(dir,name+'-answer.txt'),value);
  await assert.rejects(call('session.connect',request),/not trusted/);
  assert.equal(auth,0);
  await assert.rejects(readFile(known),{code:'ENOENT'});
  const question=await readFile(join(dir,'trust-prompt.txt'),'utf8');
  const print=createHash('sha256').update(key.getPublicSSH()).digest('base64').replace(/=+$/,'');
  assert.ok(question.includes('SHA256:'+print) && question.includes(host+':'+port),question);
  await answer('trust','yes');
  await call('session.connect',request);
  await rm(join(dir,'trust-answer.txt'));
  const quiet=randomUUID();
  const mainShell=activeShell;
  await call('session.connect',{...request,connectionId:quiet});
  await wait(()=>activeShell!==mainShell,'second shell');
  activeShell=mainShell;
  const quietSince=Date.now();
  assert.ok((await readFile(known,'utf8')).includes('['+host+']:'+port+' '+key.type+' '+key.getPublicSSH().toString('base64')));
  console.log('Unknown server refused, then trusted after its fingerprint was confirmed');
  await received(remote,'ready-from-ssh');
  assert.equal(pty.term,'xterm-256color');
  // ssh2's server decoder starts the mode string at byte 1, skipping the
  // first opcode. Verify dimensions and actual Ctrl-S filtering on the wire.
  assert.deepEqual([pty.cols,pty.rows],[100,30]);
  await run('window.shellx.terminal.resize({connectionId:"'+remote+'",cols:131,rows:39});true');
  await wait(()=>dimensions?.cols===131 && dimensions?.rows===39,'SSH PTY resize');
  await run('window.shellx.terminal.sendInput("'+remote+'","flow\\u0013control");true');
  await received(remote,'flowcontrol');
  const metrics=await call('session.metrics',remote).then(()=>null,e=>e);
  assert.match(metrics.message,/skipped while the terminal is active/);
  const processes=await call('session.processes',{connectionId:remote,limit:50,sortBy:'memory'});
  assert.equal(processes.sortBy,'memory');
  assert.deepEqual(processes.processes.map(p=>[p.pid,p.user]),[[1,'root'],[42,'deploy']]);
  assert.match(processes.processes[1].command,/node/);
  await assert.rejects(call('session.processes',{connectionId:remote,limit:5}),/Invalid process limit/);
  const victim=spawn(bash,['-c','echo $$; exec sleep 60'],{windowsHide:true});
  const victimPid=Number(String((await once(victim.stdout,'data'))[0]).trim());
  const ended=once(victim,'exit');
  await assert.rejects(call('session.killProcess',{connectionId:remote,pid:1,signal:'KILL'}),/refuses/);
  const killed=await call('session.killProcess',{connectionId:remote,pid:victimPid,signal:'TERM'});
  assert.deepEqual([killed.pid,killed.signal],[victimPid,'TERM']);
  await ended;
  await assert.rejects(call('session.killProcess',{connectionId:remote,pid:victimPid,signal:'TERM'}),/not running/);
  console.log('Remote process list and signals passed through a real shell');
  const start=Date.now();
  const listing=await call('sftp.list',remote,'.');
  assert.equal(listing.items[0].name,'preview.txt');
  assert.equal(listing.items[0].permissions,'-rw-r--r--');
  await run('window.shellx.terminal.sendInput("'+remote+'","after-list");true');
  await received(remote,'after-list');
  console.log('SSH listing and subsequent echo ms',Date.now()-start);
  assert.equal(await call('sftp.entryType',remote,'/home/preview.txt'),'file');
  await call('sftp.mkdir',remote,'/folder');
  await call('sftp.createFile',remote,'/folder/a');
  await assert.rejects(call('sftp.createFile',remote,'/folder/a'));
  await assert.rejects(call('sftp.delete',remote,'/folder',true));
  await assert.rejects(call('sftp.delete',remote,'/',true));
  await assert.rejects(call('sftp.mkdir',remote,'/folder/../bad'));
  await call('sftp.rename',remote,'/folder/a','/folder/b');
  await assert.rejects(call('sftp.changePermissions',remote,'/folder/b',4096));
  await call('sftp.changePermissions',remote,'/folder/b',0o640);
  assert.equal(entries.get('/folder/b').mode,0o100640);
  await call('sftp.delete',remote,'/folder/b',false);
  await call('sftp.delete',remote,'/folder',true);
  console.log('SFTP mutations passed');
  // Large output must arrive complete, keep the page responsive and stay interruptible.
  await run(`window.counts={bytes:0,events:0,max:0};let lastTick=performance.now();
    window.ticks=setInterval(()=>{const now=performance.now();counts.max=Math.max(counts.max,now-lastTick);lastTick=now;},20);
    window.shellx.terminal.onData(e=>{if(e.connectionId==="${remote}"){counts.bytes+=e.data.length;counts.events++;counts.tail=e.data.slice(-20);}});true`);
  const block=Buffer.from('0123456789 output line of a busy terminal\r\n'.repeat(1500));
  let sentBytes=0;
  const pour=limit=>new Promise(done=>{
    let stopped=false;
    flood={stop(){stopped=true;}};
    const next=()=>{
      while(!stopped && sentBytes<limit){ sentBytes+=block.length; if(!activeShell.write(block)) return void activeShell.once('drain',next); }
      flood=undefined; done();
    };
    next();
  });
  const floodStart=Date.now();
  await pour(24*1024*1024);
  await wait(()=>run('counts.bytes>='+sentBytes),'complete flood');
  const floodMs=Date.now()-floodStart;
  const counts=await run('counts');
  assert.equal(counts.bytes,sentBytes);
  assert.ok(counts.events<sentBytes/16384,'too many events: '+counts.events);
  console.log(`Output: ${(sentBytes/1048576/(floodMs/1000)).toFixed(1)} MiB/s, ${counts.events} events, longest page pause ${Math.round(counts.max)} ms`);
  await run('counts.bytes=0;true');sentBytes=0;
  const endless=pour(2**40);
  await wait(()=>run('counts.bytes>2000000'),'endless output');
  const interrupted=Date.now();
  await run('window.shellx.terminal.sendInput("'+remote+'","\\u0003");true');
  await endless;
  console.log('Ctrl+C reached a flooding shell after',Date.now()-interrupted,'ms');
  await wait(()=>run('counts.bytes>='+sentBytes),'remaining output');
  // A paste larger than the SSH window while output keeps coming must not stall.
  inputBytes=0;muteShell=true;
  await run(`(()=>{const part='paste '.repeat(150000);for(let i=0;i<6;i++) window.shellx.terminal.sendInput("${remote}",part);})();true`);
  sentBytes=0;
  await run('counts.bytes=0;true');
  await pour(4*1024*1024);
  await wait(()=>inputBytes>=5400000,'large paste');
  await wait(()=>run('counts.bytes>='+sentBytes),'output during paste');
  muteShell=false;
  assert.equal(inputBytes,5400000);
  await run('clearInterval(ticks);window.shellx.terminal.sendInput("'+remote+'","after-paste");true');
  await received(remote,'after-paste');
  console.log('5.4 MB paste during output passed');
  const [upload]=await call('dialog.showOpenDialog',{properties:['openFile','multiSelections']});
  const [folder]=await call('dialog.showOpenDialog',{properties:['openDirectory']});
  const output=folder+'/copy.bin';
  await assert.rejects(call('sftp.upload',remote,join(dir,'other'),'/copy.bin',randomUUID()),/Select/);
  await assert.rejects(call('sftp.download',remote,'/copy.bin',folder+'/../copy.bin',randomUUID()),/Select/);
  await run('window.transfers=[];window.shellx.sftp.onProgress(e=>transfers.push(e));true');
  const event = (key,status) => wait(()=>run('transfers.find(e=>e.id==="'+key+'" && e.status==="'+status+'")'),status);
  for(const cancel of [true,false]){
    holdWrite=true;
    releaseWrite=null;
    const key=randomUUID();
    const job=call('sftp.upload',remote,upload,'/copy.bin',key).then(()=>null,e=>e);
    await wait(()=>releaseWrite,'staged upload');
    assert.equal(await call('sftp.pauseTransfer',key),true);
    releaseWrite();
    await event(key,'paused');
    assert.equal(await call('sftp.entryType',remote,'/home/preview.txt'),'file');
    assert.equal(entries.has('/copy.bin'),false);
    if(cancel){
      assert.equal(await call('sftp.cancelTransfer',key),true);
      assert.match((await job).message,/cancelled/);
      await event(key,'error');
      assert.equal(entries.size,0);
    }else{
      assert.equal(await call('sftp.resumeTransfer',key),true);
      assert.equal(await job,null);
      assert.equal((await event(key,'completed')).transferredBytes,payload.length);
      assert.deepEqual(entries.get('/copy.bin').data,payload);
    }
    assert.equal(await call('sftp.cancelTransfer',key),false);
  }
  entries.get('/copy.bin').short=true;
  await assert.rejects(call('sftp.download',remote,'/copy.bin',output,randomUUID()),/size mismatch/);
  await assert.rejects(readFile(output),{code:'ENOENT'});
  entries.get('/copy.bin').short=false;
  const downloadId=randomUUID();
  await call('sftp.download',remote,'/copy.bin',output,downloadId);
  assert.equal((await event(downloadId,'completed')).totalBytes,payload.length);
  assert.deepEqual(await readFile(output),payload);
  await assert.rejects(call('sftp.download',remote,'/copy.bin',output,randomUUID()),/Overwrite declined/);
  assert.deepEqual(await readFile(output),payload);
  console.log('Native pause, resume, cancellation, staging, size checks and binary round trip passed');
  entries.set('/source',{mode:0o100644,data:Buffer.from('\uFEFFsource\r\n')});
  entries.set('/target',{mode:0o100644,data:Buffer.from('target')});
  assert.deepEqual(await call('sftp.compareFile',remote,'/source','/target'),
    {sourceText:'source\r\n',targetText:'target',targetName:'/target'});
  assert.deepEqual(await call('sftp.compareFile',remote,'/source'),
    {sourceText:'source\r\n',targetText:'local',targetName:'compare.txt'});
  await assert.rejects(call('sftp.compareFile',remote,'/copy.bin','/target'),/256 KB/);
  entries.get('/target').data=Buffer.from([0]);
  await assert.rejects(call('sftp.compareFile',remote,'/source','/target'),/requires text/);
  console.log('Native remote and local comparison and text limits passed');
  assert.equal((await call('shell.openTrustedExternalUrl','https://github.com/example')).success,true);
  for (const url of ['https://github.com.evil.invalid','https://evil.invalid@github.com','http://localhost:1234','file:///tmp/a']){
    assert.equal((await call('shell.openTrustedExternalUrl',url)).success,false);
  }
  assert.equal((await call('shell.openUrl','http://127.0.0.1:3456')).success,true);
  assert.equal((await call('shell.openUrl','https://example.invalid')).success,false);
  assert.equal((await call('shell.openPath',upload)).success,false);
  await assert.rejects(call('shell.prepareOpenTempPath','../escape.txt'));
  entries.set('/notes.txt',{mode:0o100600,data:Buffer.from('original')});
  const beginEdit=async()=>{
    const local=await call('shell.prepareOpenTempPath','notes.txt');
    await call('sftp.download',remote,'/notes.txt',local,randomUUID());
    await assert.rejects(call('sftp.watchOpenFile',remote,local,'/other.txt','notes.txt'));
    const watch=await call('sftp.watchOpenFile',remote,local,'/notes.txt','notes.txt');
    assert.equal((await call('shell.openExternal','unapproved-app',local)).success,false);
    // A Linux computer may have none.
    const editor=onWindows||['gnome-text-editor','gedit','kate','mousepad','xed','geany','leafpad'].some(name=>existsSync('/usr/bin/'+name));
    assert.equal((await call('shell.openExternal','text-editor',local)).success,editor);
    assert.equal((await call('shell.openPath',local)).success,true);
    return {local,watch};
  };
  const edit=await beginEdit();
  await writeFile(edit.local,'first change');
  await wait(()=>entries.get('/notes.txt').data.toString()==='first change','first editor save');
  await writeFile(edit.local+'.new','second change');
  await rename(edit.local+'.new',edit.local);
  await wait(()=>entries.get('/notes.txt').data.toString()==='second change','rename-based save');
  entries.get('/notes.txt').data=Buffer.from('independent remote changes');
  await writeFile(edit.local,'must not replace remote edits');
  await wait(()=>run('transfers.some(e=>e.id.startsWith("open-with-") && e.status==="error" && /Remote file changed/.test(e.error))'),'editor conflict');
  assert.equal(entries.get('/notes.txt').data.toString(),'independent remote changes');
  await call('sftp.unwatchOpenFile',edit.watch);
  await assert.rejects(readFile(edit.local),{code:'ENOENT'});
  const cleanup=await beginEdit();
  assert.equal((await call('shell.cleanupTemp')).cleaned,1);
  await assert.rejects(readFile(cleanup.local),{code:'ENOENT'});
  const peer=randomUUID();
  await call('session.connect',{...request,connectionId:peer});
  const relayFile=(options={})=>call('sftp.relay',{
    transferId:randomUUID(),sourceConnectionId:remote,destinationConnectionId:peer,
    sourcePath:'/copy.bin',destinationDirectory:'/incoming',sourceName:'copy.bin',
    itemType:'file',conflictPolicy:'ask',preferDirect:false,preservePermissions:true,
    preserveTimestamps:true,bufferSizeBytes:65536,...options
  });
  await assert.rejects(relayFile({destinationConnectionId:remote}),/different destination/);
  await assert.rejects(relayFile({sourceName:'../escape'}),/Invalid relay name/);
  await call('sftp.mkdir',peer,'/incoming');
  const relayed=randomUUID();
  await relayFile({transferId:relayed});
  assert.equal((await event(relayed,'completed')).overallTransferredBytes,payload.length);
  assert.deepEqual(entries.get('/incoming/copy.bin').data,payload);
  assert.equal(entries.get('/incoming/copy.bin').mtime,1000);
  assert.equal(await relayFile(),'conflict');
  entries.get('/incoming/copy.bin').data=Buffer.from('kept');
  await relayFile({conflictPolicy:'skip'});
  assert.equal(entries.get('/incoming/copy.bin').data.toString(),'kept');
  await relayFile({conflictPolicy:'rename'});
  assert.deepEqual(entries.get('/incoming/copy_copy1.bin').data,payload);
  const cancelling=randomUUID();
  holdWrite=true;releaseWrite=null;
  const stoppedRelay=relayFile({transferId:cancelling,conflictPolicy:'overwrite'}).then(()=>null,e=>e);
  await wait(()=>releaseWrite,'relay write');
  assert.equal(await call('sftp.cancelRelay',cancelling),true);
  releaseWrite();
  assert.match((await stoppedRelay).message,/cancelled/);
  assert.equal(entries.get('/incoming/copy.bin').data.toString(),'kept');
  assert.equal([...entries.keys()].some(name=>name.endsWith('.part')),false);
  await relayFile({conflictPolicy:'overwrite'});
  assert.deepEqual(entries.get('/incoming/copy.bin').data,payload);
  entries.set('/tree',{mode:0o40750,data:Buffer.alloc(0)});
  entries.set('/tree/item',{mode:0o100640,data:Buffer.from('contents')});
  await relayFile({itemType:'directory',sourcePath:'/tree',sourceName:'tree'});
  assert.equal(entries.get('/incoming/tree/item').data.toString(),'contents');
  assert.equal(entries.get('/incoming/tree/item').mode,0o100640);
  await call('session.disconnect',peer);
  console.log('Two-session file and directory relay, metadata, conflicts and cancellation passed');
  const reconnectEdit=await beginEdit();
  console.log('Editor save-back, conflict, unwatch, cleanup and link guards passed');
  const slow=call('sftp.entryType',remote,'/deferred');
  await wait(()=>releaseListing,'deferred SFTP stat');
  await run('window.shellx.terminal.sendInput("'+remote+'","during-stat");true');
  await received(remote,'during-stat');
  releaseListing();
  assert.equal(await slow,'file');
  console.log('Shell echo while SFTP is waiting passed');
  await assert.rejects(call('scanner.scan',{connectionIds:[]}),/between 1 and 64/);
  const scanning=call('scanner.scan',{connectionIds:[remote,randomUUID()],mode:'quick'});
  await run('window.shellx.terminal.sendInput("'+remote+'","during-scan");true');
  await received(remote,'during-scan');
  const scan=await scanning;
  assert.equal(scan.targets.length,1);
  assert.ok(['ready','partial'].includes(scan.targets[0].status),JSON.stringify(scan.targets[0]).slice(0,2000));
  assert.equal(scan.targets[0].host,host);
  assert.equal(scan.includeUdp,false);
  assert.ok(JSON.stringify(scan).includes('active SSH connection'));
  console.log('Security scan collected evidence through a real shell:',scan.targets[0].status,scan.targets[0].ports?.length,'ports');
  await assert.rejects(call('session.setKeepalive',remote,true,1),/Invalid keepalive/);
  await call('session.setKeepalive',remote,true,5);
  await wait(()=>keepalives>0,'live keepalive');
  await run('window.statuses=[];window.shellx.terminal.onStatus(e=>statuses.push(e));true');
  const before=keepalives;
  assert.equal((await call('session.reconnect',remote)).connectionId,remote);
  await assert.rejects(readFile(reconnectEdit.local),{code:'ENOENT'});
  await wait(()=>keepalives>before,'keepalive after reconnect');
  // A remembered network route is announced first.
  const events=await run('statuses.map(e=>e.status).filter(status=>status!=="connecting")');
  assert.deepEqual(events,['reconnecting','connected']);
  await call('session.setKeepalive',remote,false,5);
  const stopped=keepalives;
  await delay(5500);
  assert.equal(keepalives,stopped);
  await run('window.shellx.terminal.sendInput("'+remote+'","after-reconnect");true');
  await received(remote,'after-reconnect');
  await call('session.disconnect',remote);
  console.log('Keepalive enabled, preserved on reconnect and disabled on the live session');
  const privateKeyPath=join(dir,'client-key');
  await writeFile(privateKeyPath,userKey.private);
  assert.equal(await call('dialog.selectPrivateKey'),privateKeyPath);
  const exportPath=await call('dialog.showSaveDialog',{defaultPath:'fixture.log'});
  assert.equal((await call('shell.writeTextFile',privateKeyPath,'blocked')).success,false);
  assert.deepEqual(await call('shell.writeTextFile',exportPath,'log\r\n\u20ac'),{success:true});
  assert.equal((await call('shell.writeTextFile',exportPath,'blocked')).success,false);
  assert.equal(await readFile(exportPath,'utf8'),'log\r\n\u20ac');
  console.log('Key picker and one-use UTF-8 export passed');
  const initial=await readFile(known,'utf8');
  for(const type of ['ecdsa','ed25519']){
    const pair=keyPair(type,type==='ecdsa'?{bits:256}:{});
    const other=fixture(pair.private);
    extra.push(other);
    const otherPort=await listen(other);
    const publicKey=ssh.utils.parseKey(pair.public);
    const otherId=randomUUID();
    const login={...request,port:otherPort,connectionId:otherId,authType:'privateKey',privateKeyPath,passphrase:'fixture-only'};
    const line='['+host+']:'+otherPort+' '+publicKey.type+' ';
    const incorrect=keyPair(type,type==='ecdsa'?{bits:256}:{});
    await writeFile(known,initial+line+ssh.utils.parseKey(incorrect.public).getPublicSSH().toString('base64')+'\n');
    const previous=auth;
    await assert.rejects(call('session.connect',login),/known_hosts/);
    assert.equal(auth,previous);
    await writeFile(known,initial+line+publicKey.getPublicSSH().toString('base64')+'\n');
    await call('session.connect',login);
    await received(otherId,'ready-from-ssh');
    await call('session.disconnect',otherId);
    if(type==='ed25519') {
      const ppkPath=join(dir,'putty.ppk');
      await writeFile(ppkPath,ppk.private);
      const putty={...login,privateKeyPath:ppkPath};
      await assert.rejects(call('session.connect',{...putty,passphrase:undefined}),/has a passphrase/);
      await assert.rejects(call('session.connect',{...putty,passphrase:'wrong'}),/passphrase does not open/);
      putty.connectionId=randomUUID();
      await call('session.connect',putty);
      await received(putty.connectionId,'ready-from-ssh');
      await call('session.disconnect',putty.connectionId);
    }
  }
  console.log('Changed keys rejected before authentication, encrypted OpenSSH and PuTTY key logins passed');
  await run('document.querySelector(".session-row-open").dispatchEvent(new MouseEvent("dblclick",{bubbles:true}));true');
  await wait(()=>run('document.querySelector(".terminal-pane.is-active .xterm-rows")?.textContent.includes("ready-from-ssh")'),'xterm rendering');
  const firstTab=await run('statuses.filter(e=>e.status==="connected").at(-1).connectionId');
  activeShell.end();
  await wait(()=>run('statuses.some(e=>e.connectionId==="'+firstTab+'" && e.status==="disconnected")'),'lost tab');
  await wait(()=>run('statuses.filter(e=>e.status==="connected").at(-1).connectionId!=="'+firstTab+'"'),'renderer reconnect');
  const newTab=await run('statuses.filter(e=>e.status==="connected").at(-1).connectionId');
  await received(newTab,'ready-from-ssh');
  console.log('Renderer auto-reconnect with a fresh connection ID passed');

  // A separate loopback socket stops forwarding replies after authentication.
  let silent=false;
  const relay=createServer(socket=>{
    const upstream=connect(port,host);
    socket.on('error',()=>{}).on('close',()=>upstream.destroy()).pipe(upstream);
    upstream.on('data',buf=>{if(!silent) socket.write(buf);});
    upstream.on('error',()=>{}).on('close',()=>socket.destroy());
  });
  extra.push(relay);
  const relayPort=await listen(relay);
  const idle=randomUUID();
  await writeFile(known,initial+'['+host+']:'+relayPort+' '+key.type+' '+key.getPublicSSH().toString('base64')+'\n');
  await run('window.errors=[];window.shellx.terminal.onError(e=>errors.push(e));true');
  await call('session.connect',{...request,connectionId:idle,port:relayPort,password:'test-secret',keepAliveEnabled:true,keepAliveIntervalSeconds:5});
  await received(idle,'ready-from-ssh');
  const probes=keepalives;
  silent=true;
  await wait(()=>run('errors.some(e=>e.connectionId==="'+idle+'" && /keepalive timed out/i.test(e.message))'),'keepalive timeout');
  assert.equal(keepalives-probes,3);
  console.log('Three unanswered SSH probes closed the silent session');
  await delay(Math.max(0,30500-(Date.now()-quietSince)));
  // The panel samples again and again. Git Bash alone can use up the time limit of one sample.
  let sample;
  for(let attempt=1;!sample;attempt++) sample=await call('session.metrics',quiet).catch(e=>{if(attempt===8||!/timed out/.test(e.message)) throw e;});
  assert.equal(sample.connectionId,quiet);
  assert.ok(sample.hostname && sample.sampledAt && sample.cpuCount>0,JSON.stringify(sample));
  await call('session.disconnect',quiet);
  console.log('Resource metrics of a quiet session passed');
  await call('terminal.startLocal',{profileId:shell,connectionId:randomUUID(),cols:100,rows:30});
  assert.ok(shellChildren());
  await call('security.lock');
  await wait(()=>!shellChildren(),'lock cleanup');
  await assert.rejects(call('session.list'),/locked/);
  console.log('Raw TCP, SSH trust guard, SSH shell, SFTP listing, xterm and lock passed');
 } catch (error) {
  console.error(error);
  throw error;
} finally {
  await close();
  for(const other of extra) other.close();
  server.close();tcp.close();
  await rm(dir,{recursive:true,force:true,maxRetries:10,retryDelay:300});
}
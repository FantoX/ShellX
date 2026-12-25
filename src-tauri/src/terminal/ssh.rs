use super::{Link, Request, trust, tunnel::Incoming};
use crate::files::{self, Operation};
use crate::remote::Access;
use crate::{Error, Result, field};
use bytes::Bytes;
use portable_pty::PtySize;
use russh::{
    Channel, ChannelMsg, client,
    keys::{self, PrivateKeyWithHashAlg, PublicKeyBase64, PublicKeyOrCertificate},
};
use russh_sftp::client::SftpSession;
use serde_json::{Value, json};
use std::{
    collections::VecDeque,
    pin::Pin,
    sync::{Arc, Mutex, Weak, atomic::Ordering},
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
    sync::mpsc::{Receiver, unbounded_channel},
    time::{Instant, sleep_until},
};

pub struct TrustedHost {
    check: trust::Check,
    verdict: Arc<Mutex<Option<(trust::Verdict, String)>>>,
    incoming: Arc<Incoming>,
}
pub type Handle = client::Handle<TrustedHost>;

impl client::Handler for TrustedHost {
    type Error = russh::Error;
    async fn check_server_key(
        &mut self,
        identity: &PublicKeyOrCertificate,
    ) -> std::result::Result<bool, Self::Error> {
        let PublicKeyOrCertificate::PublicKey { key, .. } = identity else {
            return Ok(false);
        };
        let verdict = self.check.verify(key);
        let trusted = matches!(verdict, trust::Verdict::Trusted);
        let line = format!("{} {}", key.algorithm().as_str(), key.public_key_base64());
        *self.verdict.lock().unwrap_or_else(|e| e.into_inner()) = Some((verdict, line));
        Ok(trusted)
    }
    // A connection that nobody asked for is refused, because `reply` is dropped.
    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: Channel<client::Msg>,
        _: &str,
        port: u32,
        _: &str,
        _: u32,
        reply: client::ChannelOpenHandle,
        _: &mut client::Session,
    ) -> std::result::Result<(), Self::Error> {
        if let Some(tunnel) = self.incoming.expects(port)
            && let Ok(place) = tunnel.try_reserve()
        {
            reply.accept().await;
            place.send(channel);
        }
        Ok(())
    }
    async fn server_channel_open_x11(
        &mut self,
        channel: Channel<client::Msg>,
        _: &str,
        _: u32,
        reply: client::ChannelOpenHandle,
        _: &mut client::Session,
    ) -> std::result::Result<(), Self::Error> {
        if let Some(display) = self.incoming.x11.get() {
            reply.accept().await;
            tokio::spawn(display.clone().serve(channel));
        }
        Ok(())
    }
}

pub(super) enum OpenError {
    /// The key must be confirmed before anything else is sent.
    UnknownKey(Box<keys::PublicKey>),
    /// Trying another network route cannot help.
    Rejected(Error),
    Failed(Error),
}
impl<E: Into<Error>> From<E> for OpenError {
    fn from(e: E) -> Self {
        Self::Failed(e.into())
    }
}

/// Reads the keys of OpenSSH and PuTTY.
fn private_key(path: &str, passphrase: Option<&str>) -> Result<keys::PrivateKey> {
    keys::load_secret_key(path, passphrase).map_err(|error| {
        let error = error.to_string();
        let about = |words: &[&str]| words.iter().any(|word| error.contains(word));
        if passphrase.is_none() && about(&["encrypted"]) {
            "The private key has a passphrase. Edit the session and enter it.".into()
        } else if passphrase.is_some() && about(&["incorrect MAC", "cryptographic"]) {
            "The passphrase does not open the private key. Edit the session and enter it again."
                .into()
        } else {
            format!("Cannot use the private key: {error}").into()
        }
    })
}

pub(super) struct Connection {
    pub session: Arc<Handle>,
    pub host_key: String,
    channel: Channel<client::Msg>,
    interval: Option<Duration>,
    /// Something that does not work, although the connection does.
    pub notice: Option<String>,
}
impl Connection {
    pub(super) async fn open(
        socket: TcpStream,
        p: &Value,
        check: trust::Check,
        d: PtySize,
        incoming: Arc<Incoming>,
    ) -> std::result::Result<Self, OpenError> {
        let verdict = Arc::new(Mutex::new(None));
        let mut config = client::Config::default();
        config.preferred = check.preferred();
        let handler = TrustedHost {
            check,
            verdict: verdict.clone(),
            incoming: incoming.clone(),
        };
        let connected = client::connect_stream(Arc::new(config), socket, handler).await;
        let verdict = verdict.lock().unwrap_or_else(|e| e.into_inner()).take();
        let (mut session, host_key) = match (connected, verdict) {
            (_, Some((trust::Verdict::Unknown { key, .. }, _))) => {
                return Err(OpenError::UnknownKey(key));
            }
            (_, Some((trust::Verdict::Refused(reason), _))) => {
                return Err(OpenError::Rejected(reason.into()));
            }
            (connected, Some((trust::Verdict::Trusted, line))) => (connected?, line),
            (connected, None) => {
                connected?;
                return Err(OpenError::Rejected("The server sent no key".into()));
            }
        };
        let rejected = |e: &str| OpenError::Rejected(e.into());
        let user = field(p, "username").map_err(OpenError::Rejected)?;
        let auth = if p["authType"] == "privateKey" {
            let path = field(p, "privateKeyPath").map_err(OpenError::Rejected)?;
            let key = private_key(path, p["passphrase"].as_str()).map_err(OpenError::Rejected)?;
            let hash = session.best_supported_rsa_hash().await?.flatten();
            session
                .authenticate_publickey(user, PrivateKeyWithHashAlg::new(Arc::new(key), hash))
                .await?
        } else {
            let password = p["password"]
                .as_str()
                .ok_or_else(|| rejected("SSH password required"))?;
            session.authenticate_password(user, password).await?
        };
        if !auth.success() {
            return Err(rejected("SSH authentication rejected"));
        }
        let mut channel = session.channel_open_session().await?;
        channel
            .request_pty(
                true,
                "xterm-256color",
                d.cols.into(),
                d.rows.into(),
                0,
                0,
                &[
                    (russh::Pty::IXON, 0),
                    (russh::Pty::IXANY, 0),
                    (russh::Pty::IXOFF, 0),
                ],
            )
            .await?;
        expect_success(&mut channel).await?;
        let mut notice = None;
        if let Some(display) = incoming.x11.get() {
            let (protocol, cookie) = (display.protocol(), display.cookie());
            channel
                .request_x11(true, false, protocol, cookie, display.screen)
                .await?;
            if !accepted(&mut channel).await? {
                notice = Some("This server does not allow X11 forwarding.".into());
            }
        }
        channel.request_shell(true).await?;
        expect_success(&mut channel).await?;
        let interval = if p["keepAliveEnabled"] == true {
            Some(Duration::from_secs(
                p["keepAliveIntervalSeconds"]
                    .as_u64()
                    .ok_or("Missing keepalive interval")?,
            ))
        } else {
            None
        };
        Ok(Self {
            session: Arc::new(session),
            host_key,
            channel,
            interval,
            notice,
        })
    }

    pub(super) async fn run(self, mut rx: Receiver<Request>, link: &Link) -> Result<()> {
        let Self {
            session,
            channel,
            mut interval,
            ..
        } = self;
        let mut last = Instant::now();
        let mut misses = 0;
        // The shell and SFTP share the SSH transport, not the request loop.
        // Dropping both workers on disconnect releases pending callers. A paused
        // transfer must leave the metadata channel available.
        let (file_tx, file_rx) = tokio::sync::mpsc::channel(16);
        let file_worker = serve_files(&session, link, file_rx);
        let (transfer_tx, transfer_rx) = tokio::sync::mpsc::channel(1);
        let transfers = serve_files(&session, link, transfer_rx);
        // Input waits for window space, which arrives only while output is being
        // read. Writing inside the loop would let a large paste stop both.
        let (mut reader, writer) = channel.split();
        let (input_tx, mut input_rx) = unbounded_channel::<String>();
        let input = async {
            while let Some(text) = input_rx.recv().await {
                let length = text.len();
                writer.data_bytes(text.into_bytes()).await?;
                link.sent(length);
            }
            Result::Ok(())
        };
        tokio::pin!(file_worker, transfers, input);
        // Keep the pending reply across input and resize events so a slow
        // keepalive cannot block interactive traffic.
        let mut ping = None;
        loop {
            let deadline = last + interval.unwrap_or_default();
            let full = link.flow.full();
            tokio::select! {
                () = &mut transfers => break,
                () = &mut file_worker => break,
                sent = &mut input => { sent?; break },
                message = reader.wait(), if !full => match message {
                    Some(ChannelMsg::Data { data } | ChannelMsg::ExtendedData { data, .. }) => {
                        link.output(&data);
                        last = Instant::now();
                        misses = 0;
                    }
                    None | Some(ChannelMsg::Close | ChannelMsg::Eof) => break,
                    _ => (),
                },
                () = link.flow.room(), if full => (),
                request = rx.recv() => match request {
                    None => break,
                    Some(Request::Input(text)) => input_tx.send(text).map_err(|_| "SSH closed")?,
                    Some(Request::Resize(d)) => writer.window_change(d.cols.into(), d.rows.into(), 0, 0).await?,
                    Some(Request::Keepalive(value)) => {
                        interval = value;
                        ping = None;
                        last = Instant::now();
                        misses = 0;
                    }
                    Some(Request::File(op, reply)) => {
                        let file_tx = if matches!(op, Operation::Transfer(_)) { &transfer_tx } else { &file_tx };
                        let deadline = Instant::now() + Duration::from_secs(20);
                        if let Err(e) = file_tx.try_send(FileRequest { op, reply, deadline }) {
                            let _ = e.into_inner().reply.send(Err("SFTP queue full".into()));
                        }
                    }
                    Some(Request::Screen(_)) => (),
                },
                _ = sleep_until(deadline), if interval.is_some() => {
                    if ping.is_some() {
                        misses += 1;
                        if misses >= 3 {
                            return Err("SSH keepalive timed out".into());
                        }
                    }
                    ping = Some(Box::pin(session.send_ping()));
                    last = Instant::now();
                },
                result = async {
                    match &mut ping {
                        Some(f) => f.await,
                        None => std::future::pending().await,
                    }
                } => {
                    result?;
                    ping = None;
                    misses = 0;
                    last = Instant::now();
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Default)]
pub struct Output {
    /// Missing when the server closed the command without a status.
    pub code: Option<u32>,
    pub signal: Option<String>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}
impl Output {
    pub fn success(&self) -> bool {
        self.code.unwrap_or(0) == 0 && self.signal.is_none()
    }
    pub fn stdout(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }
    pub fn stderr(&self) -> String {
        String::from_utf8_lossy(&self.stderr).into_owned()
    }
}

/// Closes the command channel however the call ends, including a timeout or a
/// cancelled future. That is as far as SSH can end a remote command.
struct Closing(Option<russh::ChannelWriteHalf<client::Msg>>);
impl Drop for Closing {
    fn drop(&mut self) {
        if let (Some(writer), Ok(runtime)) = (self.0.take(), tokio::runtime::Handle::try_current())
        {
            runtime.spawn(async move {
                let _ = writer.close().await;
            });
        }
    }
}

struct Reply {
    messages: Receiver<ChannelMsg>,
    /// Output that arrived while input was being sent.
    early: VecDeque<Bytes>,
    out: Output,
    limit: usize,
}
impl Reply {
    async fn receive(&mut self) -> Result<Option<Bytes>> {
        loop {
            match self.messages.recv().await {
                Some(ChannelMsg::Data { data }) => return Ok(Some(data)),
                Some(ChannelMsg::ExtendedData { data, .. }) => {
                    self.out.stderr.extend_from_slice(&data);
                    if self.out.stderr.len() > self.limit {
                        return Err(TOO_LARGE.into());
                    }
                }
                Some(ChannelMsg::ExitStatus { exit_status }) => self.out.code = Some(exit_status),
                Some(ChannelMsg::ExitSignal { signal_name, .. }) => {
                    self.out.signal = Some(format!("{signal_name:?}"));
                }
                Some(ChannelMsg::Failure) => {
                    return Err("The server does not allow remote commands".into());
                }
                None | Some(ChannelMsg::Close) => return Ok(None),
                _ => (),
            }
        }
    }
}
const TOO_LARGE: &str = "Remote command output is too large";

/// One remote command beside the shell. Dropping it closes its channel.
pub struct Command {
    input: Closing,
    reply: Reply,
}
impl Command {
    pub async fn open(session: &Handle, command: &str, limit: usize) -> Result<Self> {
        let channel = session.channel_open_session().await?;
        channel.exec(true, command).await?;
        let (mut reader, writer) = channel.split();
        // An unread channel blocks the whole SSH connection, so a busy or paused
        // caller must not be the one that reads it.
        let (tx, messages) = tokio::sync::mpsc::channel(4096);
        tokio::spawn(async move {
            while let Some(message) = reader.wait().await {
                if tx.send(message).await.is_err() {
                    break;
                }
            }
        });
        Ok(Self {
            input: Closing(Some(writer)),
            reply: Reply {
                messages,
                early: VecDeque::new(),
                out: Output::default(),
                limit,
            },
        })
    }
    /// Output so far, with everything that `read` has not returned left out.
    pub fn out(&self) -> &Output {
        &self.reply.out
    }
    /// The next piece of output, or nothing once the command has ended.
    pub async fn read(&mut self) -> Result<Option<Bytes>> {
        match self.reply.early.pop_front() {
            Some(data) => Ok(Some(data)),
            None => self.reply.receive().await,
        }
    }
    /// Sends input. Fails when the command ends without reading it.
    pub async fn send(&mut self, bytes: Vec<u8>) -> Result<()> {
        let Self { input, reply } = self;
        let writer = input.0.as_ref().ok_or(CLOSED)?;
        let sending = writer.data_bytes(bytes);
        tokio::pin!(sending);
        loop {
            tokio::select! {
                biased;
                sent = &mut sending => return Ok(sent?),
                data = reply.receive() => match data? {
                    Some(data) => reply.early.push_back(data),
                    None => return Err(CLOSED.into()),
                }
            }
        }
    }
    pub async fn eof(&self) -> Result<()> {
        Ok(self.input.0.as_ref().ok_or(CLOSED)?.eof().await?)
    }
}
const CLOSED: &str = "The remote command ended early";

/// Runs one command to its end. `input` is sent to its standard input.
pub async fn exec(
    session: &Handle,
    command: &str,
    input: Option<&[u8]>,
    limit: usize,
    timeout: Duration,
    timeout_message: &str,
) -> Result<Output> {
    let work = async {
        let mut command = Command::open(session, command, limit).await?;
        // A command may end without reading its input. Its exit code decides.
        let sent = match input {
            Some(bytes) => command.send(bytes.to_vec()).await,
            None => Ok(()),
        };
        if sent.is_ok() {
            let _ = command.eof().await;
        }
        let mut stdout = Vec::new();
        while let Some(data) = command.read().await? {
            stdout.extend_from_slice(&data);
            if stdout.len() + command.out().stderr.len() > limit {
                return Err(TOO_LARGE.into());
            }
        }
        let mut out = std::mem::take(&mut command.reply.out);
        out.stdout = stdout;
        Ok(out)
    };
    tokio::time::timeout(timeout, work)
        .await
        .map_err(|_| timeout_message)?
}

async fn accepted(channel: &mut Channel<client::Msg>) -> Result<bool> {
    loop {
        match channel.wait().await {
            Some(ChannelMsg::Success) => return Ok(true),
            Some(ChannelMsg::Failure) => return Ok(false),
            Some(ChannelMsg::WindowAdjusted { .. }) => continue,
            _ => return Err("The server closed the channel".into()),
        }
    }
}
async fn expect_success(channel: &mut Channel<client::Msg>) -> Result<()> {
    if accepted(channel).await? {
        Ok(())
    } else {
        Err("SSH server rejected the channel request".into())
    }
}

fn kind(mode: u32) -> &'static str {
    match mode & 0o170000 {
        0o040000 => "directory",
        0o120000 => "symlink",
        0o100000 => "file",
        _ => "other",
    }
}
struct FileRequest {
    op: Operation,
    reply: std::sync::mpsc::SyncSender<std::result::Result<Value, String>>,
    deadline: Instant,
}

async fn serve_files(session: &Arc<Handle>, link: &Link, mut requests: Receiver<FileRequest>) {
    let mut files = None;
    while let Some(req) = requests.recv().await {
        if req.deadline <= Instant::now() {
            let _ = req.reply.send(Err("SFTP queue timed out".into()));
            continue;
        }
        let transfer = matches!(req.op, Operation::Transfer(_));
        let work = process(session, link, &mut files, req.op);
        let response = if transfer {
            Ok(work.await)
        } else {
            tokio::time::timeout_at(req.deadline, work).await
        };
        let _ = req.reply.send(match response {
            Ok(r) => r.map_err(|e| e.to_string()),
            Err(_) => {
                files = None;
                Err("SFTP request timed out".into())
            }
        });
    }
}

/// The SFTP library drops its stream when either side ends the channel, and
/// `_alive` with it. The library itself has no way to ask.
struct Watched<S> {
    stream: S,
    _alive: Arc<()>,
}
impl<S: AsyncRead + Unpin> AsyncRead for Watched<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}
impl<S: AsyncWrite + Unpin> AsyncWrite for Watched<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

struct Files {
    access: Access,
    /// Missing for shell commands, which open a channel each time.
    stream: Option<Weak<()>>,
}
impl Files {
    fn ended(&self) -> bool {
        self.stream.as_ref().is_some_and(|s| s.strong_count() == 0)
    }
}
impl From<Access> for Files {
    fn from(access: Access) -> Self {
        Self {
            access,
            stream: None,
        }
    }
}

/// Opens SFTP, or falls back to shell commands on servers without it.
async fn open_files(session: &Arc<Handle>, link: &Link) -> Result<Files> {
    let preferred = link.shell_files.load(Ordering::Acquire);
    let mut reason = None;
    if preferred {
        match Access::probe_shell(session.clone()).await {
            Ok(files) => return Ok(files.into()),
            Err(e) => reason = Some(e),
        }
    }
    let mut channel = session.channel_open_session().await?;
    let accepted = tokio::time::timeout(Duration::from_secs(10), async {
        channel.request_subsystem(true, "sftp").await?;
        expect_success(&mut channel).await
    });
    if matches!(accepted.await, Ok(Ok(()))) {
        let alive = Arc::new(());
        let watch = Arc::downgrade(&alive);
        let stream = Watched {
            stream: channel.into_stream(),
            _alive: alive,
        };
        if let Ok(files) = SftpSession::new(stream).await {
            link.shell_files.store(false, Ordering::Release);
            return Ok(Files {
                access: Access::Sftp(Arc::new(files)),
                stream: Some(watch),
            });
        }
    } else {
        // Servers limit the number of open channels.
        let _ = channel.close().await;
    }
    if !preferred {
        match Access::probe_shell(session.clone()).await {
            Ok(files) => {
                link.shell_files.store(true, Ordering::Release);
                return Ok(files.into());
            }
            Err(e) => reason = Some(e),
        }
    }
    let reason = reason.map(|e| e.to_string()).unwrap_or_default();
    Err(format!("SFTP subsystem unavailable and SSH shell file access failed. {reason}").into())
}

async fn process(
    session: &Arc<Handle>,
    link: &Link,
    files: &mut Option<Files>,
    op: Operation,
) -> Result<Value> {
    // A server may end SFTP on its own and keep the shell, for example after a
    // time without use.
    if files.as_ref().is_some_and(Files::ended) {
        *files = None;
    }
    let client = match files {
        Some(files) => &files.access,
        None => &files.insert(open_files(session, link).await?).access,
    };
    if let Operation::Endpoint(send) = op {
        send.send(client.clone()).map_err(|_| "Relay closed")?;
        return Ok(Value::Null);
    }
    let Operation::List(path, stat) = op else {
        return files::execute(client, op).await;
    };
    if stat {
        return Ok(json!(kind(
            client.stat(&path).await?.permissions.unwrap_or(0)
        )));
    }
    let path = client.canonicalize(&path).await?;
    let mut items = vec![];
    for entry in client.read_dir(&path).await? {
        let attrs = entry.attrs;
        let mode = attrs.permissions.unwrap_or(0);
        let ty = kind(mode);
        let mut perms = String::from(match ty {
            "directory" => "d",
            "symlink" => "l",
            _ => "-",
        });
        for (i, ch) in "rwxrwxrwx".chars().enumerate() {
            perms.push(if mode & (256 >> i) != 0 { ch } else { '-' })
        }
        items.push(json!({"name":entry.name,
          "type":if ty=="other"{"file"}else{ty},"mode":mode,"permissions":perms,
          "modifyTime":u64::from(attrs.mtime.unwrap_or(0))*1000,"size":attrs.size.unwrap_or(0),
          "owner":attrs.uid.map(|v|v.to_string()).unwrap_or_default(),"group":attrs.gid.map(|v|v.to_string()).unwrap_or_default()}));
    }
    Ok(json!({"path":path,"items":items,"accessMethod":client.method()}))
}

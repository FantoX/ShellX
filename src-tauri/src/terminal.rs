mod local;
mod output;
mod rdp;
mod route;
pub mod screen;
pub mod serial;
pub mod ssh;
mod stream;
mod trust;
pub mod tunnel;
mod vnc;
mod x11;
use crate::{Result, field};
pub use local::profiles;
use output::{Flow, Sink};
use portable_pty::PtySize;
use serde_json::{Value, json};
use std::{
    path::PathBuf,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc::SyncSender,
    },
    time::{Duration, Instant},
};
use tauri::{AppHandle, Emitter};
use tokio::sync::{
    Notify,
    mpsc::{Receiver, Sender},
};

pub enum Request {
    Keepalive(Option<Duration>),
    Input(String),
    Resize(PtySize),
    Screen(Vec<screen::Event>),
    File(
        crate::files::Operation,
        SyncSender<std::result::Result<Value, String>>,
    ),
}
type Stop = Box<dyn FnOnce() + Send>;

/// More typed or pasted text than this waits in the page instead.
const MAX_QUEUED_INPUT: usize = 8 * 1024 * 1024;

/// What the dispatcher, the transport and remote commands share about one tab.
#[derive(Default)]
pub struct Link {
    pub live: Arc<AtomicBool>,
    pub flow: Arc<Flow>,
    /// Set once an SSH login has succeeded.
    pub ssh: OnceLock<Arc<ssh::Handle>>,
    /// The verified server key, to pin it for a direct copy between servers.
    pub host_key: OnceLock<String>,
    /// The network route that worked, to be remembered with the session.
    pub route: OnceLock<Value>,
    /// The server has no SFTP, so files go through shell commands.
    pub shell_files: AtomicBool,
    /// CPU counters of the previous sample, to calculate the load between two.
    pub cpu: Mutex<Option<Value>>,
    pub tunnels: tunnel::Tunnels,
    /// The picture of a remote desktop.
    pub screen: screen::Screen,
    stop: Mutex<Option<Stop>>,
    closed: Notify,
    queued: AtomicUsize,
    active: Mutex<Option<Instant>>,
}
impl Link {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            live: Arc::new(AtomicBool::new(true)),
            ..Self::default()
        })
    }
    pub fn active(&self) -> bool {
        self.live.load(Ordering::Acquire)
    }
    fn install(&self, action: Stop) -> Result<()> {
        let mut slot = self.stop.lock().map_err(|_| "Terminal closed")?;
        if !self.active() {
            action();
            return Err("Terminal cancelled".into());
        }
        *slot = Some(action);
        Ok(())
    }
    pub fn close(&self) {
        self.live.store(false, Ordering::Release);
        self.tunnels.clear();
        if let Ok(mut slot) = self.stop.lock()
            && let Some(action) = slot.take()
        {
            action();
        }
        self.closed.notify_waiters();
    }
    pub async fn cancelled(&self) {
        let closed = self.closed.notified();
        tokio::pin!(closed);
        closed.as_mut().enable();
        if self.active() {
            closed.await;
        }
    }
    fn output(&self, bytes: &[u8]) {
        self.touch();
        self.flow.append(bytes);
    }
    /// A line of ShellX itself between the output of the server.
    fn notice(&self, text: &str) {
        let text: String = text.chars().filter(|c| !c.is_control()).collect();
        self.flow
            .append(format!("\x1b[33m{text}\x1b[0m\r\n").as_bytes());
    }
    pub fn queue(&self, length: usize) -> Result<()> {
        if self.queued.fetch_add(length, Ordering::AcqRel) + length > MAX_QUEUED_INPUT {
            self.sent(length);
            return Err("Terminal busy. The remote program is not reading its input.".into());
        }
        self.touch();
        Ok(())
    }
    pub fn sent(&self, length: usize) {
        self.queued.fetch_sub(length, Ordering::AcqRel);
    }
    fn touch(&self) {
        if let Ok(mut active) = self.active.lock() {
            *active = Some(Instant::now());
        }
    }
    /// Background sampling waits until nobody is working in the terminal.
    pub fn quiet_for(&self, time: Duration) -> bool {
        self.active
            .lock()
            .is_ok_and(|active| active.is_none_or(|at| at.elapsed() >= time))
    }
}

pub struct Terminal {
    pub tx: Sender<Request>,
    pub profile: Option<Value>,
    pub live: Arc<AtomicBool>,
    pub link: Arc<Link>,
}
impl Drop for Terminal {
    fn drop(&mut self) {
        self.link.close();
    }
}

pub fn size(v: &Value) -> Result<PtySize> {
    let cols = v["cols"].as_u64().unwrap_or(120);
    let rows = v["rows"].as_u64().unwrap_or(36);
    if !(20..=500).contains(&cols) || !(5..=200).contains(&rows) {
        return Err("Invalid terminal dimensions".into());
    }
    Ok(PtySize {
        cols: cols as u16,
        rows: rows as u16,
        pixel_width: 0,
        pixel_height: 0,
    })
}

enum Transport {
    Local(local::Local),
    Ssh(Box<ssh::Connection>),
    Stream(tokio::net::TcpStream, bool),
    Serial(serial2::SerialPort),
    Rdp(Box<rdp::Session>),
    Vnc(vnc::Session),
}
impl Transport {
    async fn run(self, rx: Receiver<Request>, link: &Arc<Link>) -> Result<String> {
        match self {
            Self::Local(shell) => shell.run(rx, link).await,
            Self::Ssh(session) => {
                session.run(rx, link).await?;
                Ok("SSH connection closed.".into())
            }
            Self::Stream(socket, telnet) => {
                stream::run(socket, telnet, rx, link).await?;
                let kind = if telnet { "Telnet" } else { "Raw TCP" };
                Ok(format!("{kind} connection closed."))
            }
            Self::Serial(port) => {
                serial::run(port, rx, link).await?;
                Ok("Serial port closed.".into())
            }
            Self::Rdp(session) => session.run(rx, link).await,
            Self::Vnc(session) => {
                session.run(rx, link).await?;
                Ok("VNC connection closed.".into())
            }
        }
    }
}

/// Connects, then hands the terminal to a background task.
pub fn start(
    app: AppHandle,
    id: String,
    p: &Value,
    local: bool,
    link: Arc<Link>,
    rx: Receiver<Request>,
    open_tunnels: Vec<String>,
) -> Result<()> {
    let sink: Sink = {
        let (app, id, live) = (app.clone(), id.clone(), link.live.clone());
        Arc::new(move |event, mut message| {
            if live.load(Ordering::Acquire) {
                message["connectionId"] = json!(id);
                let _ = app.emit_to("main", event, message);
            }
        })
    };
    let dimensions = size(p)?;
    let runtime = tokio::runtime::Handle::current();
    let transport = if local {
        Transport::Local(runtime.block_on(local::open(
            field(p, "profileId")?,
            dimensions,
            &link,
        ))?)
    } else {
        connect(&app, p, dimensions, &link, &sink)?
    };
    if !link.active() {
        return Err("Connection cancelled".into());
    }
    let mut connected = json!({"status":"connected"});
    if let Some(name) = p["name"].as_str() {
        connected["message"] = json!(format!("Connected to {name}"));
    }
    sink("terminal:status", connected);
    if let Transport::Ssh(connection) = &transport {
        if let Some(text) = &connection.notice {
            link.notice(text);
        }
        let start = tunnel::start_saved(link.clone(), p.clone(), open_tunnels);
        let told = link.clone();
        let started = runtime.spawn(async move {
            for text in start.await {
                told.notice(&text);
            }
        });
        // Problems come before the first output. A server that does not answer must
        // not keep the terminal waiting.
        let _ = runtime.block_on(tokio::time::timeout(Duration::from_secs(2), started));
    }
    runtime.spawn(link.flow.clone().pump(sink.clone(), link.live.clone()));
    let remote_desktop = matches!(transport, Transport::Rdp(_));
    runtime.spawn(async move {
        let result = transport.run(rx, &link).await;
        link.flow.finish().await;
        let mut closed = json!({"status":"disconnected"});
        match result {
            Ok(message) => {
                closed["message"] = json!(message);
                if remote_desktop {
                    // Somebody signed out, or took the session over. Connecting again by
                    // itself, as after a lost connection, would undo that.
                    closed["status"] = json!("idle");
                }
            }
            Err(e) => {
                sink("terminal:error", json!({"message":e.to_string()}));
                closed["message"] = json!(format!("Connection lost: {e}"));
            }
        }
        sink("terminal:status", closed);
        crate::remove(&app, &id, &link.live);
    });
    Ok(())
}

fn connect(
    app: &AppHandle,
    p: &Value,
    dimensions: PtySize,
    link: &Arc<Link>,
    sink: &Sink,
) -> Result<Transport> {
    let runtime = tokio::runtime::Handle::current();
    if p["connectionType"] == "serial" {
        return Ok(Transport::Serial(serial::open(p)?));
    }
    let host = field(p, "host")?;
    let port = p["port"]
        .as_u64()
        .and_then(|port| u16::try_from(port).ok())
        .ok_or("Missing port")?;
    let limit = Duration::from_millis(
        p["readyTimeoutMs"]
            .as_u64()
            .unwrap_or(20_000)
            .clamp(1000, 60_000),
    );
    let telnet = match p["connectionType"].as_str() {
        Some("rdp") => return remote_desktop(app, p, (host, port), limit, link),
        Some("vnc") => {
            let work = async {
                let socket = route::dial(host, port, None, limit).await?;
                route::watch(&socket)?;
                vnc::Session::open(socket, p).await
            };
            let session = runtime.block_on(until_closed(link, in_time(limit, work)))?;
            return Ok(Transport::Vnc(session));
        }
        Some("ssh") => None,
        Some("telnet") => Some(true),
        Some("raw") => Some(false),
        _ => return Err("Unsupported terminal transport".into()),
    };
    if let Some(telnet) = telnet {
        let socket = runtime.block_on(until_closed(link, route::dial(host, port, None, limit)))?;
        return Ok(Transport::Stream(socket, telnet));
    }
    if p["x11Forwarding"] == true {
        // Starting an X server takes a moment, so it comes before the login.
        match x11::Display::new() {
            Some(display) => {
                if !runtime.block_on(display.ready()) {
                    link.notice(x11::missing());
                }
                let _ = link.tunnels.incoming.x11.set(display);
            }
            None => link.notice(x11::missing()),
        }
    }
    let known = home()
        .ok_or("Missing home directory")?
        .join(".ssh")
        .join("known_hosts");
    let check = trust::Check::new(host, port, known);
    let attempts = route::attempts(p);
    let mut confirmed = false;
    let mut index = 0;
    loop {
        let attempt = &attempts[index];
        if attempt.local.is_some() {
            sink(
                "terminal:status",
                json!({"status":"connecting","message":attempt.description}),
            );
        }
        let opened = runtime.block_on(until_closed(link, async {
            let work = async {
                let socket = route::dial(host, port, attempt.local, limit).await?;
                let route = route::detect(p, &socket);
                let incoming = link.tunnels.incoming.clone();
                let session =
                    ssh::Connection::open(socket, p, check.clone(), dimensions, incoming).await?;
                Ok((session, route))
            };
            Ok(tokio::time::timeout(limit, work)
                .await
                .unwrap_or_else(|_| Err("SSH connection timed out".into())))
        }))?;
        match opened {
            Ok((session, route)) => {
                let _ = link.ssh.set(session.session.clone());
                let _ = link.host_key.set(session.host_key.clone());
                if let Some(route) = route {
                    let _ = link.route.set(route);
                }
                return Ok(Transport::Ssh(Box::new(session)));
            }
            // Ask with no connection open, then connect again. The second attempt
            // verifies the saved key like any other known server.
            Err(ssh::OpenError::UnknownKey(key)) if !confirmed => {
                check.confirm(app, &key)?;
                confirmed = true;
            }
            Err(ssh::OpenError::UnknownKey(_)) => {
                return Err("The server sent a different key than the one just confirmed.".into());
            }
            Err(ssh::OpenError::Rejected(e)) => return Err(e),
            Err(ssh::OpenError::Failed(e)) => {
                let Some(next) = attempts.get(index + 1) else {
                    return Err(e);
                };
                let message = format!(
                    "{} failed; falling back to {}.",
                    attempt.description, next.label
                );
                sink(
                    "terminal:status",
                    json!({"status":"connecting","message":message}),
                );
                index += 1;
            }
        }
    }
}

fn remote_desktop(
    app: &AppHandle,
    p: &Value,
    (host, port): (&str, u16),
    limit: Duration,
    link: &Link,
) -> Result<Transport> {
    let runtime = tokio::runtime::Handle::current();
    let mut confirmed = false;
    loop {
        let trusted = crate::certificate(app, host, port);
        let opened = runtime.block_on(until_closed(link, async {
            let work = async {
                let socket = route::dial(host, port, None, limit).await?;
                route::watch(&socket)?;
                rdp::Session::open(socket, p, trusted.as_deref()).await
            };
            Ok(tokio::time::timeout(limit, work)
                .await
                .unwrap_or_else(|_| Err(TOO_SLOW.into())))
        }))?;
        match opened {
            Ok(session) => return Ok(Transport::Rdp(Box::new(session))),
            // Ask with no connection open, then connect again.
            Err(rdp::OpenError::UnknownCertificate(found)) if !confirmed => {
                rdp::confirm(app, host, port, &found)?;
                confirmed = true;
            }
            Err(rdp::OpenError::UnknownCertificate(_)) => {
                return Err(
                    "The server sent a different certificate than the one just confirmed.".into(),
                );
            }
            Err(rdp::OpenError::Failed(e)) => return Err(e),
        }
    }
}

const TOO_SLOW: &str = "The server did not answer in time.";
async fn in_time<T>(limit: Duration, work: impl Future<Output = Result<T>>) -> Result<T> {
    let done = tokio::time::timeout(limit, work).await;
    done.unwrap_or_else(|_| Err(TOO_SLOW.into()))
}

async fn until_closed<T>(link: &Link, work: impl Future<Output = Result<T>>) -> Result<T> {
    tokio::select! {
        result = work => result,
        () = link.cancelled() => Err("Connection cancelled".into()),
    }
}

fn home() -> Option<PathBuf> {
    #[cfg(debug_assertions)]
    if let Some(root) = std::env::var_os("SHELLX_NATIVE_FIXTURE_DIR") {
        return Some(root.into());
    }
    std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).map(PathBuf::from)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn cancel_before_start_releases_resources() {
        let stopped = Arc::new(AtomicBool::new(false));
        let proof = stopped.clone();
        let link = Link::new();
        link.close();
        link.cancelled().await;
        assert!(
            link.install(Box::new(move || proof.store(true, Ordering::Release)))
                .is_err()
        );
        assert!(stopped.load(Ordering::Acquire));
    }
    #[test]
    fn queued_input_is_bounded() {
        let link = Link::new();
        assert!(link.quiet_for(Duration::from_secs(30)));
        link.queue(MAX_QUEUED_INPUT).unwrap();
        assert!(!link.quiet_for(Duration::from_secs(30)));
        assert!(link.queue(1).is_err());
        link.sent(MAX_QUEUED_INPUT);
        link.queue(1).unwrap();
    }
    #[test]
    fn dimensions() {
        assert!(size(&json!({"cols":19,"rows":36})).is_err());
        assert!(size(&json!({"cols":120,"rows":201})).is_err());
        assert_eq!(size(&json!({"cols":120,"rows":36})).unwrap().rows, 36);
    }
}

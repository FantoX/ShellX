//! SSH tunnels. Connections to a port travel through the SSH connection of a tab, in
//! either direction, and end with it.
use super::{Link, ssh, x11::Display};
use crate::{Result, field};
use russh::{Channel, client::Msg};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    io,
    sync::{
        Arc, Mutex, MutexGuard, OnceLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::mpsc::{Receiver, Sender, channel},
    task::{AbortHandle, JoinSet},
    time::{sleep, timeout},
};

/// More than anybody sets up by hand for one server.
pub const LIMIT: usize = 50;
/// Connections that one tunnel carries at the same time.
const OPEN: usize = 256;
const PATIENCE: Duration = Duration::from_secs(20);

/// Checks one tunnel of a profile and drops unknown fields.
pub fn clean(tunnel: &Value) -> Result<Value> {
    let kind = tunnel["kind"].as_str().unwrap_or("");
    if !["local", "remote", "dynamic"].contains(&kind) {
        return Err("Unknown kind of tunnel".into());
    }
    let host = |key: &str| -> Result<String> {
        let host = field(tunnel, key).map_err(|_| "A tunnel needs a host name or address.")?;
        let host = host.trim();
        let odd = |c: char| c.is_whitespace() || c.is_control();
        if host.is_empty() || host.len() > 253 || host.contains(odd) {
            return Err("A tunnel needs a host name or address without spaces.".into());
        }
        Ok(host.into())
    };
    let port = |key: &str| {
        let port = tunnel[key].as_u64().filter(|p| (1..=65535).contains(p));
        port.ok_or("The ports of a tunnel must be between 1 and 65535.")
    };
    let id = field(tunnel, "id")?;
    if id.len() > 64 {
        return Err("Invalid id".into());
    }
    let mut clean = json!({"id":id,"kind":kind,"listenHost":host("listenHost")?,
        "listenPort":port("listenPort")?,"autoStart":tunnel["autoStart"] == true});
    if kind != "dynamic" {
        clean["targetHost"] = json!(host("targetHost")?);
        clean["targetPort"] = json!(port("targetPort")?);
    }
    Ok(clean)
}

/// Checks the tunnels of a profile.
pub fn clean_all(tunnels: &Value) -> Result<Value> {
    if tunnels.is_null() {
        return Ok(Value::Null);
    }
    let tunnels = tunnels.as_array().ok_or("Invalid tunnels")?;
    if tunnels.len() > LIMIT {
        return Err(format!("A session can have up to {LIMIT} tunnels.").into());
    }
    let clean = tunnels.iter().map(clean).collect::<Result<Vec<_>>>()?;
    let mut ids: Vec<_> = clean.iter().filter_map(|t| t["id"].as_str()).collect();
    ids.sort_unstable();
    ids.dedup();
    if ids.len() != clean.len() {
        return Err("Invalid tunnels".into());
    }
    Ok(json!(clean))
}

#[derive(Default)]
struct Traffic {
    open: AtomicUsize,
    total: AtomicUsize,
    sent: AtomicU64,
    received: AtomicU64,
    /// Why the last connection failed, until one works again.
    problem: Mutex<Option<String>>,
}
impl Traffic {
    fn problem(&self) -> MutexGuard<'_, Option<String>> {
        self.problem.lock().unwrap_or_else(|e| e.into_inner())
    }
    async fn count(&self, work: impl Future<Output = Result<()>>) {
        struct Open<'a>(&'a AtomicUsize);
        impl Drop for Open<'_> {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::AcqRel);
            }
        }
        self.total.fetch_add(1, Ordering::AcqRel);
        self.open.fetch_add(1, Ordering::AcqRel);
        let _open = Open(&self.open);
        if let Err(error) = work.await {
            *self.problem() = Some(error.to_string());
        }
    }
}

struct Running {
    tunnel: Value,
    traffic: Arc<Traffic>,
    /// The task that listens. It owns every connection of the tunnel.
    task: std::result::Result<AbortHandle, String>,
}
impl Drop for Running {
    fn drop(&mut self) {
        if let Ok(task) = &self.task {
            task.abort();
        }
    }
}

/// What the server may open without being asked each time.
#[derive(Default)]
pub struct Incoming {
    /// By the port that the server listens on.
    remote: Mutex<HashMap<u32, Sender<Channel<Msg>>>>,
    pub x11: OnceLock<Display>,
}
impl Incoming {
    fn remote(&self) -> MutexGuard<'_, HashMap<u32, Sender<Channel<Msg>>>> {
        self.remote.lock().unwrap_or_else(|e| e.into_inner())
    }
    pub fn expects(&self, port: u32) -> Option<Sender<Channel<Msg>>> {
        self.remote().get(&port).cloned()
    }
}

#[derive(Default)]
pub struct Tunnels {
    running: Mutex<Vec<Running>>,
    pub incoming: Arc<Incoming>,
}
impl Tunnels {
    fn running(&self) -> MutexGuard<'_, Vec<Running>> {
        self.running.lock().unwrap_or_else(|e| e.into_inner())
    }
    pub fn clear(&self) {
        self.running().clear();
        self.incoming.remote().clear();
    }
    /// What carries connections right now.
    pub fn ids(&self) -> Vec<String> {
        let running = self.running();
        let working = running.iter().filter(|entry| entry.task.is_ok());
        let ids = working.filter_map(|entry| entry.tunnel["id"].as_str().map(Into::into));
        ids.collect()
    }
    /// Everything that was started, also what failed.
    pub fn status(&self) -> Vec<Value> {
        let running = self.running();
        let status = |entry: &Running| {
            let mut status = entry.tunnel.clone();
            let traffic = &entry.traffic;
            status["status"] = json!(if entry.task.is_ok() {
                "running"
            } else {
                "error"
            });
            status["connections"] = json!(traffic.open.load(Ordering::Acquire));
            status["totalConnections"] = json!(traffic.total.load(Ordering::Acquire));
            status["sentBytes"] = json!(traffic.sent.load(Ordering::Acquire));
            status["receivedBytes"] = json!(traffic.received.load(Ordering::Acquire));
            let problem = entry.task.as_ref().err().cloned();
            status["message"] = json!(problem.or_else(|| traffic.problem().clone()));
            status
        };
        running.iter().map(status).collect()
    }
}

/// Starts a tunnel, or starts it again with new settings.
pub async fn start(link: &Link, tunnel: &Value) -> Result<()> {
    let tunnel = clean(tunnel)?;
    let session = link.ssh.get().ok_or("Tunnels need an SSH connection.")?;
    stop(link, field(&tunnel, "id")?).await?;
    if link.tunnels.running().len() >= LIMIT {
        return Err(format!("A session can have up to {LIMIT} tunnels.").into());
    }
    let traffic = Arc::new(Traffic::default());
    let opened = open(session, &link.tunnels.incoming, &tunnel, &traffic).await;
    let problem = opened.as_ref().err().map(ToString::to_string);
    let entry = Running {
        tunnel,
        traffic,
        task: opened.map_err(|e| e.to_string()),
    };
    let mut running = link.tunnels.running();
    if !link.active() {
        return Err("The SSH connection was closed.".into());
    }
    running.push(entry);
    problem.map_or(Ok(()), |problem| Err(problem.into()))
}

pub async fn stop(link: &Link, id: &str) -> Result<()> {
    let stopped = {
        let mut running = link.tunnels.running();
        let at = running.iter().position(|entry| entry.tunnel["id"] == id);
        at.map(|at| running.remove(at))
    };
    let Some(entry) = stopped.filter(|entry| entry.task.is_ok()) else {
        return Ok(());
    };
    if entry.tunnel["kind"] == "remote" {
        let (host, port) = place(&entry.tunnel, "listen")?;
        link.tunnels.incoming.remote().remove(&port.into());
        if let Some(session) = link.ssh.get() {
            // A server that keeps listening gets its connections refused from now on.
            let _ = timeout(PATIENCE, session.cancel_tcpip_forward(host, port.into())).await;
        }
    }
    Ok(())
}

/// Starts the tunnels that belong to the session, except those that another tab of it
/// has open. Returns what went wrong.
pub async fn start_saved(link: Arc<Link>, profile: Value, elsewhere: Vec<String>) -> Vec<String> {
    let mut starting = JoinSet::new();
    let tunnels = profile["tunnels"].as_array().cloned().unwrap_or_default();
    for (at, tunnel) in tunnels.into_iter().enumerate() {
        let id = tunnel["id"].as_str().unwrap_or("");
        if tunnel["autoStart"] == true && !elsewhere.iter().any(|other| other == id) {
            let link = link.clone();
            starting.spawn(async move {
                let error = start(&link, &tunnel).await.err()?;
                Some((at, format!("Tunnel {}: {error}", tunnel["listenPort"])))
            });
        }
    }
    let mut problems = tokio::select! {
        problems = starting.join_all() => problems.into_iter().flatten().collect(),
        () = link.cancelled() => vec![],
    };
    problems.sort_unstable();
    problems.into_iter().map(|(_, problem)| problem).collect()
}

/// The tunnels of a session, also those that another tab of it carries.
pub fn status(own: &Link, others: &[Arc<Link>]) -> Value {
    let mut all = own.tunnels.status();
    for tunnel in others.iter().flat_map(|link| link.tunnels.status()) {
        match all.iter_mut().find(|known| known["id"] == tunnel["id"]) {
            Some(known) if known["status"] != "running" => *known = tunnel,
            Some(_) => (),
            None => all.push(tunnel),
        }
    }
    json!(all)
}

fn place(tunnel: &Value, side: &str) -> Result<(String, u16)> {
    let port = tunnel[format!("{side}Port")]
        .as_u64()
        .ok_or("Missing port")?;
    let host = field(tunnel, &format!("{side}Host"))?;
    Ok((host.into(), u16::try_from(port)?))
}

async fn open(
    session: &Arc<ssh::Handle>,
    incoming: &Incoming,
    tunnel: &Value,
    traffic: &Arc<Traffic>,
) -> Result<AbortHandle> {
    let (host, port) = place(tunnel, "listen")?;
    let target = (tunnel["kind"] != "dynamic")
        .then(|| place(tunnel, "target"))
        .transpose()?;
    if let Some(target) = target.clone().filter(|_| tunnel["kind"] == "remote") {
        let (tx, rx) = channel(OPEN);
        {
            // Registered first, because a connection can arrive before the answer.
            let mut remote = incoming.remote();
            if remote.contains_key(&port.into()) {
                return Err(
                    format!("Another tunnel already uses port {port} of the server.").into(),
                );
            }
            remote.insert(port.into(), tx);
        }
        let asked = timeout(PATIENCE, session.tcpip_forward(host, port.into())).await;
        if !matches!(asked, Ok(Ok(_))) {
            incoming.remote().remove(&port.into());
            return Err(format!(
                "The server does not listen on port {port}. The port may be in use, or the server \
                 does not allow tunnels."
            )
            .into());
        }
        return Ok(tokio::spawn(deliver(rx, target, traffic.clone())).abort_handle());
    }
    let listener = TcpListener::bind((host.as_str(), port))
        .await
        .map_err(|e| match e.kind() {
            io::ErrorKind::AddrInUse => format!("Port {port} is already in use on this computer."),
            io::ErrorKind::PermissionDenied => {
                format!("This computer does not allow ShellX to use port {port}.")
            }
            _ => format!("Cannot listen on {host}:{port}: {e}"),
        })?;
    Ok(tokio::spawn(listen(listener, session.clone(), target, traffic.clone())).abort_handle())
}

/// Carries connections of this computer to the server. Without a target, each
/// connection names its own (SOCKS).
async fn listen(
    listener: TcpListener,
    session: Arc<ssh::Handle>,
    target: Option<(String, u16)>,
    traffic: Arc<Traffic>,
) {
    let mut open = JoinSet::new();
    loop {
        tokio::select! {
            Some(_) = open.join_next() => (),
            accepted = listener.accept(), if open.len() < OPEN => {
                let Ok((socket, peer)) = accepted else {
                    // For example too many open files. Trying again at once would spin.
                    sleep(Duration::from_millis(200)).await;
                    continue;
                };
                let (session, target, traffic) = (session.clone(), target.clone(), traffic.clone());
                open.spawn(async move {
                    traffic.count(forward(socket, peer, &session, target, &traffic)).await;
                });
            }
        }
    }
}

async fn forward(
    mut socket: TcpStream,
    peer: std::net::SocketAddr,
    session: &ssh::Handle,
    target: Option<(String, u16)>,
    traffic: &Traffic,
) -> Result<()> {
    let _ = socket.set_nodelay(true);
    let (target, socks) = match target {
        Some(target) => (target, None),
        None => {
            let asked = timeout(PATIENCE, socks::read(&mut socket)).await;
            let (target, version) =
                asked.map_err(|_| "The program did not finish its request.")??;
            (target, Some(version))
        }
    };
    let (host, port) = target;
    let opening = session.channel_open_direct_tcpip(
        host.clone(),
        port.into(),
        peer.ip().to_string(),
        peer.port().into(),
    );
    let opened = timeout(PATIENCE, opening).await;
    if let Some(version) = socks {
        socks::answer(&mut socket, version, matches!(opened, Ok(Ok(_)))).await?;
    }
    let Ok(Ok(channel)) = opened else {
        return Err(format!("The server could not connect to {host}:{port}.").into());
    };
    traffic.problem().take();
    pipe(
        socket,
        channel.into_stream(),
        &traffic.sent,
        &traffic.received,
    )
    .await;
    Ok(())
}

/// Carries connections of the server to this computer or its network.
async fn deliver(mut rx: Receiver<Channel<Msg>>, target: (String, u16), traffic: Arc<Traffic>) {
    let mut open = JoinSet::new();
    loop {
        tokio::select! {
            Some(_) = open.join_next() => (),
            channel = rx.recv(), if open.len() < OPEN => {
                let Some(channel) = channel else { return };
                let (target, traffic) = (target.clone(), traffic.clone());
                open.spawn(async move {
                    traffic.count(async {
                        let (host, port) = &target;
                        let connected = timeout(PATIENCE, TcpStream::connect((host.as_str(), *port))).await;
                        let Ok(Ok(socket)) = connected else {
                            return Err(format!("This computer could not connect to {host}:{port}.").into());
                        };
                        let _ = socket.set_nodelay(true);
                        traffic.problem().take();
                        pipe(channel.into_stream(), socket, &traffic.received, &traffic.sent).await;
                        Ok(())
                    }).await;
                });
            }
        }
    }
}

/// Copies both ways until both sides are done. One side may finish early, as a web
/// client does that only waits for the answer.
pub async fn pipe<A, B>(a: A, b: B, there: &AtomicU64, back: &AtomicU64)
where
    A: AsyncRead + AsyncWrite,
    B: AsyncRead + AsyncWrite,
{
    let (a_read, a_write) = tokio::io::split(a);
    let (b_read, b_write) = tokio::io::split(b);
    // A broken connection ends both directions.
    let _ = tokio::try_join!(copy(a_read, b_write, there), copy(b_read, a_write, back));
}
async fn copy(
    mut from: impl AsyncRead + Unpin,
    mut to: impl AsyncWrite + Unpin,
    count: &AtomicU64,
) -> io::Result<()> {
    let mut buffer = vec![0; 32 * 1024];
    loop {
        let read = from.read(&mut buffer).await?;
        if read == 0 {
            return to.shutdown().await;
        }
        to.write_all(&buffer[..read]).await?;
        to.flush().await?;
        count.fetch_add(read as u64, Ordering::AcqRel);
    }
}

/// The proxy protocol that browsers and other programs speak: SOCKS 4, 4a and 5.
mod socks {
    use super::*;

    #[derive(Clone, Copy, PartialEq, Debug)]
    pub enum Version {
        Four,
        Five,
    }
    const NOT_SOCKS: &str = "The program did not ask for a SOCKS connection.";

    async fn text(socket: &mut (impl AsyncRead + Unpin)) -> Result<String> {
        let mut bytes = vec![];
        loop {
            match socket.read_u8().await? {
                0 => return Ok(String::from_utf8(bytes)?),
                _ if bytes.len() >= 255 => return Err(NOT_SOCKS.into()),
                byte => bytes.push(byte),
            }
        }
    }

    pub async fn read<S>(socket: &mut S) -> Result<((String, u16), Version)>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        match socket.read_u8().await? {
            4 => {
                let command = socket.read_u8().await?;
                let port = socket.read_u16().await?;
                let address = socket.read_u32().await?;
                text(socket).await?;
                // 0.0.0.x announces a name instead of an address.
                let host = if (1..=255).contains(&address) {
                    text(socket).await?
                } else {
                    std::net::Ipv4Addr::from(address).to_string()
                };
                if command != 1 || host.is_empty() {
                    answer(socket, Version::Four, false).await?;
                    return Err("Only outgoing connections can use this tunnel.".into());
                }
                Ok(((host, port), Version::Four))
            }
            5 => {
                let mut methods = vec![0; socket.read_u8().await?.into()];
                socket.read_exact(&mut methods).await?;
                if !methods.contains(&0) {
                    socket.write_all(&[5, 0xff]).await?;
                    return Err("The program asked for a SOCKS password.".into());
                }
                socket.write_all(&[5, 0]).await?;
                let mut head = [0; 4];
                socket.read_exact(&mut head).await?;
                let host = match head[3] {
                    1 => std::net::Ipv4Addr::from(socket.read_u32().await?).to_string(),
                    4 => std::net::Ipv6Addr::from(socket.read_u128().await?).to_string(),
                    3 => {
                        let mut name = vec![0; socket.read_u8().await?.into()];
                        socket.read_exact(&mut name).await?;
                        String::from_utf8(name)?
                    }
                    _ => return Err(NOT_SOCKS.into()),
                };
                let port = socket.read_u16().await?;
                if head[..2] != [5, 1] || host.is_empty() {
                    socket.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
                    return Err("Only outgoing connections can use this tunnel.".into());
                }
                Ok(((host, port), Version::Five))
            }
            _ => Err(NOT_SOCKS.into()),
        }
    }

    pub async fn answer(
        socket: &mut (impl AsyncWrite + Unpin),
        version: Version,
        connected: bool,
    ) -> io::Result<()> {
        match (version, connected) {
            (Version::Four, true) => socket.write_all(&[0, 90, 0, 0, 0, 0, 0, 0]).await,
            (Version::Four, false) => socket.write_all(&[0, 91, 0, 0, 0, 0, 0, 0]).await,
            (Version::Five, true) => socket.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await,
            (Version::Five, false) => socket.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tunnel(kind: &str) -> Value {
        json!({"id":"t","kind":kind,"listenHost":" 127.0.0.1 ","listenPort":8080,
            "targetHost":"db","targetPort":5432,"autoStart":true,"other":1})
    }

    #[test]
    fn tunnels_are_checked() {
        let local = clean(&tunnel("local")).unwrap();
        assert!(local["listenHost"] == "127.0.0.1" && local["other"].is_null());
        assert!(clean(&tunnel("dynamic")).unwrap()["targetHost"].is_null());
        for (key, value) in [
            ("kind", json!("udp")),
            ("listenPort", json!(0)),
            ("targetPort", json!(65536)),
            ("targetPort", Value::Null),
            ("targetHost", json!("a b")),
            ("targetHost", json!("")),
            ("listenHost", json!("a\n")),
            ("id", json!("x".repeat(65))),
        ] {
            let mut bad = tunnel("remote");
            bad[key] = value.clone();
            // A line break at the end is only cut off.
            assert_eq!(clean(&bad).is_ok(), value == "a\n", "{key} {value}");
        }
        assert!(clean_all(&Value::Null).unwrap().is_null());
        assert!(clean_all(&json!([tunnel("local"), tunnel("remote")])).is_err());
        assert!(clean_all(&json!(vec![tunnel("local"); LIMIT + 1])).is_err());
        assert!(clean_all(&json!({})).is_err());
    }

    async fn ask(bytes: &[u8]) -> (Result<((String, u16), socks::Version)>, Vec<u8>) {
        let (mut client, mut server) = tokio::io::duplex(1024);
        client.write_all(bytes).await.unwrap();
        client.shutdown().await.unwrap();
        let read = socks::read(&mut server).await;
        drop(server);
        let mut answer = vec![];
        client.read_to_end(&mut answer).await.unwrap();
        (read, answer)
    }

    #[tokio::test]
    async fn programs_name_their_target() {
        let five = |rest: &[u8]| [&[5, 2, 2, 0, 5, 1, 0], rest].concat();
        for (bytes, host, port) in [
            (five(&[1, 10, 0, 0, 1, 0, 80]), "10.0.0.1", 80),
            (five(b"\x03\x02db\x15\x38"), "db", 5432),
            (
                five(&[4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 22]),
                "::1",
                22,
            ),
            (
                b"\x04\x01\x00\x50\x0a\x00\x00\x01me\0".to_vec(),
                "10.0.0.1",
                80,
            ),
            (b"\x04\x01\x00\x50\x00\x00\x00\x01\0db\0".to_vec(), "db", 80),
        ] {
            let (target, answer) = ask(&bytes).await;
            assert_eq!(target.unwrap().0, (host.to_owned(), port));
            assert!(answer.is_empty() || answer == [5, 0]);
        }
        // A web request, a listening request, a password, and half a request.
        assert!(ask(b"GET / HTTP/1.1\r\n\r\n").await.0.is_err());
        let (refused, answer) = ask(&[5, 1, 0, 5, 2, 0, 1, 10, 0, 0, 1, 0, 80]).await;
        assert!(refused.is_err() && answer[..4] == [5, 0, 5, 7]);
        assert_eq!(ask(&[5, 1, 2]).await.1, [5, 0xff]);
        assert!(ask(&[5, 1, 0, 5, 1]).await.0.is_err());
    }

    #[tokio::test]
    async fn one_side_can_finish_first() {
        let (mut client, near) = tokio::io::duplex(16);
        let (far, mut server) = tokio::io::duplex(16);
        let (there, back) = (AtomicU64::new(0), AtomicU64::new(0));
        tokio::join!(pipe(near, far, &there, &back), async {
            client.write_all(b"question").await.unwrap();
            client.shutdown().await.unwrap();
            let mut question = String::new();
            server.read_to_string(&mut question).await.unwrap();
            assert_eq!(question, "question");
            server
                .write_all(b"a longer answer than fits")
                .await
                .unwrap();
            drop(server);
            let mut answer = String::new();
            client.read_to_string(&mut answer).await.unwrap();
            assert_eq!(answer, "a longer answer than fits");
        });
        assert!(there.into_inner() == 8 && back.into_inner() == 25);
    }
}

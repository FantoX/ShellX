//! X11 forwarding. Windows of programs on the server open on this computer, drawn by
//! the X server of this computer: VcXsrv, Xming or X410 on Windows, XQuartz on a Mac.
use super::tunnel::pipe;
use crate::Result;
use russh::{Channel, client::Msg};
use std::{path::PathBuf, sync::atomic::AtomicU64, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    time::{Instant, sleep, timeout},
};

const COOKIE: &str = "MIT-MAGIC-COOKIE-1";
const PATIENCE: Duration = Duration::from_secs(5);

trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

#[derive(Clone, Debug, PartialEq)]
enum Address {
    Tcp(String, u16),
    #[cfg(unix)]
    Socket(PathBuf),
}

#[derive(Clone)]
pub struct Display {
    address: Address,
    number: u16,
    pub screen: u32,
    /// The server only learns this one. A program that does not send it is refused.
    guest: [u8; 16],
}

impl Display {
    /// The display that programs of this computer use.
    pub fn new() -> Option<Self> {
        let name = std::env::var("DISPLAY").unwrap_or_default();
        Self::parse(if name.is_empty() && cfg!(windows) {
            "127.0.0.1:0"
        } else {
            &name
        })
    }
    fn parse(name: &str) -> Option<Self> {
        let (host, rest) = name.trim().rsplit_once(':')?;
        let (number, screen) = rest.split_once('.').unwrap_or((rest, "0"));
        let number: u16 = number.parse().ok()?;
        let port = number.checked_add(6000)?;
        let tcp = |host: &str| Some(Address::Tcp(host.into(), port));
        #[cfg(unix)]
        let address = if host.starts_with('/') {
            // XQuartz names its socket, with the display number at the end.
            Address::Socket(name.trim().into())
        } else if host.is_empty() || host == "unix" {
            Address::Socket(format!("/tmp/.X11-unix/X{number}").into())
        } else {
            tcp(host)?
        };
        #[cfg(not(unix))]
        let address = tcp(if host.is_empty() { "127.0.0.1" } else { host })?;
        Some(Self {
            address,
            number,
            screen: screen.parse().ok()?,
            guest: *uuid::Uuid::new_v4().as_bytes(),
        })
    }
    async fn connect(&self) -> std::io::Result<Box<dyn Stream>> {
        Ok(match &self.address {
            Address::Tcp(host, port) => {
                let socket = TcpStream::connect((host.as_str(), *port)).await?;
                socket.set_nodelay(true)?;
                Box::new(socket)
            }
            #[cfg(unix)]
            Address::Socket(path) => Box::new(tokio::net::UnixStream::connect(path).await?),
        })
    }
    async fn answers(&self) -> bool {
        let connected = timeout(Duration::from_secs(1), self.connect()).await;
        matches!(connected, Ok(Ok(_)))
    }
    /// Makes sure that an X server runs. Starts an installed one on Windows.
    pub async fn ready(&self) -> bool {
        if self.answers().await {
            return true;
        }
        if !self.launch() {
            return false;
        }
        let end = Instant::now() + PATIENCE;
        while Instant::now() < end {
            sleep(Duration::from_millis(200)).await;
            if self.answers().await {
                return true;
            }
        }
        false
    }
    #[cfg(windows)]
    fn launch(&self) -> bool {
        // A test must not start a program of the user.
        if crate::prompt::fixture().is_some() || std::env::var_os("DISPLAY").is_some() {
            return false;
        }
        let found = ["ProgramFiles", "ProgramFiles(x86)"]
            .iter()
            .filter_map(std::env::var_os)
            .flat_map(|dir| {
                let at = |program: &str| PathBuf::from(&dir).join(program);
                [at(r"VcXsrv\vcxsrv.exe"), at(r"Xming\Xming.exe")]
            })
            .find(|program| program.is_file());
        // Without "-ac", only programs of this computer may use it.
        found.is_some_and(|program| {
            std::process::Command::new(program)
                .args([":0", "-multiwindow", "-clipboard"])
                .spawn()
                .is_ok()
        })
    }
    #[cfg(not(windows))]
    fn launch(&self) -> bool {
        false
    }
    pub fn protocol(&self) -> &'static str {
        COOKIE
    }
    pub fn cookie(&self) -> String {
        self.guest
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }
    /// Carries one program of the server to the X server.
    pub async fn serve(self, channel: Channel<Msg>) {
        let _: Result<()> = async {
            let mut program = channel.into_stream();
            let start = timeout(PATIENCE, self.admit(&mut program)).await??;
            let mut server = timeout(PATIENCE, self.connect()).await??;
            server.write_all(&start).await?;
            let unused = AtomicU64::new(0);
            pipe(program, server, &unused, &unused).await;
            Ok(())
        }
        .await;
    }
    /// Reads how the program introduces itself, and replaces the cookie of the server
    /// with the one of this computer.
    async fn admit(&self, program: &mut (impl AsyncRead + Unpin)) -> Result<Vec<u8>> {
        let mut head = [0; 12];
        program.read_exact(&mut head).await?;
        let little = match head[0] {
            b'l' => true,
            b'B' => false,
            _ => return Err("This is not an X11 program".into()),
        };
        let number = |at: usize| {
            let bytes = [head[at], head[at + 1]];
            usize::from(if little {
                u16::from_le_bytes(bytes)
            } else {
                u16::from_be_bytes(bytes)
            })
        };
        let (name, cookie) = (number(6), number(8));
        if name > 256 || cookie > 256 {
            return Err("This is not an X11 program".into());
        }
        let mut rest = vec![0; padded(name) + padded(cookie)];
        program.read_exact(&mut rest).await?;
        let at = padded(name);
        if rest[..name] != *COOKIE.as_bytes() || rest[at..at + cookie] != self.guest {
            return Err("The program does not know the X11 cookie".into());
        }
        let own = own_cookie(self).unwrap_or_default();
        let name = if own.is_empty() { "" } else { COOKIE };
        let mut start = head[..6].to_vec();
        for length in [name.len(), own.len()] {
            let length = u16::try_from(length)?;
            start.extend(if little {
                length.to_le_bytes()
            } else {
                length.to_be_bytes()
            });
        }
        start.extend(&head[10..]);
        for part in [name.as_bytes(), &own] {
            start.extend(part);
            start.resize(start.len().next_multiple_of(4), 0);
        }
        Ok(start)
    }
}

const fn padded(length: usize) -> usize {
    length.next_multiple_of(4)
}

/// What the terminal says if the windows cannot open.
pub fn missing() -> &'static str {
    if cfg!(windows) {
        "X11 forwarding is on, but no X server runs on this computer. Install VcXsrv, and ShellX \
         starts it by itself for the next connection."
    } else if cfg!(target_os = "macos") {
        "X11 forwarding is on, but no X server runs on this computer. Install XQuartz, sign in to \
         your Mac again, then reconnect."
    } else {
        "X11 forwarding is on, but no X server runs on this computer (DISPLAY is not set)."
    }
}

fn own_cookie(display: &Display) -> Option<Vec<u8>> {
    let file = std::env::var_os("XAUTHORITY")
        .map(PathBuf::from)
        .or_else(|| Some(super::home()?.join(".Xauthority")))?;
    let host = match &display.address {
        Address::Tcp(host, _) => Some(host.as_str()),
        #[cfg(unix)]
        Address::Socket(_) => None,
    };
    find_cookie(&std::fs::read(file).ok()?, display.number, host)
}
/// Whether an entry is for the X server at `host`, or for the one of this computer.
/// Another server must never see the cookie.
fn belongs(family: u16, address: &[u8], host: Option<&str>) -> bool {
    const INTERNET: u16 = 0;
    const INTERNET_6: u16 = 6;
    const LOCAL: u16 = 256;
    const WILD: u16 = 65535;
    let here = host.is_none_or(|host| {
        let ip = host.parse::<std::net::IpAddr>();
        host.eq_ignore_ascii_case("localhost") || ip.is_ok_and(|ip| ip.is_loopback())
    });
    let named = host.is_some_and(|host| address.eq_ignore_ascii_case(host.as_bytes()));
    match family {
        WILD => true,
        // Programs write the name of this computer here.
        LOCAL => here || named,
        INTERNET | INTERNET_6 => {
            let ip = match address.len() {
                4 => address.first_chunk::<4>().map(|ip| (*ip).into()),
                _ => address.first_chunk::<16>().map(|ip| (*ip).into()),
            };
            let ip: Option<std::net::IpAddr> = ip;
            let wanted = host.and_then(|host| host.parse().ok());
            ip.is_some_and(|ip| wanted == Some(ip) || (here && ip.is_loopback()))
        }
        _ => named,
    }
}
/// The file holds entries of a family and four texts: address, display, name, cookie.
fn find_cookie(mut bytes: &[u8], display: u16, host: Option<&str>) -> Option<Vec<u8>> {
    fn text<'a>(bytes: &mut &'a [u8]) -> Option<&'a [u8]> {
        let (length, rest) = bytes.split_first_chunk::<2>()?;
        let (text, rest) = rest.split_at_checked(u16::from_be_bytes(*length).into())?;
        *bytes = rest;
        Some(text)
    }
    let display = display.to_string();
    loop {
        let (family, rest) = bytes.split_first_chunk::<2>()?;
        bytes = rest;
        let address = text(&mut bytes)?;
        let number = text(&mut bytes)?;
        let name = text(&mut bytes)?;
        let cookie = text(&mut bytes)?;
        if (number.is_empty() || number == display.as_bytes())
            && name == COOKIE.as_bytes()
            && belongs(u16::from_be_bytes(*family), address, host)
        {
            return Some(cookie.into());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_names() {
        let tcp = |host: &str, port| Address::Tcp(host.into(), port);
        let at = |name: &str| Display::parse(name).map(|d| (d.address, d.screen));
        assert_eq!(at("localhost:10.1"), Some((tcp("localhost", 6010), 1)));
        #[cfg(windows)]
        assert_eq!(at(":0"), Some((tcp("127.0.0.1", 6000), 0)));
        #[cfg(unix)]
        {
            let socket = |path: &str| Address::Socket(path.into());
            assert_eq!(at(":1"), Some((socket("/tmp/.X11-unix/X1"), 0)));
            let quartz = "/private/tmp/launch/org.xquartz:0";
            assert_eq!(at(quartz), Some((socket(quartz), 0)));
        }
        for bad in ["", "host", ":x", ":60000"] {
            assert_eq!(at(bad), None, "{bad}");
        }
    }

    #[test]
    fn cookies_belong_to_a_display() {
        let entry = |family: u16, address: &[u8], number: &str, name: &str, cookie: u8| {
            let text = |text: &[u8]| [&(text.len() as u16).to_be_bytes(), text].concat();
            let texts = [address, number.as_bytes(), name.as_bytes(), &[cookie; 16]];
            [family.to_be_bytes().into(), texts.map(text).concat()].concat()
        };
        let file = [
            entry(256, b"this-pc", "1", COOKIE, 1),
            entry(0, &[10, 0, 0, 7], "0", COOKIE, 2),
            entry(256, b"this-pc", "0", "XDM-AUTHORIZATION-1", 3),
            entry(256, b"this-pc", "0", COOKIE, 4),
            entry(65535, b"", "5", COOKIE, 5),
        ]
        .concat();
        let find = |number, host| find_cookie(&file, number, host).map(|cookie| cookie[0]);
        for here in [None, Some("localhost"), Some("127.0.0.1"), Some("This-PC")] {
            assert_eq!((find(0, here), find(1, here)), (Some(4), Some(1)));
        }
        assert_eq!(find(0, Some("10.0.0.7")), Some(2));
        // Nobody else learns a cookie of this computer.
        assert_eq!(find(0, Some("10.0.0.8")), None);
        assert_eq!(find(1, Some("10.0.0.7")), None);
        assert_eq!(find(5, Some("10.0.0.8")), Some(5));
        assert_eq!(find(2, None), None);
        assert_eq!(find_cookie(&file[..30], 0, None), None);
    }

    #[tokio::test]
    async fn only_the_guest_cookie_is_admitted() {
        let display = Display::parse("nowhere:77").unwrap();
        let hello = |order: u8, cookie: &[u8]| {
            let length = |n: u16| {
                if order == b'l' {
                    n.to_le_bytes()
                } else {
                    n.to_be_bytes()
                }
            };
            let mut bytes = vec![order, 0];
            for n in [11, 0, 18, cookie.len() as u16, 0] {
                bytes.extend(length(n));
            }
            bytes.extend(COOKIE.as_bytes());
            bytes.extend([0, 0]);
            bytes.extend(cookie);
            bytes
        };
        for order in *b"lB" {
            let sent = hello(order, &display.guest);
            let admitted = display.admit(&mut sent.as_slice()).await.unwrap();
            assert_eq!(admitted[..6], sent[..6]);
            assert!(admitted.len().is_multiple_of(4) && !sent.ends_with(&[0; 16]));
            assert!(!admitted.windows(16).any(|part| part == display.guest));
        }
        assert!(
            display
                .admit(&mut hello(b'l', &[7; 16]).as_slice())
                .await
                .is_err()
        );
        assert!(
            display
                .admit(&mut hello(b'l', &[]).as_slice())
                .await
                .is_err()
        );
        assert!(
            display
                .admit(&mut b"GET / HTTP/1.1\r\n".as_slice())
                .await
                .is_err()
        );
    }
}

//! Terminals on a serial port: consoles of switches, routers, servers and boards.
use super::{Link, Request};
use crate::{Result, field};
use serde_json::{Value, json};
use serial2::{CharSize, FlowControl, Parity, SerialPort, StopBits};
use std::{io, sync::Arc, time::Duration};
use tokio::sync::mpsc::{Receiver, Sender, channel};

/// How soon a waiting read or write notices that the tab was closed.
const TICK: Duration = Duration::from_millis(100);

/// The ports of this computer.
pub fn ports() -> Value {
    let mut ports: Vec<_> = SerialPort::available_ports()
        .unwrap_or_default()
        .iter()
        .map(|port| port.to_string_lossy().into_owned())
        .filter(|port| is_port(port))
        .collect();
    // COM10 comes after COM9.
    ports.sort_by_key(|port| (port.len(), port.clone()));
    ports.dedup();
    json!(ports)
}

/// Opening something else, such as a disk, must not be possible.
fn is_port(name: &str) -> bool {
    if cfg!(windows) {
        let number = name
            .get(..3)
            .filter(|start| start.eq_ignore_ascii_case("com"))
            .and_then(|_| name.get(3..));
        number.is_some_and(|n| (1..=3).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_digit()))
    } else {
        name.strip_prefix("/dev/").is_some_and(|rest| {
            !rest.is_empty() && !rest.contains("..") && !rest.contains(char::is_control)
        })
    }
}

pub fn check_port(name: &str) -> Result<()> {
    if is_port(name) {
        return Ok(());
    }
    let example = if cfg!(windows) {
        "COM3"
    } else {
        "/dev/ttyUSB0"
    };
    Err(format!("{name} is not a serial port. The name of one looks like {example}.").into())
}

/// Checks the line settings of a profile. What is missing gets the usual value.
pub fn clean(settings: &Value) -> Result<Value> {
    let invalid = "Invalid serial port settings";
    let number = |key: &str, usual: u64| match &settings[key] {
        Value::Null => Some(usual),
        value => value.as_u64(),
    };
    let one_of = |key: &str, allowed: &[&'static str]| match &settings[key] {
        Value::Null => Ok(allowed[0]),
        value => allowed
            .iter()
            .find(|name| value == **name)
            .copied()
            .ok_or(invalid),
    };
    let baud = number("baudRate", 9600).filter(|n| (50..=4_000_000).contains(n));
    let data = number("dataBits", 8).filter(|n| (5..=8).contains(n));
    let stop = number("stopBits", 1).filter(|n| (1..=2).contains(n));
    Ok(
        json!({"baudRate":baud.ok_or(invalid)?,"dataBits":data.ok_or(invalid)?,
        "stopBits":stop.ok_or(invalid)?,"parity":one_of("parity", &["none", "even", "odd"])?,
        "flowControl":one_of("flowControl", &["none", "rtscts", "xonxoff"])?}),
    )
}

pub fn open(p: &Value) -> Result<SerialPort> {
    let name = field(p, "host")?;
    check_port(name)?;
    let wanted = clean(&p["serial"])?;
    let configure = |mut settings: serial2::Settings| {
        settings.set_raw();
        settings.set_baud_rate(wanted["baudRate"].as_u64().unwrap_or(9600) as u32)?;
        settings.set_char_size(match wanted["dataBits"].as_u64() {
            Some(5) => CharSize::Bits5,
            Some(6) => CharSize::Bits6,
            Some(7) => CharSize::Bits7,
            _ => CharSize::Bits8,
        });
        settings.set_stop_bits(if wanted["stopBits"] == 2 {
            StopBits::Two
        } else {
            StopBits::One
        });
        settings.set_parity(match wanted["parity"].as_str() {
            Some("even") => Parity::Even,
            Some("odd") => Parity::Odd,
            _ => Parity::None,
        });
        settings.set_flow_control(match wanted["flowControl"].as_str() {
            Some("rtscts") => FlowControl::RtsCts,
            Some("xonxoff") => FlowControl::XonXoff,
            _ => FlowControl::None,
        });
        Ok(settings)
    };
    // After a reconnect, the old terminal may need a moment to let go of the port.
    let mut tries = 10;
    let mut port = loop {
        match SerialPort::open(name, configure) {
            Ok(port) => break port,
            Err(e) if tries > 0 && busy(&e) => {
                tries -= 1;
                std::thread::sleep(TICK);
            }
            Err(e) => return Err(explain(name, &e).into()),
        }
    };
    port.set_read_timeout(TICK)?;
    port.set_write_timeout(TICK)?;
    // Many devices stay silent until the other side reports that it is there.
    let _ = port.set_dtr(true);
    if wanted["flowControl"] != "rtscts" {
        let _ = port.set_rts(true);
    }
    Ok(port)
}
fn busy(error: &io::Error) -> bool {
    use io::ErrorKind::{PermissionDenied, ResourceBusy};
    matches!(error.kind(), PermissionDenied | ResourceBusy)
}
fn explain(name: &str, error: &io::Error) -> String {
    match error.kind() {
        io::ErrorKind::NotFound => format!("{name} is not there. Is the device plugged in?"),
        _ if busy(error) && cfg!(windows) => {
            format!("Another program is using {name}. Close it and try again.")
        }
        _ if busy(error) => format!(
            "ShellX may not use {name}. Another program is using it, or your user is not in the \
             group that may use serial ports (often \"dialout\")."
        ),
        _ => format!("Cannot open {name}: {error}"),
    }
}

/// A port whose reads and writes give up after a moment.
pub trait Wire: Send + Sync + 'static {
    fn read(&self, bytes: &mut [u8]) -> io::Result<usize>;
    fn write(&self, bytes: &[u8]) -> io::Result<usize>;
}
impl Wire for SerialPort {
    fn read(&self, bytes: &mut [u8]) -> io::Result<usize> {
        SerialPort::read(self, bytes)
    }
    fn write(&self, bytes: &[u8]) -> io::Result<usize> {
        SerialPort::write(self, bytes)
    }
}
fn waiting(error: &io::Error) -> bool {
    use io::ErrorKind::{Interrupted, TimedOut, WouldBlock};
    matches!(error.kind(), TimedOut | Interrupted | WouldBlock)
}

const UNPLUGGED: &str = "The device was unplugged.";
/// What a system reports for a port that is not there any more is hard to understand.
fn told(error: io::Error) -> io::Error {
    let gone: &[i32] = if cfg!(windows) {
        // Access denied, bad command, not functioning, no such device, not connected.
        &[5, 22, 31, 433, 1167]
    } else {
        // Input/output error, no such address, no such device.
        &[5, 6, 19]
    };
    match error.raw_os_error() {
        Some(code) if gone.contains(&code) => io::Error::other(UNPLUGGED),
        _ => error,
    }
}

type Received = io::Result<Vec<u8>>;
fn read_on(wire: &impl Wire, tx: &Sender<Received>) {
    let mut bytes = vec![0; 4096];
    while !tx.is_closed() {
        let received = match wire.read(&mut bytes) {
            Ok(0) => Err(io::Error::other(UNPLUGGED)),
            Ok(n) => Ok(bytes[..n].to_vec()),
            Err(e) if waiting(&e) => continue,
            Err(e) => Err(e),
        };
        let ended = received.is_err();
        if tx.blocking_send(received).is_err() || ended {
            return;
        }
    }
}
fn write_on(
    wire: &impl Wire,
    input: &std::sync::mpsc::Receiver<String>,
    tx: &Sender<Received>,
    link: &Link,
) {
    while let Ok(text) = input.recv() {
        let mut bytes = text.as_bytes();
        while !bytes.is_empty() && !tx.is_closed() {
            match wire.write(bytes) {
                Ok(n) => bytes = &bytes[n..],
                Err(e) if waiting(&e) => (),
                Err(e) => {
                    let _ = tx.blocking_send(Err(e));
                    return;
                }
            }
        }
        link.sent(text.len());
    }
}

pub async fn run(wire: impl Wire, mut rx: Receiver<Request>, link: &Arc<Link>) -> Result<()> {
    let wire = Arc::new(wire);
    // A full queue stops the reader, and flow control then stops the device.
    let (tx, mut received) = channel(16);
    let (input, typed) = std::sync::mpsc::channel();
    let (reader, reader_tx) = (wire.clone(), tx.clone());
    std::thread::spawn(move || read_on(&*reader, &reader_tx));
    let writer_link = link.clone();
    std::thread::spawn(move || write_on(&*wire, &typed, &tx, &writer_link));
    loop {
        let full = link.flow.full();
        tokio::select! {
            bytes = received.recv(), if !full => match bytes {
                Some(bytes) => link.output(&bytes.map_err(told)?),
                None => return Ok(()),
            },
            () = link.flow.room(), if full => (),
            request = rx.recv() => match request {
                None => return Ok(()),
                Some(Request::Input(text)) => input.send(text).map_err(|_| "Serial port closed")?,
                Some(Request::File(_, reply)) => {
                    let _ = reply.send(Err("SFTP requires SSH".into()));
                }
                Some(_) => (),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[test]
    fn only_serial_ports_can_be_opened() {
        let (good, bad): (&[_], &[_]) = if cfg!(windows) {
            (
                &["COM1", "com12"],
                &["COM", "COM1234", "PhysicalDrive0", "C:", "COM1\\x", "é"],
            )
        } else {
            (
                &["/dev/ttyUSB0", "/dev/serial/by-id/usb-x"],
                &["COM1", "/dev/", "/dev/../etc/x"],
            )
        };
        assert!(good.iter().all(|name| is_port(name)));
        for name in bad {
            assert!(!is_port(name), "{name}");
            assert!(open(&json!({ "host": name })).is_err());
        }
    }

    #[test]
    fn settings_are_checked() {
        let usual =
            json!({"baudRate":9600,"dataBits":8,"stopBits":1,"parity":"none","flowControl":"none"});
        assert_eq!(clean(&Value::Null).unwrap(), usual);
        for (key, value) in [
            ("baudRate", json!(0)),
            ("baudRate", json!("9600")),
            ("dataBits", json!(9)),
            ("stopBits", json!(3)),
            ("parity", json!("mark")),
            ("flowControl", json!(1)),
        ] {
            assert!(clean(&json!({ key: value })).is_err(), "{key}");
        }
    }

    /// Sends back what it gets, in small pieces and with pauses.
    #[derive(Default)]
    struct Echo {
        bytes: Mutex<Vec<u8>>,
        turn: Mutex<u8>,
    }
    impl Wire for Arc<Echo> {
        fn read(&self, bytes: &mut [u8]) -> io::Result<usize> {
            let mut held = self.bytes.lock().unwrap();
            if held.is_empty() {
                drop(held);
                std::thread::sleep(Duration::from_millis(1));
                return Err(io::ErrorKind::TimedOut.into());
            }
            if held.starts_with(b"!") {
                return Ok(0);
            }
            let n = held.len().min(bytes.len()).min(3);
            bytes[..n].copy_from_slice(&held[..n]);
            held.drain(..n);
            Ok(n)
        }
        fn write(&self, bytes: &[u8]) -> io::Result<usize> {
            let mut turn = self.turn.lock().unwrap();
            *turn = turn.wrapping_add(1);
            if turn.is_multiple_of(2) {
                return Err(io::ErrorKind::TimedOut.into());
            }
            let n = bytes.len().min(5);
            self.bytes.lock().unwrap().extend(&bytes[..n]);
            Ok(n)
        }
    }

    #[tokio::test]
    async fn input_and_output_survive_a_slow_line() {
        let (tx, rx) = channel(4);
        let link = Link::new();
        let echo = Arc::new(Echo::default());
        let running = tokio::spawn({
            let (link, echo) = (link.clone(), echo.clone());
            async move { run(echo, rx, &link).await }
        });
        let text = "show running-config\r".repeat(20);
        link.queue(text.len()).unwrap();
        tx.send(Request::Input(text.clone())).await.unwrap();
        let mut seen = String::new();
        while seen.len() < text.len() {
            tokio::time::sleep(Duration::from_millis(5)).await;
            seen.push_str(&link.flow.take());
        }
        assert_eq!(seen, text);
        // Then somebody pulls the plug.
        tx.send(Request::Input("!".into())).await.unwrap();
        let ended = running.await.unwrap().unwrap_err().to_string();
        assert!(ended.contains("unplugged"), "{ended}");
        let alone = tokio::time::timeout(Duration::from_secs(5), async {
            while Arc::strong_count(&echo) > 1 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });
        assert!(alone.await.is_ok(), "both threads let go of the port");
    }

    #[test]
    fn an_unplugged_device_is_called_that() {
        let say = |code| told(io::Error::from_raw_os_error(code)).to_string();
        assert_eq!(say(5), UNPLUGGED);
        assert_ne!(say(2), UNPLUGGED);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_real_port_carries_both_directions() {
        let (near, far) = SerialPort::pair().unwrap();
        let mut near = near;
        near.set_read_timeout(TICK).unwrap();
        let (tx, rx) = channel(4);
        let link = Link::new();
        let running = tokio::spawn({
            let link = link.clone();
            async move { run(near, rx, &link).await }
        });
        link.queue(6).unwrap();
        tx.send(Request::Input("enable".into())).await.unwrap();
        let heard = tokio::task::spawn_blocking(move || {
            let mut bytes = [0; 6];
            far.read_exact(&mut bytes).unwrap();
            far.write_all(b"Password:").unwrap();
            (bytes, far)
        });
        let (bytes, _far) = heard.await.unwrap();
        assert_eq!(&bytes, b"enable");
        let mut seen = String::new();
        while seen.len() < 9 {
            tokio::time::sleep(Duration::from_millis(5)).await;
            seen.push_str(&link.flow.take());
        }
        assert_eq!(seen, "Password:");
        drop(tx);
        running.await.unwrap().unwrap();
    }
}

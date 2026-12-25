//! Raw TCP and Telnet terminals.
use super::{Link, Request};
use crate::Result;
use shellx_telnet_negotiator::TelnetNegotiator;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::mpsc::{Receiver, unbounded_channel},
};

/// A server that never reads must not make ShellX queue replies forever.
const MAX_REPLIES: usize = 4096;

#[derive(Default)]
struct Telnet {
    negotiator: TelnetNegotiator,
    carry: Vec<u8>,
}
impl Telnet {
    /// The negotiator reads whole commands, but TCP can split one between reads.
    fn read(&mut self, bytes: &[u8]) -> (Vec<u8>, Vec<[u8; 3]>) {
        let mut chunk = std::mem::take(&mut self.carry);
        chunk.extend_from_slice(bytes);
        let mut at = 0;
        while at < chunk.len() {
            let length = match (chunk[at], chunk.get(at + 1)) {
                (255, None) => break,
                (255, Some(251..=254)) => 3,
                (255, Some(_)) => 2,
                _ => 1,
            };
            if at + length > chunk.len() {
                break;
            }
            at += length;
        }
        self.carry = chunk.split_off(at);
        let read = self.negotiator.read(&chunk);
        (read.output, read.replies)
    }
}

/// Telnet sends Enter as CR LF.
fn line_endings(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        out.push(ch);
        if ch == '\r' && chars.peek() != Some(&'\n') {
            out.push('\n');
        }
    }
    out
}

pub async fn run(
    socket: TcpStream,
    telnet: bool,
    mut rx: Receiver<Request>,
    link: &Link,
) -> Result<()> {
    let mut telnet = telnet.then(Telnet::default);
    let (mut reader, mut writer) = socket.into_split();
    let (out_tx, mut out_rx) = unbounded_channel::<(Vec<u8>, usize)>();
    // Writing beside the loop keeps output flowing while a large paste waits.
    let write = async {
        while let Some((bytes, queued)) = out_rx.recv().await {
            writer.write_all(&bytes).await?;
            link.sent(queued);
        }
        Result::Ok(())
    };
    tokio::pin!(write);
    let mut bytes = vec![0; 16384];
    loop {
        let full = link.flow.full();
        tokio::select! {
            sent = &mut write => { sent?; break }
            read = reader.read(&mut bytes), if !full => match read? {
                0 => break,
                n => match &mut telnet {
                    Some(telnet) => {
                        let (output, replies) = telnet.read(&bytes[..n]);
                        if !output.is_empty() {
                            link.output(&output);
                        }
                        if replies.len() > MAX_REPLIES {
                            return Err("Telnet option negotiation did not finish".into());
                        }
                        if !replies.is_empty() {
                            out_tx.send((replies.concat(), 0)).map_err(|_| "Connection closed")?;
                        }
                    }
                    None => link.output(&bytes[..n]),
                }
            },
            () = link.flow.room(), if full => (),
            request = rx.recv() => match request {
                None => break,
                Some(Request::Input(text)) => {
                    let queued = text.len();
                    let text = if telnet.is_some() { line_endings(&text) } else { text };
                    out_tx.send((text.into_bytes(), queued)).map_err(|_| "Connection closed")?;
                }
                Some(Request::File(_, reply)) => {
                    let _ = reply.send(Err("SFTP requires SSH".into()));
                }
                Some(_) => (),
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn negotiation_survives_any_split() {
        // Text, WILL ECHO, an escaped 255, a subnegotiation, DO NAWS, text.
        let wire = [
            b"a".as_slice(),
            &[
                255, 251, 1, 255, 255, 255, 250, 24, 1, 255, 240, 255, 253, 31,
            ],
            b"b",
        ]
        .concat();
        for cut in 0..=wire.len() {
            let mut telnet = Telnet::default();
            let (mut output, mut replies) = telnet.read(&wire[..cut]);
            let (more, rest) = telnet.read(&wire[cut..]);
            output.extend(more);
            replies.extend(rest);
            assert_eq!(output, [b'a', 255, b'b'], "split at {cut}");
            assert_eq!(replies, [[255, 254, 1], [255, 252, 31]], "split at {cut}");
        }
    }

    #[test]
    fn enter_becomes_crlf_once() {
        assert_eq!(line_endings("ls\r"), "ls\r\n");
        assert_eq!(line_endings("a\r\nb\r\r"), "a\r\nb\r\n\r\n");
    }
}

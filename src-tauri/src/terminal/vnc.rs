//! Remote desktops over VNC (the RFB protocol, RFC 6143).
//!
//! VNC does not encrypt. Its password check only hides the password itself, so the
//! session form recommends an SSH tunnel.
use super::{
    Link, Request,
    screen::{self, Area, Cursor, Event, Outbox},
};
use crate::Result;
use des::{
    Des,
    cipher::{Block, BlockCipherEncrypt, KeyInit},
};
use flate2::{Decompress, FlushDecompress, Status};
use serde_json::Value;
use std::{collections::HashMap, io::ErrorKind, sync::Arc};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    net::{
        TcpStream,
        tcp::{OwnedReadHalf, OwnedWriteHalf},
    },
    sync::mpsc::Receiver,
};

/// The page asks for the password when it reads this.
pub const NEEDS_PASSWORD: &str = "This VNC server asks for a password.";
const RAW: i32 = 0;
const COPY: i32 = 1;
const ZRLE: i32 = 16;
const CURSOR: i32 = -239;
const LAST: i32 = -224;
const DESKTOP_SIZE: i32 = -223;
/// ZRLE sends tiles of this many pixels.
const TILE: usize = 64;
/// A tile that does not compress at all, with room to spare.
const MAX_TILES: usize = 256 * 1024 * 1024;

pub struct Session<R = OwnedReadHalf, W = OwnedWriteHalf> {
    reader: BufReader<R>,
    writer: W,
    size: (u16, u16),
    clipboard: bool,
}

impl Session {
    pub async fn open(socket: TcpStream, p: &Value) -> Result<Self> {
        let _ = socket.set_nodelay(true);
        let (reader, writer) = socket.into_split();
        let clipboard = p["desktop"]["clipboard"] != false;
        greet(reader, writer, p["password"].as_str(), clipboard).await
    }
}

/// Agrees on the protocol and signs in.
async fn greet<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    reader: R,
    mut writer: W,
    password: Option<&str>,
    clipboard: bool,
) -> Result<Session<R, W>> {
    let mut reader = BufReader::with_capacity(64 * 1024, reader);
    let mut version = [0; 12];
    let greeted = reader.read_exact(&mut version).await;
    let minor = std::str::from_utf8(&version)
        .ok()
        .filter(|text| greeted.is_ok() && text.starts_with("RFB 003."))
        .and_then(|text| text[8..11].parse::<u16>().ok())
        .ok_or("The other side is not a VNC server.")?;
    // Servers with other numbers follow the oldest version, except newer ones.
    let minor = match minor {
        8.. => 8,
        7 => 7,
        _ => 3,
    };
    writer
        .write_all(format!("RFB 003.00{minor}\n").as_bytes())
        .await?;

    let offered = if minor == 3 {
        match reader.read_u32().await? {
            0 => return Err(refused(&mut reader).await),
            kind => vec![kind.min(255) as u8],
        }
    } else {
        let count = reader.read_u8().await?;
        if count == 0 {
            return Err(refused(&mut reader).await);
        }
        let mut kinds = vec![0; count.into()];
        reader.read_exact(&mut kinds).await?;
        kinds
    };
    let password = password.filter(|password| !password.is_empty());
    let kind = if offered.contains(&2) && (password.is_some() || !offered.contains(&1)) {
        2
    } else if offered.contains(&1) {
        1
    } else {
        return Err(
            "This VNC server only offers sign-in methods that ShellX does not know. Turn on the \
             plain VNC password in its settings. On a Mac, that is \"VNC viewers may control \
             screen with password\" in the settings of Screen Sharing."
                .into(),
        );
    };
    let password = match (kind, password) {
        (2, None) => return Err(NEEDS_PASSWORD.into()),
        (_, password) => password.unwrap_or(""),
    };
    if minor > 3 {
        writer.write_all(&[kind]).await?;
    }
    if kind == 2 {
        let mut challenge = [0; 16];
        reader.read_exact(&mut challenge).await?;
        writer.write_all(&answer(password, challenge)?).await?;
    }
    // Without a password, only the newest version sends a result.
    if (kind == 2 || minor == 8) && reader.read_u32().await? != 0 {
        if minor < 8 {
            return Err("The VNC server did not accept the password.".into());
        }
        let reason = reason(&mut reader).await;
        return Err(format!("The VNC server did not accept the password: {reason}").into());
    }

    // Others may stay connected to the same desktop.
    writer.write_all(&[1]).await?;
    let size = (reader.read_u16().await?, reader.read_u16().await?);
    let mut format = [0; 16];
    reader.read_exact(&mut format).await?;
    // The name of the desktop. The tab already has one.
    let length = reader.read_u32().await?;
    skip(&mut reader, length).await?;

    // Four bytes per pixel in the order red, green, blue.
    let mut start = vec![0, 0, 0, 0, 32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 0, 8, 16];
    start.extend([0; 3]);
    let encodings = [ZRLE, COPY, RAW, CURSOR, DESKTOP_SIZE, LAST];
    start.extend([2, 0, 0, encodings.len() as u8]);
    for encoding in encodings {
        start.extend(encoding.to_be_bytes());
    }
    start.extend(ask(false, size));
    writer.write_all(&start).await?;
    Ok(Session {
        reader,
        writer,
        size,
        clipboard,
    })
}

async fn refused(reader: &mut (impl AsyncRead + Unpin)) -> crate::Error {
    let reason = reason(reader).await;
    format!("The VNC server refused the connection: {reason}").into()
}
async fn reason(reader: &mut (impl AsyncRead + Unpin)) -> String {
    let mut text = vec![];
    if let Ok(length) = reader.read_u32().await {
        let _ = reader
            .take(length.min(500).into())
            .read_to_end(&mut text)
            .await;
    }
    let text = String::from_utf8_lossy(&text);
    let text: String = text.chars().filter(|c| !c.is_control()).collect();
    if text.is_empty() {
        "no reason given.".into()
    } else {
        text
    }
}
async fn skip(reader: &mut (impl AsyncRead + Unpin), length: u32) -> Result<()> {
    let wanted = u64::from(length);
    if tokio::io::copy(&mut reader.take(wanted), &mut tokio::io::sink()).await? < wanted {
        return Err("The VNC server closed the connection.".into());
    }
    Ok(())
}

/// VNC encrypts the challenge with the password, with the bits of every byte reversed.
fn answer(password: &str, mut challenge: [u8; 16]) -> Result<[u8; 16]> {
    let mut key = [0; 8];
    for (key, byte) in key.iter_mut().zip(latin(password)) {
        *key = byte.reverse_bits();
    }
    let cipher = Des::new_from_slice(&key).map_err(|_| "Invalid password")?;
    for part in challenge.chunks_exact_mut(8) {
        let mut block = Block::<Des>::default();
        block.copy_from_slice(part);
        cipher.encrypt_block(&mut block);
        part.copy_from_slice(&block);
    }
    Ok(challenge)
}
/// VNC text has one byte per character.
fn latin(text: &str) -> impl Iterator<Item = u8> {
    text.chars()
        .map(|c| u8::try_from(u32::from(c)).unwrap_or(b'?'))
}

/// Asks for the parts that changed, or for everything.
fn ask(changes: bool, (width, height): (u16, u16)) -> Vec<u8> {
    let mut message = vec![3, changes.into(), 0, 0, 0, 0];
    message.extend(width.to_be_bytes());
    message.extend(height.to_be_bytes());
    message
}

impl<R, W> Session<R, W>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    pub async fn run(self, mut rx: Receiver<Request>, link: &Arc<Link>) -> Result<()> {
        let Self {
            reader,
            mut writer,
            size,
            clipboard,
        } = self;
        link.screen.resize(size.0.into(), size.1.into())?;
        let (out, mut waiting) = screen::outbox();
        // Writing beside the loop: a server that waits for ShellX to read must not be
        // able to stop both sides.
        let write = async {
            while let Some(bytes) = waiting.next().await {
                writer.write_all(&bytes).await?;
            }
            Result::Ok(())
        };
        let read = Picture::new(size).read(reader, link, clipboard, out.clone());
        let input = async {
            let mut input = Input::default();
            while let Some(request) = rx.recv().await {
                match request {
                    Request::Screen(events) => {
                        let bytes = input.apply(events);
                        if !bytes.is_empty() {
                            out.send(bytes)?;
                        }
                    }
                    Request::File(_, reply) => {
                        let _ = reply.send(Err("SFTP requires SSH".into()));
                    }
                    Request::Input(text) => link.sent(text.len()),
                    _ => (),
                }
            }
            Result::Ok(())
        };
        tokio::select! {
            result = read => result,
            result = write => result,
            result = input => result,
        }
    }
}

/// Reads the messages of the server.
struct Picture {
    size: (u16, u16),
    /// ZRLE compresses the whole connection as one stream.
    zlib: Decompress,
    packed: Vec<u8>,
    tiles: Vec<u8>,
    pixels: Vec<u8>,
}
impl Picture {
    fn new(size: (u16, u16)) -> Self {
        Self {
            size,
            zlib: Decompress::new(true),
            packed: vec![],
            tiles: vec![],
            pixels: vec![],
        }
    }

    async fn read(
        mut self,
        mut reader: BufReader<impl AsyncRead + Unpin>,
        link: &Link,
        clipboard: bool,
        out: Outbox,
    ) -> Result<()> {
        loop {
            let kind = match reader.read_u8().await {
                Err(e) if e.kind() == ErrorKind::UnexpectedEof => return Ok(()),
                kind => kind?,
            };
            match kind {
                0 => {
                    let size = self.size;
                    self.update(&mut reader, link).await?;
                    // A desktop with a new size has to be drawn again.
                    out.send(ask(size == self.size, self.size))?;
                }
                // Colors of a palette. ShellX asked for real colors.
                1 => {
                    skip(&mut reader, 3).await?;
                    let count = reader.read_u16().await?;
                    skip(&mut reader, u32::from(count) * 6).await?;
                }
                // The bell.
                2 => (),
                3 => {
                    skip(&mut reader, 3).await?;
                    let length = reader.read_u32().await?;
                    if !clipboard || length as usize > screen::MAX_TEXT {
                        skip(&mut reader, length).await?;
                        continue;
                    }
                    let mut text = vec![0; length as usize];
                    reader.read_exact(&mut text).await?;
                    screen::keep(text.into_iter().map(char::from).collect());
                }
                _ => return Err("The VNC server sent something that ShellX does not know.".into()),
            }
        }
    }

    async fn update(
        &mut self,
        reader: &mut BufReader<impl AsyncRead + Unpin>,
        link: &Link,
    ) -> Result<()> {
        reader.read_u8().await?;
        for _ in 0..reader.read_u16().await? {
            let mut place = [0; 4];
            for number in &mut place {
                *number = reader.read_u16().await?;
            }
            let [x, y, width, height] = place.map(usize::from);
            let area = Area::new(x, y, width, height);
            let kind = reader.read_i32().await?;
            // Checked first, because the memory for a picture depends on its size.
            let limits = self.size;
            if [RAW, COPY, ZRLE].contains(&kind)
                && (x + width > limits.0.into() || y + height > limits.1.into())
            {
                return Err(DAMAGED.into());
            }
            match kind {
                RAW => {
                    // Row by row, so a wrong size cannot reserve much memory.
                    self.pixels.resize(width * 4, 0);
                    for row in 0..height {
                        reader.read_exact(&mut self.pixels).await?;
                        let row = Area::new(x, y + row, width, 1);
                        link.screen.draw(row, &self.pixels, width * 4)?;
                    }
                }
                COPY => {
                    let from = (reader.read_u16().await?, reader.read_u16().await?);
                    link.screen.shift(from.0.into(), from.1.into(), area)?;
                }
                ZRLE => {
                    let length = reader.read_u32().await? as usize;
                    if length > MAX_TILES {
                        return Err(DAMAGED.into());
                    }
                    self.packed.clear();
                    (&mut *reader)
                        .take(length as u64)
                        .read_to_end(&mut self.packed)
                        .await?;
                    if self.packed.len() < length {
                        return Err("The VNC server closed the connection.".into());
                    }
                    self.unpack(width, height)?;
                    self.tiles(width, height)?;
                    link.screen.draw(area, &self.pixels, width * 4)?;
                }
                CURSOR => {
                    let cursor = cursor(reader, area).await?;
                    link.screen.point(cursor);
                }
                DESKTOP_SIZE => {
                    self.size = (place[2], place[3]);
                    link.screen.resize(width, height)?;
                }
                LAST => break,
                _ => return Err("The VNC server sent a picture that ShellX cannot read.".into()),
            }
        }
        Ok(())
    }

    fn unpack(&mut self, width: usize, height: usize) -> Result<()> {
        self.tiles.clear();
        // Nothing honest is larger: one byte per tile, a palette and every pixel twice.
        let tiles = width.div_ceil(TILE) * height.div_ceil(TILE);
        let limit = (width * height * 6 + tiles * 400).min(MAX_TILES);
        let mut packed = self.packed.as_slice();
        loop {
            if self.tiles.len() > limit {
                return Err(DAMAGED.into());
            }
            self.tiles.reserve(64 * 1024);
            let (read, written) = (self.zlib.total_in(), self.zlib.total_out());
            let status = self
                .zlib
                .decompress_vec(packed, &mut self.tiles, FlushDecompress::Sync)
                .map_err(|_| DAMAGED)?;
            packed = &packed[(self.zlib.total_in() - read) as usize..];
            let idle = self.zlib.total_out() == written;
            if packed.is_empty() && self.tiles.len() < self.tiles.capacity()
                || status == Status::StreamEnd
            {
                return Ok(());
            }
            if idle {
                return Err(DAMAGED.into());
            }
        }
    }

    /// Draws the tiles into `pixels`.
    fn tiles(&mut self, width: usize, height: usize) -> Result<()> {
        self.pixels.clear();
        self.pixels.resize(width * height * 4, 255);
        let mut bytes = Bytes(&self.tiles);
        for top in (0..height).step_by(TILE) {
            for left in (0..width).step_by(TILE) {
                let (columns, rows) = (TILE.min(width - left), TILE.min(height - top));
                let mut set = |at: usize, color: [u8; 3]| {
                    let at = ((top + at / columns) * width + left + at % columns) * 4;
                    self.pixels[at..at + 3].copy_from_slice(&color);
                };
                let count = columns * rows;
                match bytes.next()? {
                    0 => {
                        for at in 0..count {
                            set(at, bytes.color()?);
                        }
                    }
                    1 => {
                        let color = bytes.color()?;
                        (0..count).for_each(|at| set(at, color));
                    }
                    size @ 2..=16 => {
                        let palette = bytes.palette(size.into())?;
                        let bits = match size {
                            2 => 1,
                            3..=4 => 2,
                            _ => 4,
                        };
                        for row in 0..rows {
                            // Every row starts with a new byte.
                            let line = bytes.take((columns * bits).div_ceil(8))?;
                            for column in 0..columns {
                                let at = column * bits;
                                let index = line[at / 8] >> (8 - bits - at % 8);
                                let index = usize::from(index) & ((1 << bits) - 1);
                                let color = palette.get(index).ok_or(DAMAGED)?;
                                set(row * columns + column, *color);
                            }
                        }
                    }
                    128 => {
                        let mut at = 0;
                        while at < count {
                            let color = bytes.color()?;
                            let end = at + bytes.length()?;
                            if end > count {
                                return Err(DAMAGED.into());
                            }
                            (at..end).for_each(|at| set(at, color));
                            at = end;
                        }
                    }
                    size @ 130..=255 => {
                        let palette = bytes.palette((size - 128).into())?;
                        let mut at = 0;
                        while at < count {
                            let index = bytes.next()?;
                            let color = palette.get(usize::from(index & 127)).ok_or(DAMAGED)?;
                            let end = at + if index < 128 { 1 } else { bytes.length()? };
                            if end > count {
                                return Err(DAMAGED.into());
                            }
                            (at..end).for_each(|at| set(at, *color));
                            at = end;
                        }
                    }
                    _ => return Err(DAMAGED.into()),
                }
            }
        }
        Ok(())
    }
}

const DAMAGED: &str = "The VNC server sent a damaged picture.";
struct Bytes<'a>(&'a [u8]);
impl<'a> Bytes<'a> {
    fn take(&mut self, count: usize) -> Result<&'a [u8]> {
        let (part, rest) = self.0.split_at_checked(count).ok_or(DAMAGED)?;
        self.0 = rest;
        Ok(part)
    }
    fn next(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn color(&mut self) -> Result<[u8; 3]> {
        Ok(self.take(3)?.try_into()?)
    }
    fn palette(&mut self, size: usize) -> Result<Vec<[u8; 3]>> {
        (0..size).map(|_| self.color()).collect()
    }
    /// How often a color repeats.
    fn length(&mut self) -> Result<usize> {
        let mut length = 1;
        loop {
            let byte = self.next()?;
            length += usize::from(byte);
            if byte != 255 {
                return Ok(length);
            }
        }
    }
}

async fn cursor(reader: &mut (impl AsyncRead + Unpin), area: Area) -> Result<Cursor> {
    let Area {
        x,
        y,
        width,
        height,
    } = area;
    if width == 0 || height == 0 {
        return Ok(Cursor::Hidden);
    }
    if width > 512 || height > 512 {
        return Err("The VNC server sent an unusual mouse pointer.".into());
    }
    let mut pixels = vec![0; width * height * 4];
    reader.read_exact(&mut pixels).await?;
    let line = width.div_ceil(8);
    let mut mask = vec![0; line * height];
    reader.read_exact(&mut mask).await?;
    for (at, pixel) in pixels.chunks_exact_mut(4).enumerate() {
        let (row, column) = (at / width, at % width);
        let visible = mask[row * line + column / 8] >> (7 - column % 8) & 1;
        pixel[3] = visible * 255;
    }
    if pixels.chunks_exact(4).all(|pixel| pixel[3] == 0) {
        return Ok(Cursor::Hidden);
    }
    Ok(Cursor::Image {
        width: width as u16,
        height: height as u16,
        x: x.min(width - 1) as u16,
        y: y.min(height - 1) as u16,
        pixels,
    })
}

/// Remembers what is held down, because VNC sends all mouse buttons every time.
#[derive(Default)]
struct Input {
    place: (u16, u16),
    buttons: u8,
    wheel: [i32; 2],
    /// By the place of the key. Its meaning can change while it is held down.
    keys: HashMap<String, u32>,
}
impl Input {
    fn apply(&mut self, events: Vec<Event>) -> Vec<u8> {
        let mut out = vec![];
        for event in events {
            match event {
                Event::Move { x, y } => {
                    self.place = (x, y);
                    self.mouse(self.buttons, &mut out);
                }
                Event::Button { button, down } => {
                    // Left, middle and right, as in the browser.
                    let bit = match button {
                        0..=2 => 1 << button,
                        _ => continue,
                    };
                    if down {
                        self.buttons |= bit;
                    } else {
                        self.buttons &= !bit;
                    }
                    self.mouse(self.buttons, &mut out);
                }
                Event::Wheel { vertical, amount } => {
                    // The wheel is a button that goes down and up for every step.
                    let turned = &mut self.wheel[usize::from(vertical)];
                    *turned += i32::from(amount);
                    let steps = *turned / 120;
                    *turned %= 120;
                    let bit = match (vertical, steps > 0) {
                        (true, true) => 8,
                        (true, false) => 16,
                        (false, false) => 32,
                        (false, true) => 64,
                    };
                    for _ in 0..steps.abs() {
                        self.mouse(self.buttons | bit, &mut out);
                        self.mouse(self.buttons, &mut out);
                    }
                }
                Event::Key { code, key, down } => self.key(code, &key, down, &mut out),
                Event::Release => {
                    for (_, symbol) in std::mem::take(&mut self.keys) {
                        press(symbol, false, &mut out);
                    }
                    self.wheel = [0; 2];
                    if self.buttons != 0 {
                        self.buttons = 0;
                        self.mouse(0, &mut out);
                    }
                }
                Event::Copied(text) => {
                    let text: Vec<u8> = latin(&text.replace("\r\n", "\n")).collect();
                    out.extend([6, 0, 0, 0]);
                    out.extend((text.len() as u32).to_be_bytes());
                    out.extend(text);
                }
                // The server decides about its size. Letters arrive as they are, so
                // it does not matter which locks are on.
                Event::Resize(_) | Event::Locks { .. } => (),
            }
        }
        out
    }
    fn mouse(&self, buttons: u8, out: &mut Vec<u8>) {
        out.extend([5, buttons]);
        out.extend(self.place.0.to_be_bytes());
        out.extend(self.place.1.to_be_bytes());
    }
    fn key(&mut self, code: String, key: &str, down: bool, out: &mut Vec<u8>) {
        if !down {
            if let Some(symbol) = self.keys.remove(&code) {
                press(symbol, false, out);
            }
            return;
        }
        let Some(symbol) = symbol(&code, key) else {
            return;
        };
        // Windows reports AltGr as Ctrl and Alt. The server would see a shortcut.
        if key == "AltGraph"
            && let Some(control) = self.keys.remove("ControlLeft")
        {
            press(control, false, out);
        }
        press(symbol, true, out);
        self.keys.insert(code, symbol);
    }
}
fn press(symbol: u32, down: bool, out: &mut Vec<u8>) {
    out.extend([4, down.into(), 0, 0]);
    out.extend(symbol.to_be_bytes());
}

/// The X11 number of a key, which is what VNC sends.
fn symbol(code: &str, key: &str) -> Option<u32> {
    let right = code.ends_with("Right");
    if let Some(name) = code.strip_prefix("Numpad") {
        let number = name.parse::<u32>().ok().filter(|_| key.len() == 1);
        let found = match name {
            "Enter" => Some(0xff8d),
            "Add" => Some(0xffab),
            "Subtract" => Some(0xffad),
            "Multiply" => Some(0xffaa),
            "Divide" => Some(0xffaf),
            _ => number.map(|number| 0xffb0 + number),
        };
        if found.is_some() {
            return found;
        }
    }
    let mut letters = key.chars();
    if let (Some(letter), None) = (letters.next(), letters.next()) {
        let letter = u32::from(letter);
        return match letter {
            0x20..=0x7e | 0xa0..=0xff => Some(letter),
            0x100.. => Some(0x0100_0000 | letter),
            _ => None,
        };
    }
    if let Some(number) = key.strip_prefix('F').and_then(|n| n.parse::<u32>().ok()) {
        return (1..=24).contains(&number).then(|| 0xffbd + number);
    }
    let side = |left: u32| Some(left + u32::from(right));
    match key {
        "Backspace" => Some(0xff08),
        "Tab" => Some(0xff09),
        "Enter" => Some(0xff0d),
        "Escape" => Some(0xff1b),
        "Delete" => Some(0xffff),
        "Insert" => Some(0xff63),
        "Home" => Some(0xff50),
        "ArrowLeft" => Some(0xff51),
        "ArrowUp" => Some(0xff52),
        "ArrowRight" => Some(0xff53),
        "ArrowDown" => Some(0xff54),
        "PageUp" => Some(0xff55),
        "PageDown" => Some(0xff56),
        "End" => Some(0xff57),
        "Clear" => Some(0xff0b),
        "Pause" => Some(0xff13),
        "PrintScreen" => Some(0xff61),
        "ContextMenu" => Some(0xff67),
        "Shift" => side(0xffe1),
        "Control" => side(0xffe3),
        "Alt" => side(0xffe9),
        "Meta" => side(0xffeb),
        "AltGraph" => Some(0xfe03),
        // Also an accent that waits for its letter. The letter arrives with it.
        _ => None,
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compress, Compression, FlushCompress};
    use std::time::Duration;
    use tokio::io::{DuplexStream, duplex, split};

    #[test]
    fn password_answer_matches_other_programs() {
        // Checked against the DES of OpenSSL with the reversed key.
        let challenge = std::array::from_fn(|n| n as u8);
        let answer = answer("password", challenge).unwrap();
        assert_eq!(hex(&answer), "b866924125c8eebb9debc1db61c538e2");
        // Only eight characters count.
        assert_eq!(
            super::answer("password-long", challenge).unwrap(),
            super::answer("password", challenge).unwrap()
        );
    }
    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn unpacked(tiles: &[u8], width: usize, height: usize) -> Result<Vec<u8>> {
        let mut picture = Picture::new((0, 0));
        picture.tiles = tiles.to_vec();
        picture.tiles(width, height)?;
        Ok(picture.pixels.chunks(4).map(|pixel| pixel[0]).collect())
    }
    const A: [u8; 3] = [1, 1, 1];
    const B: [u8; 3] = [2, 2, 2];
    const C: [u8; 3] = [3, 3, 3];

    #[test]
    fn every_kind_of_tile() {
        let raw = [&[0][..], &A, &B, &C, &A].concat();
        assert_eq!(unpacked(&raw, 2, 2).unwrap(), [1, 2, 3, 1]);
        let solid = [&[1][..], &B].concat();
        assert_eq!(unpacked(&solid, 2, 2).unwrap(), [2; 4]);
        // Two colors: one bit each, and every row starts a byte.
        let packed = [&[2][..], &A, &B, &[0b0100_0000, 0b1010_0000]].concat();
        assert_eq!(unpacked(&packed, 3, 2).unwrap(), [1, 2, 1, 2, 1, 2]);
        // Three colors: two bits each.
        let packed = [&[3][..], &A, &B, &C, &[0b0001_1000]].concat();
        assert_eq!(unpacked(&packed, 3, 1).unwrap(), [1, 2, 3]);
        let runs = [&[128][..], &A, &[255, 2], &C, &[0]].concat();
        let read = unpacked(&runs, 37, 7).unwrap();
        assert_eq!((read[257], read[258]), (1, 3));
        let runs = [&[130][..], &A, &B, &[0, 129, 2]].concat();
        assert_eq!(unpacked(&runs, 4, 1).unwrap(), [1, 2, 2, 2]);
        // A wider picture has several tiles, and the last ones are smaller.
        let wide = [&[1][..], &A, &[1], &B].concat();
        let read = unpacked(&wide, 65, 1).unwrap();
        assert_eq!((read[63], read[64]), (1, 2));
    }

    #[test]
    fn damaged_tiles_are_refused() {
        for wrong in [
            &[][..],
            &[0, 1, 1],
            &[17],
            &[129],
            &[128, 1, 1, 1, 9],
            &[3, 1, 1, 1, 2, 2, 2, 3, 3, 3, 0b1100_0000],
            &[130, 1, 1, 1, 2, 2, 2, 5],
        ] {
            assert!(unpacked(wrong, 2, 1).is_err(), "{wrong:?}");
        }
        let mut picture = Picture::new((0, 0));
        picture.packed = vec![1, 2, 3, 4];
        assert!(picture.unpack(2, 1).is_err());
        // Something small that unpacks to more than such a picture can need.
        let mut packed = Vec::with_capacity(100_000);
        Compress::new(Compression::best(), true)
            .compress_vec(&vec![0; 5_000_000], &mut packed, FlushCompress::Finish)
            .unwrap();
        picture.zlib = Decompress::new(true);
        picture.packed = packed;
        assert!(picture.unpack(2, 1).is_err());
    }

    #[test]
    fn keys_have_x11_numbers() {
        for (code, key, expected) in [
            ("KeyA", "a", 0x61),
            ("KeyA", "A", 0x41),
            ("Digit2", "é", 0xe9),
            ("KeyE", "€", 0x0100_20ac),
            ("F12", "F12", 0xffc9),
            ("ShiftRight", "Shift", 0xffe2),
            ("ControlLeft", "Control", 0xffe3),
            ("Numpad7", "7", 0xffb7),
            ("Numpad7", "Home", 0xff50),
            ("NumpadEnter", "Enter", 0xff8d),
            ("NumpadDecimal", ",", 0x2c),
        ] {
            assert_eq!(symbol(code, key), Some(expected), "{code} {key}");
        }
        assert_eq!(symbol("CapsLock", "CapsLock"), None);
        assert_eq!(symbol("", "Unidentified"), None);
    }

    fn key(code: &str, key: &str, down: bool) -> Event {
        let (code, key) = (code.into(), key.into());
        Event::Key { code, key, down }
    }

    #[test]
    fn held_keys_and_buttons_are_released() {
        let mut input = Input::default();
        // The key goes up with another meaning than it went down with.
        let down = input.apply(vec![key("KeyA", "A", true)]);
        assert_eq!(down, [4, 1, 0, 0, 0, 0, 0, 0x41]);
        let up = input.apply(vec![key("KeyA", "a", false)]);
        assert_eq!(up, [4, 0, 0, 0, 0, 0, 0, 0x41]);
        assert!(input.apply(vec![key("KeyA", "a", false)]).is_empty());
        // AltGr takes back the Ctrl that Windows sends with it.
        let events = vec![
            key("ControlLeft", "Control", true),
            key("AltRight", "AltGraph", true),
        ];
        let sent = input.apply(events);
        assert_eq!(
            sent[8..],
            [4, 0, 0, 0, 0, 0, 0xff, 0xe3, 4, 1, 0, 0, 0, 0, 0xfe, 3]
        );
        let button = Event::Button {
            button: 2,
            down: true,
        };
        let held = input.apply(vec![Event::Move { x: 258, y: 3 }, button]);
        assert_eq!(held, [5, 0, 1, 2, 0, 3, 5, 4, 1, 2, 0, 3]);
        let released = input.apply(vec![Event::Release]);
        assert_eq!(released[..], [4, 0, 0, 0, 0, 0, 0xfe, 3, 5, 0, 1, 2, 0, 3]);
        assert!(input.apply(vec![Event::Release]).is_empty());
    }

    #[test]
    fn small_wheel_turns_add_up() {
        let mut input = Input::default();
        let turn = |amount| {
            vec![Event::Wheel {
                vertical: true,
                amount,
            }]
        };
        assert!(input.apply(turn(-70)).is_empty());
        assert_eq!(
            input.apply(turn(-70)),
            [5, 16, 0, 0, 0, 0, 5, 0, 0, 0, 0, 0]
        );
        assert_eq!(input.apply(turn(255)).len(), 12);
    }

    /// A server that signs in with a password and then does what the test says.
    async fn server(stream: &mut DuplexStream, accept: bool) {
        stream.write_all(b"RFB 003.008\n").await.unwrap();
        let mut version = [0; 12];
        stream.read_exact(&mut version).await.unwrap();
        assert_eq!(&version, b"RFB 003.008\n");
        stream.write_all(&[2, 18, 2]).await.unwrap();
        assert_eq!(stream.read_u8().await.unwrap(), 2);
        let challenge = [7; 16];
        stream.write_all(&challenge).await.unwrap();
        let mut answered = [0; 16];
        stream.read_exact(&mut answered).await.unwrap();
        if answered != answer("secret", challenge).unwrap() || !accept {
            stream.write_all(&[0, 0, 0, 1, 0, 0, 0, 5]).await.unwrap();
            stream.write_all(b"wrong").await.unwrap();
            return;
        }
        stream.write_all(&[0; 4]).await.unwrap();
        assert_eq!(stream.read_u8().await.unwrap(), 1);
        let mut start = vec![0, 100, 0, 50];
        start.extend([0; 16]);
        start.extend([0, 0, 0, 4]);
        start.extend(b"name");
        stream.write_all(&start).await.unwrap();
        // Pixel format, encodings and the first question.
        let mut asked = [0; 20 + 4 + 24 + 10];
        stream.read_exact(&mut asked).await.unwrap();
        assert_eq!(asked[48..], [3, 0, 0, 0, 0, 0, 0, 100, 0, 50]);
    }

    #[tokio::test]
    async fn a_whole_session() {
        let (client, mut far) = duplex(1 << 20);
        let (reader, writer) = split(client);
        let (session, ()) = tokio::join!(
            greet(reader, writer, Some("secret"), false),
            server(&mut far, true)
        );
        let link = Link::new();
        let (tx, rx) = tokio::sync::mpsc::channel(8);
        let running = {
            let link = link.clone();
            tokio::spawn(async move { session.unwrap().run(rx, &link).await })
        };

        // Two updates of one compressed stream, a moved part and a new size.
        let mut zlib = Compress::new(Compression::default(), true);
        let mut pack = |tiles: &[u8]| {
            let mut packed = Vec::with_capacity(1000);
            zlib.compress_vec(tiles, &mut packed, FlushCompress::Sync)
                .unwrap();
            packed
        };
        let mut place = |place: [u16; 4], kind: i32, data: &[u8]| {
            let mut bytes: Vec<u8> = place.iter().flat_map(|n| n.to_be_bytes()).collect();
            bytes.extend(kind.to_be_bytes());
            if kind == ZRLE {
                let packed = pack(data);
                bytes.extend((packed.len() as u32).to_be_bytes());
                bytes.extend(packed);
            } else {
                bytes.extend(data);
            }
            bytes
        };
        let red = [1, 200, 0, 0];
        let green = [1, 0, 200, 0];
        let mut update = vec![0, 0, 0, 3];
        update.extend(place([0, 0, 10, 10], ZRLE, &red));
        update.extend(place([10, 0, 10, 10], ZRLE, &green));
        update.extend(place([20, 0, 20, 10], COPY, &[0, 0, 0, 0]));
        far.write_all(&update).await.unwrap();
        let mut asked = [0; 10];
        far.read_exact(&mut asked).await.unwrap();
        assert_eq!(asked, [3, 1, 0, 0, 0, 0, 0, 100, 0, 50]);
        let frame = link.screen.frame("test").await;
        let start = frame.len() - 100 * 50 * 4;
        let pixel = |x: usize| frame[start + x * 4..start + x * 4 + 4].to_vec();
        assert_eq!(pixel(5), [200, 0, 0, 255]);
        assert_eq!(pixel(15), [0, 200, 0, 255]);
        assert_eq!(pixel(25), [200, 0, 0, 255]);
        assert_eq!(pixel(35), [0, 200, 0, 255]);
        assert_eq!(pixel(45), [0, 0, 0, 255]);

        let mut update = vec![0, 0, 0xff, 0xff];
        update.extend(place(
            [1, 1, 2, 1],
            CURSOR,
            &[9, 9, 9, 0, 8, 8, 8, 0, 0b0100_0000],
        ));
        update.extend(place([0, 0, 60, 40], DESKTOP_SIZE, &[]));
        update.extend(place([0; 4], LAST, &[]));
        far.write_all(&update).await.unwrap();
        // The whole new desktop, because its size changed.
        far.read_exact(&mut asked).await.unwrap();
        assert_eq!(asked, [3, 0, 0, 0, 0, 0, 0, 60, 0, 40]);
        assert_eq!(link.screen.size(), (60, 40));

        tx.send(Request::Screen(vec![Event::Copied("a\r\n€".into())]))
            .await
            .unwrap_or_else(|_| panic!("closed"));
        let mut copied = [0; 11];
        far.read_exact(&mut copied).await.unwrap();
        assert_eq!(copied, [6, 0, 0, 0, 0, 0, 0, 3, b'a', b'\n', b'?']);

        drop(far);
        let ended = tokio::time::timeout(Duration::from_secs(5), running).await;
        ended.unwrap().unwrap().unwrap();
    }

    #[tokio::test]
    async fn sign_in_problems_are_explained() {
        let attempt = async |password: Option<&str>, accept: bool| {
            let (client, mut far) = duplex(1 << 16);
            let (reader, writer) = split(client);
            let served = tokio::spawn(async move { server(&mut far, accept).await });
            let result = greet(reader, writer, password, false).await;
            served.abort();
            result.err().unwrap().to_string()
        };
        assert_eq!(attempt(None, true).await, NEEDS_PASSWORD);
        assert!(attempt(Some("other"), true).await.ends_with(": wrong"));

        let (client, mut far) = duplex(100);
        let (reader, writer) = split(client);
        far.write_all(b"SSH-2.0-OpenSSH_9.9\r\n").await.unwrap();
        let error = greet(reader, writer, None, false).await.err().unwrap();
        assert!(error.to_string().contains("not a VNC server"));
    }
}

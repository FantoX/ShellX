//! Remote desktops as the page sees them: a picture that changes in places, and the
//! mouse and keyboard on the way back. `rdp` and `vnc` speak to the servers.
use crate::Result;
use serde_json::{Value, json};
use std::sync::{
    Arc, Mutex, MutexGuard,
    atomic::{AtomicUsize, Ordering},
};
use tokio::sync::{
    Notify,
    mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel},
};

/// Larger than any real desktop. A server must not make ShellX reserve all memory.
const MAX_PIXELS: usize = 64 * 1024 * 1024;
/// More changed places than this are sent as one.
const MAX_AREAS: usize = 48;
const MAX_EVENTS: usize = 512;
/// Longer text stays on the computer where it was copied.
pub const MAX_TEXT: usize = 4 * 1024 * 1024;
/// Enough for the longest text and everything around it.
const MAX_WAITING: usize = 4 * MAX_TEXT;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Area {
    pub x: usize,
    pub y: usize,
    pub width: usize,
    pub height: usize,
}
impl Area {
    pub fn new(x: usize, y: usize, width: usize, height: usize) -> Self {
        Self {
            x,
            y,
            width,
            height,
        }
    }
    fn contains(&self, other: &Self) -> bool {
        self.x <= other.x
            && self.y <= other.y
            && self.x + self.width >= other.x + other.width
            && self.y + self.height >= other.y + other.height
    }
    fn with(&self, other: &Self) -> Self {
        let (x, y) = (self.x.min(other.x), self.y.min(other.y));
        let right = (self.x + self.width).max(other.x + other.width);
        let bottom = (self.y + self.height).max(other.y + other.height);
        Self::new(x, y, right - x, bottom - y)
    }
}

/// The mouse pointer of the server.
#[derive(Clone, Default, PartialEq)]
pub enum Cursor {
    #[default]
    Default,
    Hidden,
    Image {
        width: u16,
        height: u16,
        x: u16,
        y: u16,
        /// RGBA, without colors multiplied by the transparency.
        pixels: Vec<u8>,
    },
}

#[derive(Default)]
struct Picture {
    width: usize,
    height: usize,
    /// RGBA, always opaque.
    pixels: Vec<u8>,
    changed: Vec<Area>,
    cursor: Cursor,
    cursor_changed: bool,
    viewer: String,
}
impl Picture {
    fn everything(&self) -> Area {
        Area::new(0, 0, self.width, self.height)
    }
    fn check(&self, area: &Area) -> Result<()> {
        let fits = |at: usize, length: usize, limit: usize| {
            at.checked_add(length).is_some_and(|end| end <= limit)
        };
        if fits(area.x, area.width, self.width) && fits(area.y, area.height, self.height) {
            return Ok(());
        }
        Err("The server sent a picture outside of its desktop.".into())
    }
    fn mark(&mut self, area: Area) {
        if area.width == 0 || area.height == 0 || self.changed.iter().any(|a| a.contains(&area)) {
            return;
        }
        self.changed.retain(|a| !area.contains(a));
        self.changed.push(area);
        // Places that overlap can add up to much more than the whole desktop.
        let size = |a: &Area| a.width * a.height;
        let total: usize = self.changed.iter().map(size).sum();
        if self.changed.len() > MAX_AREAS || total > size(&self.everything()) {
            let all = self.changed.drain(..).reduce(|a, b| a.with(&b));
            self.changed.extend(all);
        }
    }
    /// What the page draws: the length of the description, the description, then the
    /// pixels of every place and of the pointer in the same order.
    fn message(&mut self) -> Vec<u8> {
        let areas = std::mem::take(&mut self.changed);
        let cursor = std::mem::take(&mut self.cursor_changed).then(|| match &self.cursor {
            Cursor::Default => json!({"kind":"default"}),
            Cursor::Hidden => json!({"kind":"hidden"}),
            Cursor::Image {
                width,
                height,
                x,
                y,
                ..
            } => json!({"kind":"image","width":width,"height":height,"x":x,"y":y}),
        });
        let about = json!({"width":self.width,"height":self.height,"cursor":cursor,
            "areas":areas.iter().map(|a| [a.x, a.y, a.width, a.height]).collect::<Vec<_>>()});
        let about = about.to_string();
        let size: usize = areas.iter().map(|a| a.width * a.height * 4).sum();
        let mut message = Vec::with_capacity(4 + about.len() + size);
        message.extend((about.len() as u32).to_le_bytes());
        message.extend(about.as_bytes());
        for area in &areas {
            for row in area.y..area.y + area.height {
                let from = (row * self.width + area.x) * 4;
                message.extend(&self.pixels[from..from + area.width * 4]);
            }
        }
        if let (Some(_), Cursor::Image { pixels, .. }) = (cursor, &self.cursor) {
            message.extend(pixels);
        }
        message
    }
}

#[derive(Default)]
pub struct Screen {
    picture: Mutex<Picture>,
    news: Notify,
}
impl Screen {
    fn picture(&self) -> MutexGuard<'_, Picture> {
        self.picture.lock().unwrap_or_else(|e| e.into_inner())
    }
    /// Starts an empty desktop. The server draws it from scratch.
    pub fn resize(&self, width: usize, height: usize) -> Result<()> {
        let count = width.checked_mul(height).filter(|n| *n <= MAX_PIXELS);
        let count = count.ok_or("The desktop of the server is too large for ShellX.")?;
        let mut picture = self.picture();
        picture.width = width;
        picture.height = height;
        picture.pixels = [0, 0, 0, 255].repeat(count);
        picture.changed.clear();
        let all = picture.everything();
        picture.mark(all);
        drop(picture);
        self.news.notify_waiters();
        Ok(())
    }
    #[cfg(test)]
    pub fn size(&self) -> (usize, usize) {
        let picture = self.picture();
        (picture.width, picture.height)
    }
    /// Draws RGBA pixels. A row of them starts every `stride` bytes.
    pub fn draw(&self, area: Area, pixels: &[u8], stride: usize) -> Result<()> {
        if area.width == 0 || area.height == 0 {
            return Ok(());
        }
        let mut picture = self.picture();
        picture.check(&area)?;
        let length = area.width * 4;
        if stride < length || pixels.len() < stride * (area.height - 1) + length {
            return Err("The server sent an incomplete picture.".into());
        }
        let width = picture.width;
        for (row, source) in pixels.chunks(stride).take(area.height).enumerate() {
            let at = ((area.y + row) * width + area.x) * 4;
            let target = &mut picture.pixels[at..at + length];
            target.copy_from_slice(&source[..length]);
            for alpha in target.iter_mut().skip(3).step_by(4) {
                *alpha = 255;
            }
        }
        picture.mark(area);
        drop(picture);
        self.news.notify_waiters();
        Ok(())
    }
    /// Moves a part of the picture that is already there.
    pub fn shift(&self, from_x: usize, from_y: usize, area: Area) -> Result<()> {
        let mut picture = self.picture();
        picture.check(&area)?;
        picture.check(&Area::new(from_x, from_y, area.width, area.height))?;
        let (width, length) = (picture.width, area.width * 4);
        // The two places can overlap. The row that is overwritten last moves last.
        for row in 0..area.height {
            let row = if area.y > from_y {
                area.height - 1 - row
            } else {
                row
            };
            let from = ((from_y + row) * width + from_x) * 4;
            let to = ((area.y + row) * width + area.x) * 4;
            picture.pixels.copy_within(from..from + length, to);
        }
        picture.mark(area);
        drop(picture);
        self.news.notify_waiters();
        Ok(())
    }
    pub fn point(&self, cursor: Cursor) {
        let mut picture = self.picture();
        if picture.cursor != cursor {
            picture.cursor = cursor;
            picture.cursor_changed = true;
            drop(picture);
            self.news.notify_waiters();
        }
    }
    /// Waits for something new. A viewer that was not there before gets everything,
    /// and the one before it gets nothing more.
    pub async fn frame(&self, viewer: &str) -> Vec<u8> {
        {
            let mut picture = self.picture();
            if picture.viewer != viewer {
                picture.viewer = viewer.into();
                picture.changed.clear();
                let all = picture.everything();
                picture.mark(all);
                picture.cursor_changed = true;
                self.news.notify_waiters();
            }
        }
        loop {
            let news = self.news.notified();
            tokio::pin!(news);
            news.as_mut().enable();
            {
                let mut picture = self.picture();
                if picture.viewer != viewer {
                    return vec![];
                }
                if picture.width > 0 && (!picture.changed.is_empty() || picture.cursor_changed) {
                    return picture.message();
                }
            }
            news.await;
        }
    }
}

/// What ShellX still has to send. A server that stops reading must not fill the memory.
#[derive(Clone)]
pub struct Outbox {
    tx: UnboundedSender<Vec<u8>>,
    waiting: Arc<AtomicUsize>,
}
pub struct Outgoing {
    rx: UnboundedReceiver<Vec<u8>>,
    waiting: Arc<AtomicUsize>,
}
pub fn outbox() -> (Outbox, Outgoing) {
    let (tx, rx) = unbounded_channel();
    let waiting = Arc::new(AtomicUsize::new(0));
    let outbox = Outbox {
        tx,
        waiting: waiting.clone(),
    };
    (outbox, Outgoing { rx, waiting })
}
impl Outbox {
    pub fn send(&self, bytes: Vec<u8>) -> Result<()> {
        let length = bytes.len();
        if self.waiting.fetch_add(length, Ordering::AcqRel) + length > MAX_WAITING {
            return Err("The server stopped reading what ShellX sends.".into());
        }
        let sent = self.tx.send(bytes);
        sent.map_err(|_| "The connection is closed.".into())
    }
}
impl Outgoing {
    pub async fn next(&mut self) -> Option<Vec<u8>> {
        let bytes = self.rx.recv().await?;
        self.waiting.fetch_sub(bytes.len(), Ordering::AcqRel);
        Some(bytes)
    }
}

/// How large a desktop the person sees, in real pixels, and how much larger than
/// usual the screen shows everything, in percent.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Size {
    pub width: u16,
    pub height: u16,
    pub scale: u16,
}
impl Size {
    pub fn read(value: &Value) -> Result<Self> {
        let number = |key: &str, least: u64, most: u64| {
            let number = value[key].as_u64().filter(|n| (least..=most).contains(n));
            Ok::<_, crate::Error>(number.ok_or("Invalid desktop size")? as u16)
        };
        Ok(Self {
            // Windows only makes desktops of these sizes, with an even width.
            width: number("width", 200, 8192)? & !1,
            height: number("height", 200, 8192)?,
            scale: number("scale", 100, 500)?,
        })
    }
}

/// Checks the desktop settings of a profile.
pub fn clean(settings: &Value) -> Result<Value> {
    let size = match settings["size"].as_str() {
        None if settings["size"].is_null() => "fit",
        Some(
            size @ ("fit" | "1024x768" | "1280x720" | "1366x768" | "1600x900" | "1920x1080"
            | "2560x1440" | "3840x2160"),
        ) => size,
        _ => return Err("Invalid desktop settings".into()),
    };
    Ok(json!({"size":size,"clipboard":settings["clipboard"] != false}))
}

#[derive(Clone, Debug, PartialEq)]
pub enum Event {
    Move {
        x: u16,
        y: u16,
    },
    Button {
        button: u8,
        down: bool,
    },
    /// 120 is one step of a usual mouse wheel, up or to the right.
    Wheel {
        vertical: bool,
        amount: i16,
    },
    /// The place of a key on the keyboard, and what it means on this computer.
    Key {
        code: String,
        key: String,
        down: bool,
    },
    Locks {
        scroll: bool,
        num: bool,
        caps: bool,
    },
    /// Nothing is held down any more, because the person went to another window.
    Release,
    Resize(Size),
    /// What was copied on this computer.
    Copied(String),
}

/// Reads what the page sent. Without `copied`, the clipboard is not shared.
pub fn events(list: &Value, copied: impl Fn() -> Option<String>) -> Result<Vec<Event>> {
    let list = list.as_array().filter(|list| list.len() <= MAX_EVENTS);
    let mut events = vec![];
    for event in list.ok_or("Invalid input")? {
        let flag = |key: &str| event[key].as_bool().ok_or("Invalid input");
        let place = |key: &str| {
            let at = event[key].as_u64().and_then(|n| u16::try_from(n).ok());
            at.ok_or("Invalid input")
        };
        let text = |key: &str, limit: usize| {
            let text = event[key].as_str().filter(|text| text.len() <= limit);
            Ok::<_, crate::Error>(text.ok_or("Invalid input")?.to_owned())
        };
        events.push(match event["type"].as_str().unwrap_or("") {
            "move" => Event::Move {
                x: place("x")?,
                y: place("y")?,
            },
            "button" => Event::Button {
                button: place("button")?.min(5) as u8,
                down: flag("down")?,
            },
            "wheel" => Event::Wheel {
                vertical: flag("vertical")?,
                amount: event["amount"]
                    .as_i64()
                    .ok_or("Invalid input")?
                    .clamp(-255, 255) as i16,
            },
            "key" => Event::Key {
                code: text("code", 32)?,
                key: text("key", 32)?,
                down: flag("down")?,
            },
            "locks" => Event::Locks {
                scroll: flag("scroll")?,
                num: flag("num")?,
                caps: flag("caps")?,
            },
            "release" => Event::Release,
            "resize" => Event::Resize(Size::read(event)?),
            "clipboard" => match copied().filter(|t| !t.is_empty() && t.len() <= MAX_TEXT) {
                Some(text) => Event::Copied(text),
                None => continue,
            },
            _ => return Err("Invalid input".into()),
        });
    }
    Ok(events)
}

/// Keeps what was copied on the server on this computer too.
pub fn keep(text: String) {
    tokio::task::spawn_blocking(move || {
        // Another program may hold the clipboard. The next copy will work.
        let _ = crate::desktop::copy(&text);
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// Reads a message the way the page does.
    fn read(message: &[u8]) -> (Value, Vec<Vec<u8>>) {
        let length = u32::from_le_bytes(message[..4].try_into().unwrap()) as usize;
        let about: Value = serde_json::from_slice(&message[4..4 + length]).unwrap();
        let mut rest = &message[4 + length..];
        let mut parts = vec![];
        for area in about["areas"].as_array().unwrap() {
            let size = area[2].as_u64().unwrap() * area[3].as_u64().unwrap() * 4;
            let (part, after) = rest.split_at(size as usize);
            parts.push(part.to_vec());
            rest = after;
        }
        parts.push(rest.to_vec());
        (about, parts)
    }

    #[tokio::test]
    async fn only_changes_travel() {
        let screen = Screen::default();
        screen.resize(4, 3).unwrap();
        let (about, parts) = read(&screen.frame("a").await);
        assert_eq!(about["areas"], json!([[0, 0, 4, 3]]));
        assert_eq!(about["cursor"], json!({"kind":"default"}));
        assert_eq!(parts[0], [0, 0, 0, 255].repeat(12));

        // Two pixels of three rows, taken from a wider source without transparency.
        let source: Vec<u8> = (0..36).map(|n| n as u8).collect();
        screen.draw(Area::new(1, 0, 2, 3), &source, 12).unwrap();
        let (about, parts) = read(&screen.frame("a").await);
        assert_eq!(about["areas"], json!([[1, 0, 2, 3]]));
        assert_eq!(about["cursor"], Value::Null);
        assert_eq!(parts[0][..8], [0, 1, 2, 255, 4, 5, 6, 255]);
        assert_eq!(parts[0][16..], [24, 25, 26, 255, 28, 29, 30, 255]);

        // Nothing new, so the next one waits.
        let wait = Duration::from_millis(20);
        assert!(tokio::time::timeout(wait, screen.frame("a")).await.is_err());
        let image = Cursor::Image {
            width: 1,
            height: 1,
            x: 0,
            y: 0,
            pixels: vec![9, 8, 7, 6],
        };
        let (message, ()) = tokio::join!(screen.frame("a"), async { screen.point(image) });
        let (about, parts) = read(&message);
        assert_eq!(about["areas"], json!([]));
        assert_eq!(about["cursor"]["kind"], "image");
        assert_eq!(parts[0], [9, 8, 7, 6]);
    }

    #[tokio::test]
    async fn a_new_view_starts_with_everything() {
        let screen = Screen::default();
        screen.resize(2, 2).unwrap();
        screen.frame("a").await;
        let (first, second) = tokio::join!(screen.frame("a"), screen.frame("b"));
        assert!(first.is_empty());
        assert_eq!(read(&second).0["areas"], json!([[0, 0, 2, 2]]));
    }

    #[test]
    fn places_outside_are_refused() {
        let screen = Screen::default();
        assert!(screen.resize(65535, 65535).is_err());
        screen.resize(4, 4).unwrap();
        let pixels = [1; 64];
        assert!(screen.draw(Area::new(2, 0, 3, 1), &pixels, 12).is_err());
        assert!(
            screen
                .draw(Area::new(0, 0, 4, 4), &pixels[..60], 16)
                .is_err()
        );
        assert!(
            screen
                .draw(Area::new(usize::MAX, 0, 2, 1), &pixels, 8)
                .is_err()
        );
        assert!(screen.shift(3, 0, Area::new(0, 0, 2, 1)).is_err());
        assert!(screen.draw(Area::new(9, 9, 0, 0), &[], 0).is_ok());
    }

    #[test]
    fn overlapping_parts_move_whole() {
        let screen = Screen::default();
        let row = |n: u8| [n, n, n, 255].repeat(2);
        for (from, to, expected) in [(0, 1, [1, 1, 2, 4]), (1, 0, [2, 3, 3, 4])] {
            screen.resize(2, 4).unwrap();
            let pixels: Vec<u8> = (1..=4).flat_map(row).collect();
            screen.draw(Area::new(0, 0, 2, 4), &pixels, 8).unwrap();
            screen.shift(0, from, Area::new(0, to, 2, 2)).unwrap();
            let expected: Vec<u8> = expected.into_iter().flat_map(row).collect();
            assert_eq!(screen.picture().pixels, expected);
        }
    }

    #[test]
    fn many_changes_become_one() {
        let screen = Screen::default();
        screen.resize(200, 2).unwrap();
        screen.picture().changed.clear();
        for x in 0..=MAX_AREAS {
            screen.draw(Area::new(x * 2, 0, 1, 1), &[0; 4], 4).unwrap();
        }
        let changed = &screen.picture().changed;
        assert_eq!(changed[..], [Area::new(0, 0, MAX_AREAS * 2 + 1, 1)]);
    }

    #[test]
    fn overlapping_changes_never_exceed_the_desktop() {
        let screen = Screen::default();
        screen.resize(100, 100).unwrap();
        screen.picture().changed.clear();
        for at in 0..8 {
            screen
                .draw(Area::new(at, 0, 90, 100), &[9; 90 * 100 * 4], 360)
                .unwrap();
            let changed = &screen.picture().changed;
            let total: usize = changed.iter().map(|a| a.width * a.height).sum();
            assert!(total <= 100 * 100, "{total}");
        }
    }
    #[tokio::test]
    async fn a_server_that_stops_reading_ends_the_session() {
        let (out, mut waiting) = outbox();
        out.send(vec![0; MAX_WAITING]).unwrap();
        assert!(out.send(vec![0; 1]).is_err());
        let (out, mut read) = outbox();
        for _ in 0..3 {
            out.send(vec![0; MAX_WAITING]).unwrap();
            assert_eq!(read.next().await.unwrap().len(), MAX_WAITING);
        }
        drop(out);
        assert!(read.next().await.is_none() && waiting.next().await.is_some());
    }
    #[test]
    fn input_is_checked() {
        let none = || None;
        let list = json!([{"type":"move","x":3,"y":4},{"type":"wheel","vertical":true,"amount":-900},
            {"type":"key","code":"KeyA","key":"a","down":true},{"type":"clipboard"},{"type":"release"}]);
        let read = events(&list, none).unwrap();
        assert_eq!(read[0], Event::Move { x: 3, y: 4 });
        let amount = -255;
        let vertical = true;
        assert_eq!(read[1], Event::Wheel { vertical, amount });
        assert_eq!(read[3], Event::Release);
        let shared = events(&list, || Some("text".into())).unwrap();
        assert_eq!(shared[3], Event::Copied("text".into()));
        for wrong in [
            json!({}),
            json!([{"type":"move","x":-1,"y":0}]),
            json!([{"type":"key","code":"KeyA","key":"a".repeat(33),"down":true}]),
            json!([{"type":"resize","width":100,"height":600,"scale":100}]),
            json!([{"type":"other"}]),
            json!(vec![json!({"type":"release"}); MAX_EVENTS + 1]),
        ] {
            assert!(events(&wrong, none).is_err(), "{wrong}");
        }
        let size = Size::read(&json!({"width":1001,"height":700,"scale":150})).unwrap();
        assert_eq!((size.width, size.height, size.scale), (1000, 700, 150));
    }

    #[test]
    fn settings_are_checked() {
        let usual = json!({"size":"fit","clipboard":true});
        assert_eq!(clean(&Value::Null).unwrap(), usual);
        let own = json!({"size":"1920x1080","clipboard":false,"other":1});
        assert_eq!(
            clean(&own).unwrap(),
            json!({"size":"1920x1080","clipboard":false})
        );
        assert!(clean(&json!({"size":"9x9"})).is_err());
    }
}

//! Output batching and flow control between a transport and the webview.
//!
//! Every Tauri event runs a script in the page, so one event per network read
//! floods the UI thread. Reads collect here instead. The page acknowledges each
//! batch, which keeps the number of unread events small.
use serde_json::{Value, json};
use std::{
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{
    sync::Notify,
    time::{sleep, timeout},
};

pub type Sink = Arc<dyn Fn(&str, Value) + Send + Sync>;

/// Each batch costs a few milliseconds of round trips, whatever its size. With 64 KiB,
/// heavy output took 60 % longer and most of the time went into those.
const BATCH: usize = 512 * 1024;
const CREDITS: u32 = 4;
/// A transport stops reading above this, so the remote program is slowed down
/// instead of ShellX buffering without limit.
const HIGH_WATER: usize = 1024 * 1024;
/// Later output waits this long so that small writes share one event. The first
/// write after a quiet period goes out at once.
const FRAME: Duration = Duration::from_millis(5);
/// A reloaded page never acknowledges what the old page received.
const ACK_GRACE: Duration = Duration::from_secs(1);

#[derive(Default)]
struct State {
    pending: Vec<u8>,
    unacked: u32,
    closed: bool,
    finished: bool,
}

#[derive(Default)]
pub struct Flow {
    state: Mutex<State>,
    data: Notify,
    room: Notify,
    acked: Notify,
    done: Notify,
}

impl Flow {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
    pub fn append(&self, bytes: &[u8]) {
        self.lock().pending.extend_from_slice(bytes);
        self.data.notify_one();
    }
    /// What a test would read on the screen.
    #[cfg(test)]
    pub fn take(&self) -> String {
        String::from_utf8(std::mem::take(&mut self.lock().pending)).unwrap()
    }
    pub fn full(&self) -> bool {
        self.lock().pending.len() >= HIGH_WATER
    }
    /// Resolves once the transport may read again. One waiter per terminal.
    pub async fn room(&self) {
        while self.full() {
            self.room.notified().await;
        }
    }
    pub fn ack(&self) {
        let mut state = self.lock();
        state.unacked = state.unacked.saturating_sub(1);
        self.acked.notify_one();
    }
    /// Delivers what is left, so a later status event cannot overtake output.
    pub async fn finish(&self) {
        self.lock().closed = true;
        self.data.notify_one();
        while !self.lock().finished {
            self.done.notified().await;
        }
    }
    pub async fn pump(self: Arc<Self>, sink: Sink, live: Arc<AtomicBool>) {
        loop {
            let (empty, closed) = {
                let state = self.lock();
                (state.pending.is_empty(), state.closed)
            };
            if empty {
                if closed {
                    break;
                }
                self.data.notified().await;
                continue;
            }
            if live.load(Ordering::Acquire) {
                self.credit().await;
            }
            let (text, backlog, stalled) = {
                let mut state = self.lock();
                let limit = state.pending.len().min(BATCH);
                let end = match complete(&state.pending[..limit]) {
                    0 if state.closed => limit,
                    // At the very end there is nothing left to complete it.
                    end if state.closed && limit == state.pending.len() => end.max(limit),
                    end => end,
                };
                let text = String::from_utf8_lossy(&state.pending[..end]).into_owned();
                state.pending.drain(..end);
                if end > 0 {
                    state.unacked += 1;
                }
                (text, state.pending.len() >= BATCH / 2, end == 0)
            };
            self.room.notify_one();
            if stalled {
                // Only part of one character has arrived.
                self.data.notified().await;
                continue;
            }
            sink("terminal:data", json!({ "data": text }));
            if !backlog {
                sleep(FRAME).await;
            }
        }
        self.lock().finished = true;
        self.done.notify_one();
    }
    async fn credit(&self) {
        while self.lock().unacked >= CREDITS {
            if timeout(ACK_GRACE, self.acked.notified()).await.is_err() {
                self.lock().unacked = 0;
            }
        }
    }
}

/// Length without a trailing, still incomplete UTF-8 character.
fn complete(bytes: &[u8]) -> usize {
    for back in 1..=bytes.len().min(3) {
        let at = bytes.len() - back;
        let width = match bytes[at] {
            0x80..=0xbf => continue,
            0xc2..=0xdf => 2,
            0xe0..=0xef => 3,
            0xf0..=0xf4 => 4,
            _ => 1,
        };
        return if width > back { at } else { bytes.len() };
    }
    bytes.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn capture() -> (Sink, Arc<Mutex<Vec<String>>>) {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let copy = seen.clone();
        let sink: Sink = Arc::new(move |_, v: Value| {
            copy.lock()
                .unwrap()
                .push(v["data"].as_str().unwrap().into());
        });
        (sink, seen)
    }

    #[test]
    fn incomplete_characters_wait() {
        assert_eq!(complete("ab\u{1f642}".as_bytes()), 6);
        for cut in 1..4 {
            assert_eq!(complete(&"ab\u{1f642}".as_bytes()[..2 + cut]), 2);
        }
        assert_eq!(complete(&[0xff]), 1);
        assert_eq!(complete(&[b'a', 0x80, 0x80, 0x80]), 4);
        assert_eq!(complete(&[]), 0);
    }

    #[tokio::test]
    async fn split_utf8_and_eof() {
        let (sink, seen) = capture();
        let flow = Arc::new(Flow::default());
        let pump = tokio::spawn(flow.clone().pump(sink, Arc::new(AtomicBool::new(true))));
        for b in "a\u{1f642}b".as_bytes() {
            flow.append(&[*b]);
            tokio::task::yield_now().await;
        }
        flow.append(&[0xe2]);
        flow.finish().await;
        pump.await.unwrap();
        assert_eq!(seen.lock().unwrap().concat(), "a\u{1f642}b\u{fffd}");
    }

    #[tokio::test]
    async fn waits_for_acknowledgement_and_loses_nothing() {
        let (sink, seen) = capture();
        let flow = Arc::new(Flow::default());
        let pump = tokio::spawn(flow.clone().pump(sink, Arc::new(AtomicBool::new(true))));
        let total = BATCH * 12;
        flow.append(&vec![b'x'; total]);
        sleep(Duration::from_millis(200)).await;
        assert_eq!(seen.lock().unwrap().len(), CREDITS as usize);
        flow.ack();
        sleep(Duration::from_millis(100)).await;
        assert_eq!(seen.lock().unwrap().len(), CREDITS as usize + 1);
        // A page that never answers again only slows delivery down.
        timeout(Duration::from_secs(5), flow.finish())
            .await
            .unwrap();
        pump.await.unwrap();
        assert_eq!(
            seen.lock().unwrap().iter().map(String::len).sum::<usize>(),
            total
        );
    }

    #[tokio::test]
    async fn small_writes_share_events() {
        let (sink, seen) = capture();
        let flow = Arc::new(Flow::default());
        let pump = tokio::spawn(flow.clone().pump(sink, Arc::new(AtomicBool::new(true))));
        for _ in 0..500 {
            flow.append(b"line\r\n");
        }
        flow.finish().await;
        pump.await.unwrap();
        let seen = seen.lock().unwrap();
        assert!(seen.len() < 5, "{} events", seen.len());
        assert_eq!(seen.concat().len(), 3000);
    }
}

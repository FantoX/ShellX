//! A small remote desktop server for the tests: a blue desktop with a red square.
//! It writes what it receives as lines of JSON.
//!
//!     cargo run --example rdp-server -- <user> <password> [tls]
use ironrdp::{
    cliprdr::{
        backend::{ClipboardMessage, CliprdrBackend, CliprdrBackendFactory},
        pdu::{
            ClipboardFormat, ClipboardFormatId, ClipboardGeneralCapabilityFlags,
            FileContentsRequest, FileContentsResponse, FormatDataRequest, FormatDataResponse,
            LockDataId, OwnedFormatDataResponse,
        },
    },
    connector::DesktopSize,
    displaycontrol::pdu::DisplayControlMonitorLayout,
};
use ironrdp_server::{
    BitmapUpdate, CliprdrServerFactory, Credentials, DisplayContext, DisplayUpdate, KeyboardEvent,
    MouseEvent, PixelFormat, RGBAPointer, RdpServer, RdpServerDisplay, RdpServerDisplayUpdates,
    RdpServerInputHandler, ServerEvent, ServerEventSender, ServerResult, TlsIdentityCtx,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::VecDeque,
    num::{NonZeroU16, NonZeroUsize},
    sync::{Arc, Mutex},
};
use tokio::sync::{Notify, mpsc::UnboundedSender};

/// What the server says when somebody pastes from it.
pub const COPIED: &str = "from the server: größe €\r\nsecond line";
pub const BLUE: [u8; 4] = [20, 60, 200, 255];
pub const RED: [u8; 4] = [220, 30, 30, 255];
pub const GREEN: [u8; 4] = [30, 200, 60, 255];

type Report = Arc<dyn Fn(Value) + Send + Sync>;
#[derive(Clone)]
struct Desktop {
    report: Report,
    size: Arc<Mutex<DesktopSize>>,
    updates: Arc<(Mutex<VecDeque<DisplayUpdate>>, Notify)>,
    events: Arc<Mutex<Option<UnboundedSender<ServerEvent>>>>,
    lost: Arc<Notify>,
}
impl Desktop {
    fn push(&self, update: DisplayUpdate) {
        self.updates.0.lock().unwrap().push_back(update);
        self.updates.1.notify_one();
    }
    fn tell(&self, message: ClipboardMessage) {
        if let Some(events) = &*self.events.lock().unwrap() {
            let _ = events.send(ServerEvent::Clipboard(message));
        }
    }
}

fn square(x: u16, y: u16, width: u16, height: u16, color: [u8; 4]) -> DisplayUpdate {
    let count = usize::from(width) * usize::from(height);
    DisplayUpdate::Bitmap(BitmapUpdate {
        x,
        y,
        width: NonZeroU16::new(width).unwrap(),
        height: NonZeroU16::new(height).unwrap(),
        format: PixelFormat::RgbA32,
        data: color.repeat(count).into(),
        stride: NonZeroUsize::new(usize::from(width) * 4).unwrap(),
    })
}

struct Updates(Desktop);
#[async_trait::async_trait]
impl RdpServerDisplayUpdates for Updates {
    async fn next_update(&mut self) -> ServerResult<Option<DisplayUpdate>> {
        loop {
            let next = self.0.updates.0.lock().unwrap().pop_front();
            if let Some(update) = next {
                return Ok(Some(update));
            }
            self.0.updates.1.notified().await;
        }
    }
}
#[async_trait::async_trait]
impl RdpServerDisplay for Desktop {
    async fn size(&mut self) -> DesktopSize {
        *self.size.lock().unwrap()
    }
    async fn request_initial_size(&mut self, wanted: DesktopSize) -> DesktopSize {
        (self.report)(json!({"size":[wanted.width, wanted.height]}));
        *self.size.lock().unwrap() = wanted;
        wanted
    }
    async fn updates(
        &mut self,
        _: DisplayContext,
    ) -> ServerResult<Box<dyn RdpServerDisplayUpdates>> {
        let size = self.size().await;
        self.updates.0.lock().unwrap().clear();
        self.push(square(0, 0, size.width, size.height, BLUE));
        self.push(square(64, 64, 64, 64, RED));
        self.push(DisplayUpdate::RGBAPointer(RGBAPointer {
            cache_index: 0,
            width: 32,
            height: 32,
            hot_x: 3,
            hot_y: 5,
            data: [40, 50, 60, 255].repeat(32 * 32),
        }));
        Ok(Box::new(Updates(self.clone())))
    }
    fn request_layout(&mut self, layout: DisplayControlMonitorLayout) {
        let (width, height) = layout.monitors()[0].dimensions();
        (self.report)(json!({"resize":[width, height]}));
        let size = DesktopSize {
            width: width as u16,
            height: height as u16,
        };
        *self.size.lock().unwrap() = size;
        self.push(DisplayUpdate::Resize(size));
    }
}
impl RdpServerInputHandler for Desktop {
    fn keyboard(&mut self, event: KeyboardEvent) {
        (self.report)(json!({"key":format!("{event:?}")}));
        match event {
            // G draws something, so a test can see that the key arrived.
            KeyboardEvent::Pressed { code: 0x22, .. } => self.push(square(256, 64, 64, 64, GREEN)),
            // C copies something on the server.
            KeyboardEvent::Pressed { code: 0x2E, .. } => {
                let text = vec![ClipboardFormat::new(ClipboardFormatId::CF_UNICODETEXT)];
                self.tell(ClipboardMessage::SendInitiateCopy(text));
            }
            // L loses the connection, as if somebody pulled the cable.
            KeyboardEvent::Pressed { code: 0x26, .. } => self.lost.notify_one(),
            _ => (),
        }
    }
    fn mouse(&mut self, event: MouseEvent) {
        (self.report)(json!({"mouse":format!("{event:?}")}));
    }
}

impl std::fmt::Debug for Desktop {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Desktop")
    }
}
ironrdp::core::impl_as_any!(Desktop);
impl CliprdrBackend for Desktop {
    fn temporary_directory(&self) -> &str {
        ""
    }
    fn client_capabilities(&self) -> ClipboardGeneralCapabilityFlags {
        ClipboardGeneralCapabilityFlags::empty()
    }
    fn on_ready(&mut self) {}
    fn on_request_format_list(&mut self) {}
    fn on_process_negotiated_capabilities(&mut self, _: ClipboardGeneralCapabilityFlags) {}
    fn on_remote_copy(&mut self, formats: &[ClipboardFormat]) {
        let text = ClipboardFormatId::CF_UNICODETEXT;
        if formats.iter().any(|format| format.id() == text) {
            self.tell(ClipboardMessage::SendInitiatePaste(text));
        }
    }
    fn on_format_data_request(&mut self, _: FormatDataRequest) {
        let answer = OwnedFormatDataResponse::new_unicode_string(COPIED);
        self.tell(ClipboardMessage::SendFormatData(answer));
    }
    fn on_format_data_response(&mut self, response: FormatDataResponse<'_>) {
        (self.report)(json!({"clipboard":response.to_unicode_string().ok()}));
    }
    fn on_file_contents_request(&mut self, _: FileContentsRequest) {}
    fn on_file_contents_response(&mut self, _: FileContentsResponse<'_>) {}
    fn on_lock(&mut self, _: LockDataId) {}
    fn on_unlock(&mut self, _: LockDataId) {}
}
impl CliprdrBackendFactory for Desktop {
    fn build_cliprdr_backend(&self) -> Box<dyn CliprdrBackend> {
        Box::new(self.clone())
    }
}
impl ServerEventSender for Desktop {
    fn set_sender(&mut self, sender: UnboundedSender<ServerEvent>) {
        *self.events.lock().unwrap() = Some(sender);
    }
}
impl CliprdrServerFactory for Desktop {}

/// Serves one visitor after the other. The first report says where, and with which
/// certificate.
pub async fn serve(user: &str, password: &str, tls_only: bool, report: Report) {
    let made = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let (certificate, key) = (dir.path().join("cert.pem"), dir.path().join("key.pem"));
    std::fs::write(&certificate, made.cert.pem()).unwrap();
    std::fs::write(&key, made.signing_key.serialize_pem()).unwrap();
    let identity = TlsIdentityCtx::init_from_paths(&certificate, &key).unwrap();
    let acceptor = identity.make_acceptor().unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let digest = Sha256::digest(made.cert.der());
    let digest: Vec<_> = digest.iter().map(|byte| format!("{byte:02X}")).collect();
    report(json!({"port":address.port(),"fingerprint":digest.join(":")}));

    let desktop = Desktop {
        report: report.clone(),
        size: Arc::new(Mutex::new(DesktopSize {
            width: 1024,
            height: 768,
        })),
        updates: Arc::default(),
        events: Arc::default(),
        lost: Arc::default(),
    };
    let lost = desktop.lost.clone();
    let builder = RdpServer::builder().with_addr(address);
    // Without network level authentication it also insists on its own first size.
    let (builder, largest) = if tls_only {
        (builder.with_tls(acceptor), None)
    } else {
        let largest = DesktopSize {
            width: 8192,
            height: 8192,
        };
        (
            builder.with_hybrid(acceptor, identity.pub_key),
            Some(largest),
        )
    };
    let mut server = builder
        .with_input_handler(desktop.clone())
        .with_display_handler(desktop.clone())
        .with_honor_client_desktop_size(largest)
        .with_cliprdr_factory(Some(Box::new(desktop)))
        .build();
    server.set_credentials(Some(Credentials {
        username: user.into(),
        password: password.into(),
        domain: None,
    }));
    while let Ok((socket, _)) = listener.accept().await {
        socket.set_nodelay(true).unwrap();
        tokio::select! {
            ended = Box::pin(server.run_connection(socket)) => {
                report(json!({"ended":ended.err().map(|e| format!("{e:?}"))}));
            }
            () = lost.notified() => report(json!({"lost":true})),
        }
    }
}

#[allow(dead_code, reason = "the Rust tests only use the rest of this file")]
#[tokio::main(flavor = "current_thread")]
async fn main() {
    let mut arguments = std::env::args().skip(1);
    let user = arguments.next().expect("user");
    let password = arguments.next().expect("password");
    let tls_only = arguments.next().as_deref() == Some("tls");
    let report = |line: Value| println!("{line}");
    serve(&user, &password, tls_only, Arc::new(report)).await;
}

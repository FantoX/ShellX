//! Remote desktops over RDP, the protocol of Windows and xrdp. IronRDP speaks it.
use super::{
    Link, Request,
    screen::{self, Area, Cursor, Event, Outbox, Size},
};
use crate::{Error, Result, field, prompt};
use bytes::BytesMut;
use ironrdp::{
    cliprdr::{
        CliprdrClient,
        backend::CliprdrBackend,
        pdu::{
            ClipboardFormat, ClipboardFormatId, ClipboardGeneralCapabilityFlags,
            FileContentsRequest, FileContentsResponse, FormatDataRequest, FormatDataResponse,
            LockDataId, OwnedFormatDataResponse,
        },
    },
    connector::{
        self, BitmapConfig, ClientConnector, ConnectionResult, ConnectorError, ConnectorErrorExt,
        ConnectorErrorKind, ConnectorResult, Credentials, DesktopSize, ServerName,
        connection_activation::{ConnectionActivationFactory, ConnectionActivationState},
        sspi::generator::NetworkRequest,
    },
    core::WriteBuf,
    displaycontrol::{client::DisplayControlClient, pdu::MonitorLayoutEntry},
    dvc::DrdynvcClient,
    graphics::image_processing::PixelFormat,
    input::{Database, MouseButton, MousePosition, Operation, Scancode, WheelRotations},
    pdu::{
        gcc::{ConnectionType, KeyboardType, RdpVersion},
        geometry::InclusiveRectangle,
        input::fast_path::FastPathInputEvent,
        rdp::{
            capability_sets::{MajorPlatformType, RailSupportLevel, client_codecs_capabilities},
            client_info::{PerformanceFlags, TimezoneInfo},
        },
    },
    session::{ActiveStage, ActiveStageBuilder, ActiveStageOutput, image::DecodedImage},
    svc::SvcProcessorMessages,
};
use ironrdp_tokio::{
    Framed, FramedRead, FramedWrite, NetworkClient, StreamWrapper, TokioFramed, TokioStream,
    single_sequence_step_read,
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    pin::Pin,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::ReadHalf,
    net::TcpStream,
    sync::mpsc::{Receiver, UnboundedReceiver, UnboundedSender, unbounded_channel},
    time::timeout,
};

type Tls = ironrdp_tls::TlsStream<TcpStream>;
/// For a server that is about to change the size of its desktop.
const PATIENCE: Duration = Duration::from_secs(30);

pub enum OpenError {
    /// Nobody has confirmed this certificate yet.
    UnknownCertificate(String),
    Failed(Error),
}
impl<E: Into<Error>> From<E> for OpenError {
    fn from(error: E) -> Self {
        Self::Failed(error.into())
    }
}

pub struct Session {
    framed: TokioFramed<Tls>,
    result: Box<ConnectionResult>,
    clipboard: UnboundedReceiver<Clip>,
    /// The desktop follows the size of the tab.
    fit: bool,
    scale: u16,
}

impl Session {
    /// Signs in. The password only leaves this computer if the certificate of the
    /// server has the `trusted` fingerprint.
    pub async fn open(
        socket: TcpStream,
        p: &Value,
        trusted: Option<&str>,
    ) -> std::result::Result<Self, OpenError> {
        let _ = socket.set_nodelay(true);
        let host = field(p, "host")?;
        let fit = p["desktop"]["size"]
            .as_str()
            .is_none_or(|size| size == "fit");
        let size = wanted_size(p, fit)?;
        let (clips, clipboard) = unbounded_channel();
        let display = DisplayControlClient::new(|_| Ok(vec![]));
        let mut connector = ClientConnector::new(config(p, size)?, socket.local_addr()?)
            .with_static_channel(DrdynvcClient::new().with_dynamic_channel(display));
        if p["desktop"]["clipboard"] != false {
            connector.attach_static_channel(CliprdrClient::new(Box::new(Clips(clips))));
        }

        let mut framed = TokioFramed::new(socket);
        let upgrade = ironrdp_tokio::connect_begin(&mut framed, &mut connector)
            .await
            .map_err(explain)?;
        // Any certificate gets this far. Its fingerprint decides, before a user name
        // or password is sent. Servers usually sign their own certificates, so there
        // is nobody else to ask.
        let (tls, certificate) = ironrdp_tls::upgrade(framed.into_inner_no_leftover(), host)
            .await
            .map_err(|e| format!("The encrypted connection could not start: {e}"))?;
        let sent = tls.get_ref().peer_certificate();
        let sent = sent
            .map_err(Error::from)?
            .ok_or("The server has no certificate.")?;
        let found = fingerprint(&sent.to_der().map_err(Error::from)?);
        if trusted != Some(found.as_str()) {
            return Err(OpenError::UnknownCertificate(found));
        }
        let key = ironrdp_tls::extract_tls_server_public_key(&certificate)
            .ok_or("The certificate of the server has no usable key.")?
            .to_vec();
        let upgraded = ironrdp_tokio::mark_as_upgraded(upgrade, &mut connector);
        let mut signing_in = Framed::<SignIn>::new(tls);
        let result = ironrdp_tokio::connect_finalize(
            upgraded,
            connector,
            &mut signing_in,
            &mut NoDomainServer,
            ServerName::new(host),
            key,
            None,
        )
        .await
        .and_then(|outcome| outcome.into_connected())
        .map_err(explain)?;
        let (tls, leftover) = signing_in.into_inner();
        Ok(Self {
            framed: TokioFramed::new_with_leftover(tls, leftover),
            result: Box::new(result),
            clipboard,
            fit,
            scale: size.scale,
        })
    }

    pub async fn run(self, rx: Receiver<Request>, link: &Arc<Link>) -> Result<String> {
        let (reader, mut writer) = ironrdp_tokio::split_tokio_framed(self.framed);
        let (out, mut waiting) = screen::outbox();
        // Writing beside the loop: a server that waits for ShellX to read must not be
        // able to stop both sides.
        let write = async {
            while let Some(bytes) = waiting.next().await {
                writer.write_all(&bytes).await?;
            }
            Ok("The remote desktop was closed.".into())
        };
        let desktop = Desktop::new(*self.result, link, out)?;
        let work = desktop.work(reader, rx, self.clipboard, self.fit, self.scale);
        tokio::select! {
            result = write => result,
            result = work => result,
        }
    }
}

/// The size to ask for: that of the tab, or the one in the settings of the session.
fn wanted_size(p: &Value, fit: bool) -> Result<Size> {
    if fit {
        return Ok(Size::read(&p["desktopSize"]).unwrap_or(Size {
            width: 1280,
            height: 720,
            scale: 100,
        }));
    }
    let size = p["desktop"]["size"].as_str().unwrap_or("");
    let (width, height) = size.split_once('x').ok_or("Invalid desktop settings")?;
    Ok(Size {
        width: width.parse()?,
        height: height.parse()?,
        scale: 100,
    })
}

#[expect(deprecated, reason = "every field needs a value, also the old ones")]
fn config(p: &Value, size: Size) -> Result<connector::Config> {
    let user = p["username"].as_str().unwrap_or("").trim();
    // DOMAIN\user, or .\user for an account of the server itself.
    let (domain, user) = match user.split_once('\\') {
        Some((domain, user)) => (Some(domain).filter(|d| !d.is_empty() && *d != "."), user),
        None => (None, user),
    };
    Ok(connector::Config {
        credentials: Credentials::UsernamePassword {
            username: user.into(),
            password: p["password"].as_str().unwrap_or("").into(),
        },
        domain: domain.map(Into::into),
        enable_tls: true,
        enable_credssp: true,
        enable_standard_rdp_security: false,
        desktop_size: DesktopSize {
            width: size.width,
            height: size.height,
        },
        desktop_scale_factor: size.scale.into(),
        device_scale_factor: None,
        desktop_physical_size: None,
        desktop_orientation: None,
        monitor_layout: None,
        monitor_extended_layout: None,
        keyboard_type: KeyboardType::IBM_ENHANCED,
        keyboard_subtype: 0,
        keyboard_functional_keys_count: 12,
        keyboard_layout: keyboard_layout(),
        connection_type: ConnectionType::Lan,
        ime_file_name: String::new(),
        bitmap: Some(BitmapConfig {
            lossy_compression: true,
            color_depth: 32,
            codecs: client_codecs_capabilities(&[])?,
            drawing_orders: false,
        }),
        client_build: 0,
        client_name: "ShellX".into(),
        client_dir: String::new(),
        dig_product_id: String::new(),
        platform: if cfg!(windows) {
            MajorPlatformType::WINDOWS
        } else if cfg!(target_os = "macos") {
            MajorPlatformType::MACINTOSH
        } else {
            MajorPlatformType::UNIX
        },
        hardware_id: None,
        request_data: None,
        autologon: true,
        enable_audio_playback: false,
        enable_audio_capture: false,
        redirect_multiple_audio_devices: false,
        audio_playback_mode: None,
        performance_flags: PerformanceFlags::default(),
        license_cache: None,
        timezone_info: TimezoneInfo::default(),
        dynamic_time_zone: None,
        compression_type: None,
        // The page draws the mouse pointer, so it moves without delay.
        enable_server_pointer: true,
        pointer_software_rendering: false,
        relative_mouse_input: false,
        multitransport_flags: None,
        support_dyn_vc_gfx_protocol: false,
        rdp_version: RdpVersion::V5_PLUS,
        alternate_shell: String::new(),
        work_dir: String::new(),
        remote_application_mode: false,
        rail_support_level: RailSupportLevel::empty(),
    })
}

/// The number of the keyboard layout, so the server reads the keys the same way.
#[cfg(windows)]
fn keyboard_layout() -> u32 {
    use windows_sys::Win32::UI::{
        Input::KeyboardAndMouse::{
            ActivateKeyboardLayout, GetKeyboardLayout, GetKeyboardLayoutNameW,
        },
        WindowsAndMessaging::{GetForegroundWindow, GetWindowThreadProcessId},
    };
    // SAFETY: no pointer but that of the text, which has room for the 9 letters that
    // Windows writes. Every window may be asked for its thread.
    let own = || unsafe {
        let window = GetForegroundWindow();
        let layout = GetKeyboardLayout(GetWindowThreadProcessId(window, std::ptr::null_mut()));
        // The handle only tells the language. The layout has a name, which Windows only
        // tells the thread that uses it.
        let mut name = [0; 9];
        ActivateKeyboardLayout(layout, 0);
        let named = GetKeyboardLayoutNameW(name.as_mut_ptr()) != 0;
        let name = String::from_utf16_lossy(&name[..8]);
        let number = u32::from_str_radix(&name, 16).ok().filter(|_| named);
        number.unwrap_or(layout as usize as u32 & 0xffff)
    };
    std::thread::spawn(own).join().unwrap_or(0)
}
#[cfg(not(windows))]
fn keyboard_layout() -> u32 {
    let said = |program: &str, arguments: &[&str]| -> Option<String> {
        let output = std::process::Command::new(program).args(arguments).output();
        String::from_utf8(output.ok()?.stdout).ok()
    };
    let text = if cfg!(target_os = "macos") {
        let place = "com.apple.HIToolbox";
        said("defaults", &["read", place, "AppleSelectedInputSources"])
    } else {
        let set = said("setxkbmap", &["-query"]).filter(|text| text.contains("layout"));
        set.or_else(|| std::fs::read_to_string("/etc/default/keyboard").ok())
    };
    text.map_or(0, |text| layout_number(&text))
}
/// Windows numbers for the keyboards that Linux and macOS name. 0 lets the server use
/// its own.
#[cfg(any(not(windows), test))]
fn layout_number(text: &str) -> u32 {
    const LAYOUTS: [(&str, &str, u32); 28] = [
        ("us", "U.S.", 0x409),
        ("us", "ABC", 0x409),
        ("us", "USExtended", 0x409),
        ("gb", "British", 0x809),
        ("de", "German", 0x407),
        ("at", "Austrian", 0x407),
        ("ch", "Swiss German", 0x807),
        ("fr", "French", 0x40C),
        ("be", "Belgian", 0x80C),
        ("es", "Spanish - ISO", 0x40A),
        ("es", "Spanish", 0x40A),
        ("latam", "Latin American", 0x80A),
        ("it", "Italian", 0x410),
        ("pt", "Portuguese", 0x816),
        ("br", "Brazilian - ABNT2", 0x416),
        ("nl", "Dutch", 0x413),
        ("dk", "Danish", 0x406),
        ("no", "Norwegian", 0x414),
        ("se", "Swedish - Pro", 0x41D),
        ("fi", "Finnish", 0x40B),
        ("pl", "Polish Pro", 0x415),
        ("cz", "Czech", 0x405),
        ("sk", "Slovak", 0x41B),
        ("hu", "Hungarian", 0x40E),
        ("tr", "Turkish-QWERTY-PC", 0x41F),
        ("ru", "RussianWin", 0x419),
        ("ua", "Ukrainian-PC", 0x422),
        ("gr", "Greek", 0x408),
    ];
    /// Whether Linux says it, and the name of the layout.
    fn value(line: &str) -> Option<(bool, &str)> {
        let (name, value) = line.split_once([':', '='])?;
        let name = name.trim().trim_matches('"');
        let linux = ["layout", "XKBLAYOUT"].contains(&name);
        if !linux && name != "KeyboardLayout Name" {
            return None;
        }
        let value = value.trim().trim_matches([';', '"', ' ']);
        // Linux lists every keyboard of the person. The first one is the usual one.
        Some((linux, value.split(',').next().unwrap_or("")))
    }
    let Some((linux, name)) = text.lines().find_map(value) else {
        return 0;
    };
    let found = LAYOUTS
        .iter()
        .find(|(x11, mac, _)| name == if linux { *x11 } else { *mac });
    found.map_or(0, |(_, _, number)| *number)
}

/// The connection during the sign-in, which makes xrdp 0.9 work. Debian and Ubuntu have
/// that version. It sends a placeholder as the key for licenses, whose highest bit is 0,
/// so IronRDP 0.19 finds it too short (Devolutions/IronRDP#2924). xrdp never reads what
/// this key encrypts, and TLS protects it anyway, so ShellX just sets that bit.
struct SignIn(TokioStream<Tls>);
const PLACEHOLDER: [u8; 64] = [
    0x01, 0xc7, 0xc9, 0xf7, 0x8e, 0x5a, 0x38, 0xe4, 0x29, 0xc3, 0x00, 0x95, 0x2d, 0xdd, 0x4c, 0x3e,
    0x50, 0x45, 0x0b, 0x0d, 0x9e, 0x2a, 0x5d, 0x18, 0x63, 0x64, 0xc4, 0x2c, 0xf7, 0x8f, 0x29, 0xd5,
    0x3f, 0xc5, 0x35, 0x22, 0x34, 0xff, 0xad, 0x3a, 0xe6, 0xe3, 0x95, 0x06, 0xae, 0x55, 0x82, 0xe3,
    0xc8, 0xc7, 0xb4, 0xa8, 0x47, 0xc8, 0x50, 0x71, 0x74, 0x29, 0x53, 0x89, 0x6d, 0x9c, 0xed, 0x70,
];
/// `received` holds a message from its start until it is complete.
fn mend_placeholder(received: &mut [u8]) {
    let mut parts = received.windows(PLACEHOLDER.len());
    if let Some(at) = parts.position(|part| part == PLACEHOLDER) {
        received[at + PLACEHOLDER.len() - 1] |= 0x80;
    }
}
impl StreamWrapper for SignIn {
    type InnerStream = Tls;
    fn from_inner(stream: Tls) -> Self {
        Self(TokioStream::from_inner(stream))
    }
    fn into_inner(self) -> Tls {
        self.0.into_inner()
    }
    fn get_inner(&self) -> &Tls {
        self.0.get_inner()
    }
    fn get_inner_mut(&mut self) -> &mut Tls {
        self.0.get_inner_mut()
    }
}
impl FramedRead for SignIn {
    type ReadFut<'read> = Pin<Box<dyn Future<Output = std::io::Result<usize>> + Send + 'read>>;
    fn read<'a>(&'a mut self, buffer: &'a mut BytesMut) -> Self::ReadFut<'a> {
        Box::pin(async move {
            let length = self.0.read(buffer).await?;
            mend_placeholder(buffer);
            Ok(length)
        })
    }
}
impl FramedWrite for SignIn {
    type WriteAllFut<'write> = <TokioStream<Tls> as FramedWrite>::WriteAllFut<'write>;
    fn write_all<'a>(&'a mut self, bytes: &'a [u8]) -> Self::WriteAllFut<'a> {
        self.0.write_all(bytes)
    }
}

/// Windows domains can also sign in with Kerberos, which needs their own server.
/// Without it, the sign-in goes on with the user name and password (NTLM).
struct NoDomainServer;
impl NetworkClient for NoDomainServer {
    async fn send(&mut self, _: &NetworkRequest) -> ConnectorResult<Vec<u8>> {
        Err(ConnectorError::reason(
            "sign-in",
            "ShellX does not support Kerberos",
        ))
    }
}

fn explain(error: ConnectorError) -> Error {
    let refused = "The server did not accept the user name or password.";
    match error.kind() {
        ConnectorErrorKind::AccessDenied => {
            "The server did not let this user in. The account may not be allowed to use Remote \
             Desktop."
                .into()
        }
        ConnectorErrorKind::Credssp(reason) => match reason.nstatus {
            // STATUS_LOGON_FAILURE, STATUS_WRONG_PASSWORD, STATUS_NO_SUCH_USER
            Some(code) if [0xC000_006D, 0xC000_006A, 0xC000_0064].contains(&code.0) => {
                refused.into()
            }
            _ if reason.error_type == connector::sspi::ErrorKind::LogonDenied => refused.into(),
            Some(code) => format!("{refused} {code}").into(),
            None => format!("The sign-in failed: {}", reason.description).into(),
        },
        ConnectorErrorKind::Negotiation(reason) => {
            format!("The server and ShellX found no common way to connect: {reason}.").into()
        }
        _ => format!("Remote Desktop did not start: {}", error.report()).into(),
    }
}

/// The SHA-256 fingerprint in the usual form, AB:CD:….
fn fingerprint(certificate: &[u8]) -> String {
    let bytes = Sha256::digest(certificate);
    let pairs: Vec<_> = bytes.iter().map(|byte| format!("{byte:02X}")).collect();
    pairs.join(":")
}

/// Blocks until the person answers. Call it without an open connection, so a slow
/// answer cannot run into the time limit of the server.
pub fn confirm(app: &tauri::AppHandle, host: &str, port: u16, found: &str) -> Result<()> {
    static PROMPT: Mutex<()> = Mutex::new(());
    let _one = PROMPT.lock().unwrap_or_else(|e| e.into_inner());
    // Another tab may have asked about the same server meanwhile.
    let known = crate::certificate(app, host, port);
    if known.as_deref() == Some(found) {
        return Ok(());
    }
    let question = question(host, port, found, known.is_some());
    if !prompt::confirm(app, "certificate", "Trust this server?", &question) {
        return Err("Connection cancelled. The certificate was not trusted.".into());
    }
    crate::trust_certificate(app, host, port, found)
}
fn question(host: &str, port: u16, found: &str, replaces: bool) -> String {
    let host: String = host.chars().filter(|c| !c.is_control()).collect();
    let first = if replaces {
        format!(
            "{host}:{port} sent another certificate than the one you trusted before. Servers \
             renew their certificate from time to time, but someone could also be intercepting \
             the connection. Unless you expected a new one, choose No."
        )
    } else {
        format!(
            "This is the first connection to {host}:{port}, so ShellX cannot confirm that it is \
             the right server."
        )
    };
    format!(
        "{first}\n\nSHA-256 fingerprint of the certificate:\n{found}\n\nCompare it with the \
         fingerprint from the server's owner. Choose Yes to remember the certificate and connect."
    )
}

/// The session after the sign-in.
struct Desktop<'a> {
    stage: ActiveStage,
    image: DecodedImage,
    factory: ConnectionActivationFactory,
    input: Database,
    clipboard: Clipboard,
    out: Outbox,
    link: &'a Link,
}
impl<'a> Desktop<'a> {
    fn new(result: ConnectionResult, link: &'a Link, out: Outbox) -> Result<Self> {
        let image = image(link, result.desktop_size)?;
        let stage = ActiveStageBuilder {
            static_channels: result.static_channels,
            user_channel_id: result.user_channel_id,
            io_channel_id: result.io_channel_id,
            message_channel_id: result.message_channel_id,
            share_id: result.share_id,
            compression_type: result.compression_type,
            enable_server_pointer: result.enable_server_pointer,
            pointer_software_rendering: result.pointer_software_rendering,
        }
        .build();
        Ok(Self {
            stage,
            image,
            factory: result.activation_factory,
            input: Database::new(),
            clipboard: Clipboard::default(),
            out,
            link,
        })
    }

    /// Runs until the server or the person ends the session. Returns how it ended.
    async fn work(
        mut self,
        mut reader: TokioFramed<ReadHalf<Tls>>,
        mut rx: Receiver<Request>,
        mut clips: UnboundedReceiver<Clip>,
        fit: bool,
        scale: u16,
    ) -> Result<String> {
        let mut wanted: Option<Size> = None;
        let mut scale = scale;
        loop {
            tokio::select! {
                read = reader.read_pdu() => {
                    let (action, frame) = read.map_err(|e| match e.kind() {
                        std::io::ErrorKind::UnexpectedEof => "The server closed the connection.".into(),
                        _ => e.to_string(),
                    })?;
                    let at = reader.last_read_at();
                    let outputs = self.stage.process(&mut self.image, action, &frame, at);
                    for output in outputs.map_err(|e| e.report().to_string())? {
                        match output {
                            ActiveStageOutput::Terminate(reason) => return Ok(farewell(&reason.description())),
                            ActiveStageOutput::DeactivateAll => self.reactivate(&mut reader).await?,
                            ActiveStageOutput::ServerRedirection(_) => {
                                return Err("This server passes its visitors on to another computer, \
                                    which ShellX does not support. Connect to that computer directly.".into());
                            }
                            output => self.show(output)?,
                        }
                    }
                }
                Some(clip) = clips.recv() => {
                    if let Some(message) = self.clipboard.answer(&mut self.stage, clip)? {
                        self.send(message)?;
                    }
                }
                request = rx.recv() => match request {
                    None => return Ok("The remote desktop was closed.".into()),
                    Some(Request::Screen(events)) => for event in events {
                        match event {
                            Event::Resize(size) => wanted = fit.then_some(size),
                            Event::Copied(text) => {
                                if let Some(message) = self.clipboard.offer(&mut self.stage, text)? {
                                    self.send(message)?;
                                }
                            }
                            event => self.apply(event)?,
                        }
                    },
                    Some(Request::File(_, reply)) => {
                        let _ = reply.send(Err("SFTP requires SSH".into()));
                    }
                    Some(Request::Input(text)) => self.link.sent(text.len()),
                    Some(_) => (),
                },
            }
            // The channel for the size opens some time after the sign-in.
            if self.stage.display_control_ready() == Some(true)
                && let Some(size) = wanted.take()
            {
                let place = MonitorLayoutEntry::adjust_display_size;
                let (width, height) = place(size.width.into(), size.height.into());
                let now = (self.image.width().into(), self.image.height().into());
                if (width, height) != now || size.scale != scale {
                    scale = size.scale;
                    let percent = Some(size.scale.into());
                    if let Some(message) = self.stage.encode_resize(width, height, percent, None) {
                        self.send(message.map_err(|e| e.report().to_string())?)?;
                    }
                }
            }
        }
    }

    fn send(&self, message: Vec<u8>) -> Result<()> {
        if message.is_empty() {
            return Ok(());
        }
        self.out.send(message)
    }

    fn show(&mut self, output: ActiveStageOutput) -> Result<()> {
        match output {
            ActiveStageOutput::ResponseFrame(frame) => self.send(frame)?,
            ActiveStageOutput::GraphicsUpdate(place) => {
                let area = area(&place);
                let pixels = self.image.data_for_rect(&place);
                self.link.screen.draw(area, pixels, self.image.stride())?;
            }
            ActiveStageOutput::PointerDefault => self.link.screen.point(Cursor::Default),
            ActiveStageOutput::PointerHidden => self.link.screen.point(Cursor::Hidden),
            ActiveStageOutput::PointerBitmap(pointer) => self.link.screen.point(Cursor::Image {
                width: pointer.width,
                height: pointer.height,
                x: pointer.hotspot_x,
                y: pointer.hotspot_y,
                pixels: pointer.bitmap_data.clone(),
            }),
            _ => (),
        }
        Ok(())
    }

    /// The server restarts its desktop, usually with another size.
    async fn reactivate(&mut self, reader: &mut TokioFramed<ReadHalf<Tls>>) -> Result<()> {
        let mut sequence = self.factory.create();
        let mut buffer = WriteBuf::new();
        loop {
            let step = single_sequence_step_read(reader, &mut sequence, &mut buffer);
            let written = timeout(PATIENCE, step)
                .await
                .map_err(|_| "The server did not finish changing its desktop.")?
                .map_err(|e| e.report().to_string())?;
            if written.size().is_some() {
                self.send(buffer.filled().to_vec())?;
            }
            if let ConnectionActivationState::Finalized {
                desktop_size,
                share_id,
                enable_server_pointer,
                pointer_software_rendering,
                static_channel_chunk_size,
                ..
            } = sequence.connection_activation_state()
            {
                self.image = image(self.link, desktop_size)?;
                let ready = self.stage.reactivate(
                    sequence.io_channel_id(),
                    sequence.user_channel_id(),
                    share_id,
                    enable_server_pointer,
                    pointer_software_rendering,
                    static_channel_chunk_size,
                );
                return if ready {
                    Ok(())
                } else {
                    Err("The server sent settings that ShellX cannot use.".into())
                };
            }
        }
    }

    fn apply(&mut self, event: Event) -> Result<()> {
        let events: Vec<FastPathInputEvent> = match event {
            Event::Release => self.input.release_all().to_vec(),
            Event::Locks { scroll, num, caps } => {
                vec![ironrdp::input::synchronize_event(scroll, num, caps, false)]
            }
            event => {
                let limits = (self.image.width(), self.image.height());
                let operation = operation(event, limits);
                self.input.apply(operation).to_vec()
            }
        };
        let outputs = self.stage.process_fastpath_input(&mut self.image, &events);
        for output in outputs.map_err(|e| e.report().to_string())? {
            self.show(output)?;
        }
        Ok(())
    }
}

/// Reserves memory for the desktop only after its size was checked.
fn image(link: &Link, size: DesktopSize) -> Result<DecodedImage> {
    link.screen.resize(size.width.into(), size.height.into())?;
    Ok(DecodedImage::new(
        PixelFormat::RgbA32,
        size.width,
        size.height,
    ))
}
fn area(place: &InclusiveRectangle) -> Area {
    let length = |from: u16, to: u16| usize::from(to.saturating_sub(from)) + 1;
    Area::new(
        place.left.into(),
        place.top.into(),
        length(place.left, place.right),
        length(place.top, place.bottom),
    )
}
fn farewell(reason: &str) -> String {
    // Some reasons start with the part of the protocol that knows them, in brackets.
    let reason = match reason.split_once("] ") {
        Some((part, rest)) if part.starts_with('[') => rest,
        _ => reason,
    };
    if reason.contains("by the user logging off") {
        return farewell("user initiated disconnect");
    }
    match reason {
        "user initiated disconnect" => "You signed out of the remote desktop.".into(),
        "server initiated disconnect" => "The server ended the remote desktop.".into(),
        reason => format!("The server ended the remote desktop: {reason}"),
    }
}

fn operation(event: Event, (width, height): (u16, u16)) -> Option<Operation> {
    Some(match event {
        Event::Move { x, y } => Operation::MouseMove(MousePosition {
            x: x.min(width.saturating_sub(1)),
            y: y.min(height.saturating_sub(1)),
        }),
        Event::Button { button, down } => {
            let button = MouseButton::from_web_button(button)?;
            if down {
                Operation::MouseButtonPressed(button)
            } else {
                Operation::MouseButtonReleased(button)
            }
        }
        Event::Wheel { vertical, amount } => Operation::WheelRotations(WheelRotations {
            is_vertical: vertical,
            rotation_units: amount,
        }),
        Event::Key { code, key, down } => match (scancode(&code), down) {
            (Some(code), true) => Operation::KeyPressed(Scancode::from_u16(code)),
            (Some(code), false) => Operation::KeyReleased(Scancode::from_u16(code)),
            // For example a keyboard on the screen: it has letters but no places.
            (None, down) => {
                let mut letters = key.chars();
                let letter = letters.next().filter(|_| letters.next().is_none())?;
                if down {
                    Operation::UnicodeKeyPressed(letter)
                } else {
                    Operation::UnicodeKeyReleased(letter)
                }
            }
        },
        _ => return None,
    })
}

/// The number that a PC keyboard sends for the place of a key. The server decides
/// what it means, like for a keyboard of its own.
fn scancode(code: &str) -> Option<u16> {
    const LETTERS: [(&str, u16); 3] =
        [("QWERTYUIOP", 0x10), ("ASDFGHJKL", 0x1E), ("ZXCVBNM", 0x2C)];
    if let Some(letter) = code.strip_prefix("Key") {
        return LETTERS.iter().find_map(|(row, first)| {
            Some(first + row.find(letter).filter(|_| letter.len() == 1)? as u16)
        });
    }
    if let Some(number) = code
        .strip_prefix("Digit")
        .and_then(|n| n.parse::<u16>().ok())
    {
        return match number {
            0 => Some(0x0B),
            1..=9 => Some(number + 1),
            _ => None,
        };
    }
    if let Some(number) = code.strip_prefix('F').and_then(|n| n.parse::<u16>().ok()) {
        return match number {
            1..=10 => Some(0x3A + number),
            11 | 12 => Some(0x57 + number - 11),
            13..=23 => Some(0x64 + number - 13),
            24 => Some(0x76),
            _ => None,
        };
    }
    Some(match code {
        "Escape" => 0x01,
        "Minus" => 0x0C,
        "Equal" => 0x0D,
        "Backspace" => 0x0E,
        "Tab" => 0x0F,
        "BracketLeft" => 0x1A,
        "BracketRight" => 0x1B,
        "Enter" => 0x1C,
        "ControlLeft" => 0x1D,
        "Semicolon" => 0x27,
        "Quote" => 0x28,
        "Backquote" => 0x29,
        "ShiftLeft" => 0x2A,
        "Backslash" => 0x2B,
        "Comma" => 0x33,
        "Period" => 0x34,
        "Slash" => 0x35,
        "ShiftRight" => 0x36,
        "NumpadMultiply" => 0x37,
        "AltLeft" => 0x38,
        "Space" => 0x39,
        "CapsLock" => 0x3A,
        "NumLock" => 0x45,
        "ScrollLock" => 0x46,
        "Numpad7" => 0x47,
        "Numpad8" => 0x48,
        "Numpad9" => 0x49,
        "NumpadSubtract" => 0x4A,
        "Numpad4" => 0x4B,
        "Numpad5" => 0x4C,
        "Numpad6" => 0x4D,
        "NumpadAdd" => 0x4E,
        "Numpad1" => 0x4F,
        "Numpad2" => 0x50,
        "Numpad3" => 0x51,
        "Numpad0" => 0x52,
        "NumpadDecimal" => 0x53,
        "IntlBackslash" => 0x56,
        "NumpadEqual" => 0x59,
        "KanaMode" => 0x70,
        "IntlRo" => 0x73,
        "Convert" => 0x79,
        "NonConvert" => 0x7B,
        "IntlYen" => 0x7D,
        "NumpadComma" => 0x7E,
        "NumpadEnter" => 0xE01C,
        "ControlRight" => 0xE01D,
        "NumpadDivide" => 0xE035,
        "PrintScreen" => 0xE037,
        "AltRight" => 0xE038,
        "Home" => 0xE047,
        "ArrowUp" => 0xE048,
        "PageUp" => 0xE049,
        "ArrowLeft" => 0xE04B,
        "ArrowRight" => 0xE04D,
        "End" => 0xE04F,
        "ArrowDown" => 0xE050,
        "PageDown" => 0xE051,
        "Insert" => 0xE052,
        "Delete" => 0xE053,
        "MetaLeft" => 0xE05B,
        "MetaRight" => 0xE05C,
        "ContextMenu" => 0xE05D,
        _ => return None,
    })
}

/// What the clipboard channel wants to happen.
#[derive(Debug)]
enum Clip {
    /// The channel is open, and the server asks what was copied here.
    Announce,
    /// Something was copied on the server. True if it is text.
    Copied(bool),
    /// The server wants to paste.
    Paste(FormatDataRequest),
    Text(String),
}
/// Passes on what the channel reports. The session answers.
#[derive(Debug)]
struct Clips(UnboundedSender<Clip>);
ironrdp::core::impl_as_any!(Clips);
impl Clips {
    fn tell(&self, clip: Clip) {
        // Closed together with the session.
        let _ = self.0.send(clip);
    }
}
/// ShellX shares text. Files go through SFTP, or not at all.
impl CliprdrBackend for Clips {
    fn max_message_size(&self) -> Option<usize> {
        // Two bytes per letter.
        Some(screen::MAX_TEXT * 2 + 1024)
    }
    fn temporary_directory(&self) -> &str {
        ""
    }
    fn client_capabilities(&self) -> ClipboardGeneralCapabilityFlags {
        ClipboardGeneralCapabilityFlags::empty()
    }
    fn on_ready(&mut self) {}
    fn on_request_format_list(&mut self) {
        self.tell(Clip::Announce);
    }
    fn on_process_negotiated_capabilities(&mut self, _: ClipboardGeneralCapabilityFlags) {}
    fn on_remote_copy(&mut self, formats: &[ClipboardFormat]) {
        let text = |format: &ClipboardFormat| format.id() == ClipboardFormatId::CF_UNICODETEXT;
        self.tell(Clip::Copied(formats.iter().any(text)));
    }
    fn on_format_data_request(&mut self, request: FormatDataRequest) {
        self.tell(Clip::Paste(request));
    }
    fn on_format_data_response(&mut self, response: FormatDataResponse<'_>) {
        if !response.is_error()
            && let Ok(text) = response.to_unicode_string()
        {
            self.tell(Clip::Text(text));
        }
    }
    fn on_file_contents_request(&mut self, _: FileContentsRequest) {}
    fn on_file_contents_response(&mut self, _: FileContentsResponse<'_>) {}
    fn on_lock(&mut self, _: LockDataId) {}
    fn on_unlock(&mut self, _: LockDataId) {}
}

/// Text that both sides know.
#[derive(Default)]
struct Clipboard {
    text: String,
    open: bool,
}
type Channel = CliprdrClient;
impl Clipboard {
    fn answer(&mut self, stage: &mut ActiveStage, clip: Clip) -> Result<Option<Vec<u8>>> {
        match clip {
            Clip::Announce => {
                self.open = true;
                self.announce(stage)
            }
            Clip::Copied(false) => Ok(None),
            Clip::Copied(true) => send(stage, |channel| {
                channel.initiate_paste(ClipboardFormatId::CF_UNICODETEXT)
            }),
            Clip::Paste(request) => {
                let text = windows_lines(&self.text);
                let known = request.format == ClipboardFormatId::CF_UNICODETEXT;
                let answer = if known && !text.is_empty() {
                    OwnedFormatDataResponse::new_unicode_string(&text)
                } else {
                    OwnedFormatDataResponse::new_error()
                };
                send(stage, |channel| channel.submit_format_data(answer))
            }
            Clip::Text(text) => {
                let text = if cfg!(windows) {
                    text
                } else {
                    text.replace("\r\n", "\n")
                };
                if text != self.text && !text.is_empty() {
                    self.text = text.clone();
                    screen::keep(text);
                }
                Ok(None)
            }
        }
    }
    /// Tells the server about text that was copied on this computer.
    fn offer(&mut self, stage: &mut ActiveStage, text: String) -> Result<Option<Vec<u8>>> {
        if text == self.text {
            return Ok(None);
        }
        self.text = text;
        if self.open {
            self.announce(stage)
        } else {
            Ok(None)
        }
    }
    fn announce(&self, stage: &mut ActiveStage) -> Result<Option<Vec<u8>>> {
        let text = [ClipboardFormat::new(ClipboardFormatId::CF_UNICODETEXT)];
        let formats = if self.text.is_empty() { &[][..] } else { &text };
        send(stage, |channel| channel.initiate_copy(formats))
    }
}
fn send(
    stage: &mut ActiveStage,
    act: impl FnOnce(&mut Channel) -> ironrdp::pdu::PduResult<SvcProcessorMessages<Channel>>,
) -> Result<Option<Vec<u8>>> {
    let Some(channel) = stage.get_svc_processor_mut::<Channel>() else {
        return Ok(None);
    };
    // A clipboard that is not ready must not end the session.
    let Ok(messages) = act(channel) else {
        return Ok(None);
    };
    let message = stage.process_svc_processor_messages(messages);
    Ok(Some(message.map_err(|e| e.report().to_string())?))
}
/// Windows programs expect lines to end with CR LF.
fn windows_lines(text: &str) -> String {
    text.replace("\r\n", "\n").replace('\n', "\r\n")
}

#[cfg(test)]
#[path = "../../examples/rdp-server.rs"]
mod test_server;

#[cfg(test)]
mod tests {
    use super::{test_server as server, *};
    use serde_json::json;
    use std::{sync::mpsc, thread};
    use tokio::sync::mpsc::Sender;

    #[test]
    fn keyboards_have_a_number() {
        let mac = |name: &str| {
            format!(
                "(\n {{\n InputSourceKind = \"Keyboard Layout\";\n \"KeyboardLayout ID\" = 3;\n \
                 \"KeyboardLayout Name\" = {name};\n }}\n)\n"
            )
        };
        for (text, number) in [
            (
                "rules:      evdev\nmodel:      pc105\nlayout:     de,us\n",
                0x407,
            ),
            ("# comment\nXKBMODEL=\"pc105\"\nXKBLAYOUT=\"fr\"\n", 0x40C),
            (&mac("\"U.S.\""), 0x409),
            (&mac("French"), 0x40C),
            (&mac("\"Spanish - ISO\""), 0x40A),
            ("layout: xx", 0),
            ("", 0),
        ] {
            assert_eq!(layout_number(text), number, "{text}");
        }
        #[cfg(windows)]
        assert_ne!(keyboard_layout(), 0);
    }
    #[test]
    fn only_the_placeholder_of_xrdp_is_mended() {
        let message = [&[9; 30], PLACEHOLDER.as_slice(), &[0; 8]].concat();
        let mut mended = message.clone();
        mend_placeholder(&mut mended);
        assert_eq!((message[93], mended[93]), (0x70, 0xf0));
        assert!(message[..93] == mended[..93] && message[94..] == mended[94..]);
        // Half a message waits, and another key stays as it is.
        for mut other in [message[..90].to_vec(), vec![1; 200], vec![]] {
            let before = other.clone();
            mend_placeholder(&mut other);
            assert_eq!(other, before);
        }
    }
    #[test]
    fn the_end_is_told_in_plain_words() {
        use ironrdp::pdu::rdp::server_error_info::ProtocolIndependentCode::LogoffByUser;
        let told = farewell("[Protocol independent error] The user logged off");
        assert_eq!(
            told,
            "The server ended the remote desktop: The user logged off"
        );
        assert!(farewell("user initiated disconnect").contains("signed out"));
        // The words of the library itself, so a new version cannot change them unnoticed.
        let reason = LogoffByUser.description();
        assert!(farewell(&format!("[x] {reason}")).contains("signed out"));
    }

    struct Server {
        port: u16,
        certificate: String,
        reports: mpsc::Receiver<Value>,
    }
    impl Server {
        fn start(tls_only: bool) -> Self {
            let (tx, reports) = mpsc::channel();
            // Its connections do not fit into the runtime of the test.
            thread::spawn(move || {
                let mut runtime = tokio::runtime::Builder::new_current_thread();
                let runtime = runtime.enable_all().build().unwrap();
                let report = move |line| drop(tx.send(line));
                let serve = server::serve("tester", "secret word", tls_only, Arc::new(report));
                runtime.block_on(serve);
            });
            let first: Value = reports.recv_timeout(PATIENCE).unwrap();
            Self {
                port: first["port"].as_u64().unwrap() as u16,
                certificate: first["fingerprint"].as_str().unwrap().into(),
                reports,
            }
        }
        /// Waits until the server reports something that contains the text.
        async fn reports(&self, text: &str) {
            let mut others = vec![];
            for _ in 0..500 {
                while let Ok(line) = self.reports.try_recv() {
                    others.push(line.to_string());
                    if line.to_string().contains(text) {
                        return;
                    }
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            panic!("The server did not report {text}, only {others:?}");
        }
        async fn open(
            &self,
            password: &str,
            trusted: Option<&str>,
        ) -> std::result::Result<Session, OpenError> {
            let socket = TcpStream::connect(("127.0.0.1", self.port)).await.unwrap();
            let p = json!({"host":"localhost","username":"tester","password":password,
                "desktop":{"size":"fit"},"desktopSize":{"width":800,"height":600,"scale":100}});
            timeout(PATIENCE, Session::open(socket, &p, trusted))
                .await
                .unwrap()
        }
    }

    /// The color in the middle of a square, waiting until it is the expected one. The
    /// pictures are compressed with small losses.
    async fn shows(link: &Link, x: usize, y: usize, color: [u8; 4]) {
        let mut last = vec![];
        for _ in 0..500 {
            // A new view gets the whole picture.
            let viewer = uuid::Uuid::new_v4().to_string();
            let frame = timeout(PATIENCE, link.screen.frame(&viewer));
            let frame = frame.await.unwrap();
            let length = u32::from_le_bytes(frame[..4].try_into().unwrap()) as usize;
            let about: Value = serde_json::from_slice(&frame[4..4 + length]).unwrap();
            let width = about["width"].as_u64().unwrap() as usize;
            if x < width {
                let at = 4 + length + (y * width + x) * 4;
                last = frame[at..at + 4].to_vec();
                if last.iter().zip(color).all(|(a, b)| a.abs_diff(b) < 16) {
                    return;
                }
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("{x},{y} is {last:?} and not {color:?}");
    }

    async fn act(tx: &Sender<Request>, events: Value) {
        let events = screen::events(&events, || Some("from here\nzwei".into())).unwrap();
        assert!(tx.send(Request::Screen(events)).await.is_ok());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_whole_session() {
        let server = Server::start(false);
        let session = server.open("secret word", Some(&server.certificate)).await;
        let session = session.unwrap_or_else(|_| panic!("no session"));
        let link = Link::new();
        let (tx, rx) = tokio::sync::mpsc::channel(8);
        let running = {
            let link = link.clone();
            tokio::spawn(async move { session.run(rx, &link).await })
        };
        server.reports(r#"{"size":[800,600]}"#).await;
        shows(&link, 96, 96, server::RED).await;
        shows(&link, 700, 500, server::BLUE).await;

        // G on the keyboard draws a green square.
        act(
            &tx,
            json!([{"type":"key","code":"KeyG","key":"g","down":true}]),
        )
        .await;
        server.reports("Pressed { code: 34, extended: false").await;
        shows(&link, 288, 96, server::GREEN).await;
        act(
            &tx,
            json!([{"type":"key","code":"ArrowUp","key":"ArrowUp","down":true},{"type":"release"},
                {"type":"key","code":"","key":"€","down":true}]),
        )
        .await;
        server.reports("Pressed { code: 72, extended: true").await;
        server.reports("Released { code: 34, extended: false").await;
        server.reports("UnicodePressed(8364)").await;
        act(
            &tx,
            json!([{"type":"move","x":5000,"y":20},{"type":"button","button":2,"down":true},
                {"type":"wheel","vertical":true,"amount":-120}]),
        )
        .await;
        server.reports("Move { x: 799, y: 20 }").await;
        server.reports("button: Right, pressed: true").await;
        server.reports("VerticalScroll { value: -120 }").await;

        // Text goes to the server with the line ends of Windows.
        act(&tx, json!([{"type":"clipboard"}])).await;
        server.reports(r"from here\r\nzwei").await;

        // The desktop follows the size of the tab, and is drawn again.
        act(
            &tx,
            json!([{"type":"resize","width":1000,"height":700,"scale":100}]),
        )
        .await;
        server.reports(r#"{"resize":[1000,700]}"#).await;
        shows(&link, 900, 650, server::BLUE).await;
        shows(&link, 96, 96, server::RED).await;
        assert_eq!(link.screen.size(), (1000, 700));

        drop(tx);
        let ended = timeout(PATIENCE, running).await.unwrap().unwrap().unwrap();
        assert_eq!(ended, "The remote desktop was closed.");
        server.reports("ended").await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn nothing_is_sent_to_unknown_servers() {
        let server = Server::start(false);
        for trusted in [None, Some("00:11")] {
            let refused = server.open("secret word", trusted).await;
            assert!(
                matches!(refused, Err(OpenError::UnknownCertificate(found)) if found == server.certificate)
            );
        }
        let trusted = Some(server.certificate.as_str());
        let Err(OpenError::Failed(error)) = server.open("wrong", trusted).await else {
            panic!("signed in with a wrong password");
        };
        assert!(!error.to_string().contains("wrong"), "{error}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn servers_without_network_level_authentication() {
        let server = Server::start(true);
        let session = server.open("secret word", Some(&server.certificate)).await;
        let session = session.unwrap_or_else(|_| panic!("no session"));
        let link = Link::new();
        let (_tx, rx) = tokio::sync::mpsc::channel(8);
        let work = session.run(rx, &link);
        tokio::select! {
            ended = work => panic!("ended: {ended:?}"),
            () = shows(&link, 96, 96, server::RED) => (),
        }
    }

    #[test]
    fn keys_have_the_numbers_of_a_pc_keyboard() {
        for (code, expected) in [
            ("KeyQ", 0x10),
            ("KeyA", 0x1E),
            ("KeyM", 0x32),
            ("Digit1", 0x02),
            ("Digit0", 0x0B),
            ("F1", 0x3B),
            ("F10", 0x44),
            ("F12", 0x58),
            ("Enter", 0x1C),
            ("NumpadEnter", 0xE01C),
            ("ArrowLeft", 0xE04B),
            ("MetaLeft", 0xE05B),
        ] {
            assert_eq!(scancode(code), Some(expected), "{code}");
        }
        for code in ["", "Key", "KeyAB", "Fn", "Digit", "F25", "Unidentified"] {
            assert_eq!(scancode(code), None, "{code}");
        }
    }

    #[test]
    fn users_can_name_a_domain() {
        let read = |user: &str| {
            let size = wanted_size(&json!({}), true).unwrap();
            let config = config(&json!({"username":user}), size).unwrap();
            let Credentials::UsernamePassword { username, .. } = config.credentials else {
                panic!();
            };
            (config.domain, username)
        };
        assert_eq!(read("me"), (None, "me".into()));
        assert_eq!(read(r"WORK\me"), (Some("WORK".into()), "me".into()));
        assert_eq!(read(r".\me"), (None, "me".into()));
        assert_eq!(read("me@work.example"), (None, "me@work.example".into()));
    }

    #[test]
    fn sizes_come_from_the_tab_or_the_settings() {
        let fixed = json!({"desktop":{"size":"1920x1080"}});
        let size = wanted_size(&fixed, false).unwrap();
        assert_eq!((size.width, size.height, size.scale), (1920, 1080, 100));
        let tab = json!({"desktopSize":{"width":1501,"height":900,"scale":150}});
        let size = wanted_size(&tab, true).unwrap();
        assert_eq!((size.width, size.height, size.scale), (1500, 900, 150));
        assert_eq!(wanted_size(&json!({}), true).unwrap().width, 1280);
    }

    #[test]
    fn the_question_names_server_and_certificate() {
        let text = question("a\nb", 3389, "AB:CD", false);
        assert!(text.contains("ab:3389") && text.contains("AB:CD") && text.contains("first"));
        assert!(question("a", 3389, "AB:CD", true).contains("another certificate"));
    }
}

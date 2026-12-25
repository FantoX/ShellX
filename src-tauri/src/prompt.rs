//! Questions and file pickers of the host itself. The page cannot answer them.
use std::path::PathBuf;
use tauri::{AppHandle, Manager, Wry};
use tauri_plugin_dialog::{DialogExt, FileDialogBuilder};

/// The temporary folder of the end-to-end test. Always empty in release builds.
pub fn fixture() -> Option<PathBuf> {
    #[cfg(debug_assertions)]
    return std::env::var_os("SHELLX_NATIVE_FIXTURE_DIR").map(PathBuf::from);
    #[cfg(not(debug_assertions))]
    None
}

/// Blocks until the person answers. "No" is the default button on Windows, so a
/// stray Enter cannot agree to anything.
pub fn confirm(app: &AppHandle, name: &str, title: &str, question: &str) -> bool {
    ask(app, name, title, question, Kind::Warning)
}
/// For a question where both answers are harmless. "Yes" is the default button.
pub fn offer(app: &AppHandle, name: &str, title: &str, question: &str) -> bool {
    ask(app, name, title, question, Kind::Offer)
}
pub fn tell(app: &AppHandle, name: &str, title: &str, text: &str) {
    ask(app, name, title, text, Kind::Notice);
}

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Warning,
    Offer,
    Notice,
}

fn ask(app: &AppHandle, name: &str, title: &str, question: &str, kind: Kind) -> bool {
    // The fixture answers from a file and records what the person would read.
    if let Some(dir) = fixture() {
        let _ = std::fs::write(dir.join(format!("{name}-prompt.txt")), question);
        let answer = std::fs::read_to_string(dir.join(format!("{name}-answer.txt")));
        // "ask" shows the real dialog, which the test then answers.
        if answer.as_deref().map(str::trim).unwrap_or_default() != "ask" {
            return answer.is_ok_and(|s| s.trim() == "yes");
        }
    }
    dialog(app, title, question, kind)
}

#[cfg(windows)]
fn dialog(app: &AppHandle, title: &str, question: &str, kind: Kind) -> bool {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        IDYES, MB_DEFBUTTON2, MB_ICONINFORMATION, MB_ICONQUESTION, MB_ICONWARNING, MB_OK,
        MB_SETFOREGROUND, MB_YESNO, MessageBoxW,
    };
    let wide = |s: &str| s.encode_utf16().chain([0]).collect::<Vec<u16>>();
    let owner = app
        .get_webview_window("main")
        .and_then(|w| w.hwnd().ok())
        .map_or(std::ptr::null_mut(), |h| h.0);
    let (text, title) = (wide(question), wide(title));
    let style = match kind {
        Kind::Warning => MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2,
        Kind::Offer => MB_YESNO | MB_ICONQUESTION,
        Kind::Notice => MB_OK | MB_ICONINFORMATION,
    };
    // SAFETY: both strings are NUL-terminated and outlive the call.
    let answer = unsafe {
        MessageBoxW(
            owner,
            text.as_ptr(),
            title.as_ptr(),
            style | MB_SETFOREGROUND,
        )
    };
    answer == IDYES
}

#[cfg(not(windows))]
fn dialog(app: &AppHandle, title: &str, question: &str, kind: Kind) -> bool {
    use tauri_plugin_dialog::{MessageDialogButtons, MessageDialogKind};
    let (level, buttons) = match kind {
        Kind::Warning => (MessageDialogKind::Warning, MessageDialogButtons::YesNo),
        Kind::Offer => (MessageDialogKind::Info, MessageDialogButtons::YesNo),
        Kind::Notice => (MessageDialogKind::Info, MessageDialogButtons::Ok),
    };
    let mut dialog = app.dialog().message(question).title(title);
    if let Some(window) = app.get_webview_window("main") {
        dialog = dialog.parent(&window);
    }
    dialog.kind(level).buttons(buttons).blocking_show()
}

pub enum Pick {
    File,
    Files,
    Folder,
    /// A list of connections of another program.
    Import,
}
/// Blocks until the person chose something or gave up. The fixture chooses `name`.
pub fn pick(app: &AppHandle, name: &str, title: &str, kind: Pick) -> Option<Vec<PathBuf>> {
    if let Some(dir) = fixture().filter(|dir| !dir.join("real-pickers").exists()) {
        return Some(vec![dir.join(name)]);
    }
    let picker = picker(app).set_title(title);
    let one = |path| Some(vec![path]);
    let found = match kind {
        Pick::File => picker.blocking_pick_file().and_then(one),
        Pick::Files => picker.blocking_pick_files(),
        Pick::Folder => picker.blocking_pick_folder().and_then(one),
        Pick::Import => picker
            .add_filter("MobaXterm or PuTTY", &["ini", "mxtsessions", "reg"])
            .add_filter("All files", &["*"])
            .blocking_pick_file()
            .and_then(one),
    };
    found?
        .into_iter()
        .map(|path| path.into_path().ok())
        .collect()
}
pub fn picker(app: &AppHandle) -> FileDialogBuilder<Wry> {
    let picker = app.dialog().file();
    match app.get_webview_window("main") {
        Some(window) => picker.set_parent(&window),
        None => picker,
    }
}

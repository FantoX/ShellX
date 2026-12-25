//! The window, the tray icon and the notice that ShellX keeps running.
use crate::{Result, prompt};
use std::sync::Mutex;
use tauri::{
    App, AppHandle, LogicalSize, Manager, PhysicalPosition, WebviewWindow,
    menu::{Menu, MenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
};
use tauri_plugin_notification::NotificationExt;

/// On Linux the program that copied a text also has to deliver it, so the
/// clipboard stays open.
static CLIPBOARD: Mutex<Option<arboard::Clipboard>> = Mutex::new(None);
fn clipboard<T>(
    run: impl FnOnce(&mut arboard::Clipboard) -> std::result::Result<T, arboard::Error>,
) -> Result<T> {
    let mut shared = CLIPBOARD.lock().map_err(|_| "Clipboard unavailable")?;
    let mut clipboard = match shared.take() {
        Some(clipboard) => clipboard,
        None => arboard::Clipboard::new()?,
    };
    let result = run(&mut clipboard)?;
    *shared = Some(clipboard);
    Ok(result)
}
/// A test must not see or change what the user copied, so it has a file instead.
fn fixture() -> Option<std::path::PathBuf> {
    prompt::fixture().map(|dir| dir.join("clipboard.txt"))
}
pub fn copy(text: &str) -> Result<()> {
    if let Some(file) = fixture() {
        return Ok(std::fs::write(file, text)?);
    }
    clipboard(|clipboard| clipboard.set_text(text))
}
/// Empty when something other than text was copied.
pub fn copied() -> Result<String> {
    if let Some(file) = fixture() {
        return Ok(std::fs::read_to_string(file).unwrap_or_default());
    }
    clipboard(|clipboard| match clipboard.get_text() {
        Err(arboard::Error::ContentNotAvailable) => Ok(String::new()),
        text => text,
    })
}

/// Closing hides the window. A Linux desktop can accept a tray icon without
/// showing it, so the window stays in the taskbar there.
const HIDES: bool = !cfg!(target_os = "linux");

/// Opens maximized on the screen with the pointer. The size is the one that the
/// window returns to.
pub fn open_window(app: &App) -> tauri::Result<()> {
    let window = app
        .get_webview_window("main")
        .ok_or(tauri::Error::WindowNotFound)?;
    let pointer = app.cursor_position().ok();
    let monitor = pointer
        .and_then(|at| app.monitor_from_point(at.x, at.y).ok().flatten())
        .or(app.primary_monitor()?);
    if let Some(monitor) = monitor {
        let (area, scale) = (monitor.work_area(), monitor.scale_factor());
        let length = |all: u32, most: f64| (f64::from(all) / scale * 0.9).floor().min(most);
        let width = length(area.size.width, 1440.0);
        let height = length(area.size.height, 920.0);
        let margin = |all: u32, used: f64| ((f64::from(all) - used * scale) / 2.0) as i32;
        window.set_min_size(Some(LogicalSize::new(width.min(800.0), height.min(480.0))))?;
        window.set_size(LogicalSize::new(width, height))?;
        window.set_position(PhysicalPosition::new(
            area.position.x + margin(area.size.width, width),
            area.position.y + margin(area.size.height, height),
        ))?;
    }
    window.maximize()?;
    window.show()?;
    window.set_focus()
}

pub fn exit_item(app: &AppHandle) -> tauri::Result<MenuItem<tauri::Wry>> {
    MenuItem::with_id(app, "exit", "Exit ShellX", true, None::<&str>)
}

pub fn tray(app: &App) -> tauri::Result<()> {
    let open = MenuItem::with_id(app, "open", "Open ShellX", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&open, &exit_item(app.handle())?])?;
    let mut tray = TrayIconBuilder::new();
    if let Some(icon) = app.default_window_icon() {
        tray = tray.icon(icon.clone());
    }
    tray.menu(&menu)
        .show_menu_on_left_click(false)
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show(tray.app_handle());
            }
        })
        .tooltip("ShellX")
        .build(app)?;
    Ok(())
}

pub fn show(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }
}

/// Sessions and transfers go on. Only Exit ends them.
pub fn background(window: &WebviewWindow) -> tauri::Result<()> {
    if !window.is_visible()? || window.is_minimized()? {
        return Ok(());
    }
    if HIDES {
        window.hide()?;
    } else {
        window.minimize()?;
    }
    let place = match std::env::consts::OS {
        "macos" => "menu bar or Dock",
        "linux" => "taskbar",
        _ => "system tray",
    };
    let body = format!("Reopen ShellX from the {place}.");
    if let Some(dir) = prompt::fixture() {
        let _ = std::fs::write(dir.join("notice.txt"), body);
        return Ok(());
    }
    // A desktop without notifications is no reason to keep the window open.
    let _ = window
        .app_handle()
        .notification()
        .builder()
        .title("ShellX is still running")
        .body(body)
        .silent()
        .show();
    Ok(())
}

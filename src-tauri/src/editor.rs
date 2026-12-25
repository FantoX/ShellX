use crate::{
    Result, desktop, field,
    files::{self, Operation, Transfer},
    prompt,
    terminal::Request,
};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    time::{Duration, SystemTime},
};
use tauri::{AppHandle, Emitter};
use tokio::sync::mpsc::Sender;

#[derive(Default)]
pub struct Editors {
    entries: HashMap<PathBuf, Entry>,
    apps: HashSet<PathBuf>,
}

struct Entry {
    _dir: tempfile::TempDir,
    binding: Option<Arc<Binding>>,
    watch: Option<String>,
}

pub struct Binding {
    pub connection: String,
    pub remote: String,
    pub local: PathBuf,
    pub version: Mutex<Option<(u64, Option<u32>)>>,
    active: AtomicBool,
}

impl Binding {
    pub fn active(&self) -> bool {
        self.active.load(Ordering::Acquire)
    }
    pub fn signature(&self) -> Result<(u64, SystemTime)> {
        let meta = self.local.symlink_metadata()?;
        if !meta.is_file() || self.local.canonicalize()? != self.local {
            return Err("Invalid editor file".into());
        }
        #[cfg(unix)]
        if std::os::unix::fs::MetadataExt::nlink(&meta) != 1 {
            return Err("Refusing linked editor file".into());
        }
        Ok((meta.len(), meta.modified()?))
    }
}

impl Drop for Entry {
    fn drop(&mut self) {
        if let Some(b) = &self.binding {
            b.active.store(false, Ordering::Release);
        }
    }
}

impl Editors {
    pub fn prepare(&mut self, name: &str) -> Result<Value> {
        if !files::safe_name(name) || self.entries.len() >= 64 {
            return Err("Invalid filename or too many open files".into());
        }
        let dir = tempfile::Builder::new().prefix("shellx-edit-").tempdir()?;
        let path = dir.path().canonicalize()?.join(name);
        self.entries.insert(
            path.clone(),
            Entry {
                _dir: dir,
                binding: None,
                watch: None,
            },
        );
        Ok(json!(path))
    }
    pub fn bind(
        &mut self,
        path: &Path,
        connection: &str,
        remote: &str,
    ) -> Result<Option<Arc<Binding>>> {
        let Some(entry) = self.entries.get_mut(path) else {
            return Ok(None);
        };
        if entry.binding.is_some() || path.try_exists()? {
            return Err("Editor path already used".into());
        }
        let binding = Arc::new(Binding {
            local: path.to_owned(),
            connection: connection.into(),
            remote: remote.into(),
            version: Mutex::default(),
            active: AtomicBool::new(true),
        });
        entry.binding = Some(binding.clone());
        Ok(Some(binding))
    }
    pub fn disconnect(&mut self, id: &str) {
        self.entries
            .retain(|_, e| e.binding.as_ref().is_none_or(|b| b.connection != id));
    }
    pub fn cleanup(&mut self) -> Value {
        let cleaned = self.entries.len();
        self.entries.clear();
        json!({"cleaned":cleaned})
    }
    pub fn unwatch(&mut self, id: &str) {
        self.entries.retain(|_, e| e.watch.as_deref() != Some(id));
    }
    pub fn watch(&mut self, p: &Value, app: AppHandle, tx: Sender<Request>) -> Result<Value> {
        let path = Path::new(field(p, "localPath")?);
        let entry = self.entries.get_mut(path).ok_or("Unknown temporary file")?;
        let b = entry.binding.clone().ok_or("Missing download")?;
        if entry.watch.is_some()
            || field(p, "connectionId")? != b.connection
            || field(p, "remotePath")? != b.remote
            || path.file_name().and_then(|n| n.to_str()) != Some(field(p, "filename")?)
            || b.version
                .lock()
                .map_err(|_| "Editor unavailable")?
                .is_none()
        {
            return Err("File does not match the completed download".into());
        }
        let initial = b.signature()?;
        let id = uuid::Uuid::new_v4().to_string();
        let worker = id.clone();
        std::thread::Builder::new()
            .name("shellx-editor".into())
            .spawn(move || monitor(app, b, tx, worker, initial))?;
        entry.watch = Some(id.clone());
        Ok(json!(id))
    }
    pub fn allow_app(&mut self, path: PathBuf) -> Result<Value> {
        let app = path.canonicalize()?;
        if !app.is_file()
            || (cfg!(windows)
                && !app
                    .extension()
                    .is_some_and(|e| e.eq_ignore_ascii_case("exe")))
        {
            return Err("Select an application executable".into());
        }
        self.apps.insert(app.clone());
        Ok(json!([app]))
    }
    pub fn launch(&self, p: &Value, external: bool) -> Result<()> {
        let (path, editor) = if external {
            (field(p, "filePath")?, Some(field(p, "appPath")?))
        } else {
            (p.as_str().ok_or("Invalid path")?, None)
        };
        let file = Path::new(path);
        let entry = self
            .entries
            .get(file)
            .filter(|e| e.watch.is_some())
            .ok_or("Select a downloaded editor file")?;
        entry
            .binding
            .as_ref()
            .ok_or("Missing download")?
            .signature()?;
        if let Some(id) = editor {
            let exe = if self.apps.contains(Path::new(id)) {
                PathBuf::from(id)
            } else {
                known_app(id)?
            };
            if exe.canonicalize()?.as_path() == file {
                return Err("Invalid editor".into());
            }
            #[cfg(debug_assertions)]
            if fixture() {
                return Ok(());
            }
            let mut command = std::process::Command::new(exe);
            #[cfg(target_os = "macos")]
            if id == "text-editor" {
                command.arg("-t");
            }
            let mut child = command.arg(file).spawn()?;
            std::thread::spawn(move || {
                let _ = child.wait();
            });
        } else {
            let ext = file
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if !matches!(
                ext.as_str(),
                "txt"
                    | "log"
                    | "md"
                    | "csv"
                    | "json"
                    | "yaml"
                    | "yml"
                    | "xml"
                    | "conf"
                    | "ini"
                    | "toml"
                    | "pdf"
                    | "png"
                    | "jpg"
                    | "jpeg"
                    | "gif"
                    | "webp"
                    | "mp3"
                    | "mp4"
                    | "wav"
                    | "zip"
                    | "gz"
                    | "tar"
                    | "docx"
                    | "xlsx"
                    | "pptx"
            ) {
                return Err("Choose a specific editor for this file type".into());
            }
            #[cfg(debug_assertions)]
            if fixture() {
                return Ok(());
            }
            open::that_detached(file)?;
        }
        Ok(())
    }
}

#[cfg(debug_assertions)]
fn fixture() -> bool {
    std::env::var_os("SHELLX_NATIVE_FIXTURE_DIR").is_some()
}

#[cfg(windows)]
fn known_app(id: &str) -> Result<PathBuf> {
    let relative = match id {
        "text-editor" | "notepad" => "System32/notepad.exe",
        "notepad++" => "Notepad++/notepad++.exe",
        "code" => "Microsoft VS Code/Code.exe",
        "typora" => "Typora/Typora.exe",
        _ => return Err("Choose an application in the picker".into()),
    };
    let roots = if matches!(id, "text-editor" | "notepad") {
        vec!["WINDIR"]
    } else {
        vec!["ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"]
    };
    for key in roots {
        if let Some(root) = std::env::var_os(key) {
            let mut dir = PathBuf::from(root);
            if key == "LOCALAPPDATA" {
                dir.push("Programs")
            }
            let path = dir.join(relative);
            if path.is_file() {
                return Ok(path);
            }
        }
    }
    Err("Editor unavailable. Browse for an application.".into())
}

#[cfg(not(windows))]
fn known_app(id: &str) -> Result<PathBuf> {
    let names: &[&str] = match id {
        "text-editor" if cfg!(target_os = "macos") => &["open"],
        "text-editor" => &[
            "gnome-text-editor",
            "gedit",
            "kate",
            "mousepad",
            "xed",
            "geany",
            "leafpad",
        ],
        "code" => &["code"],
        "typora" => &["typora"],
        _ => return Err("Choose an application in the picker".into()),
    };
    for root in ["/usr/bin", "/usr/local/bin", "/snap/bin"] {
        for name in names {
            let app = Path::new(root).join(name);
            if app.is_file() {
                return Ok(app);
            }
        }
    }
    Err("Editor unavailable".into())
}

// Wait for a stable signature across editor saves, including rename-based saves.
// A single worker serializes uploads and observes further changes after each reply.
fn monitor(
    app: AppHandle,
    b: Arc<Binding>,
    tx: Sender<Request>,
    watch: String,
    mut last: (u64, SystemTime),
) {
    let mut candidate = None;
    let mut missing = 0;
    while b.active() {
        std::thread::sleep(Duration::from_millis(350));
        if !b.active() {
            break;
        }
        let id = format!("open-with-{watch}-{}", uuid::Uuid::new_v4());
        let error = |message: &str| {
            let _=app.emit_to("main","sftp:progress",json!({"connectionId":b.connection,"id":id,"filename":b.local.file_name().and_then(|s|s.to_str()),"type":"upload","status":"error","transferredBytes":0,"totalBytes":0,"bytesPerSecond":0,"error":message}));
        };
        let Ok(current) = b.signature() else {
            missing += 1;
            if missing >= 4 {
                error("Editor file missing or unsafe. Save-back stopped.");
                break;
            }
            continue;
        };
        missing = 0;
        if current == last {
            candidate = None;
            continue;
        }
        if candidate != Some(current) {
            candidate = Some(current);
            continue;
        }
        candidate = None;
        let (reply, rx) = mpsc::sync_channel(1);
        let transfer = Transfer::save_back(app.clone(), id.clone(), b.clone(), current);
        match tx.try_send(Request::File(
            Operation::Transfer(Box::new(transfer)),
            reply,
        )) {
            Ok(()) => (),
            Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => continue,
            Err(_) => break,
        }
        match rx.recv() {
            Ok(Ok(_)) => last = current,
            Ok(Err(e)) if e == "SFTP queue full" || e == "SFTP queue timed out" => continue,
            Ok(Err(_)) => last = current,
            Err(_) => {
                if b.active() {
                    error("SSH disconnected during save-back")
                }
                break;
            }
        }
    }
}

pub fn open_url(app: &AppHandle, value: &str, trusted_only: bool) -> Result<()> {
    if value != "mailto:shubhapratimbiswas@gmail.com" {
        let url = tauri::Url::parse(value)?;
        let trusted = url.scheme() == "https"
            && matches!(
                url.host_str(),
                Some("github.com" | "youtube.com" | "www.youtube.com")
            );
        let local = !trusted_only
            && matches!(url.scheme(), "http" | "https")
            && matches!(url.host_str(), Some("localhost" | "127.0.0.1"));
        if !(trusted || local)
            || !url.username().is_empty()
            || url.password().is_some()
            || value.contains('\\')
            || value.chars().any(char::is_control)
        {
            return Err("URL not allowed".into());
        }
    }
    if prompt::fixture().is_some() || open::that_detached(value).is_ok() {
        return Ok(());
    }
    if let Some(address) = value.strip_prefix("mailto:") {
        desktop::copy(address)?;
        return Err(
            "No default mail app was available. The email address was copied to the clipboard."
                .into(),
        );
    }
    let browse = prompt::offer(
        app,
        "open-link",
        "Open link",
        "ShellX could not open the system default browser.\n\nChoose Yes to select a browser \
         for this link, or No to copy the link.",
    );
    if !browse {
        desktop::copy(value)?;
        return Err("Link copied to clipboard.".into());
    }
    let title = "Select a browser executable";
    let browser = prompt::pick(app, "browser", title, prompt::Pick::File)
        .and_then(|paths| paths.into_iter().next())
        .ok_or("No browser was selected.")?;
    if let Err(error) = std::process::Command::new(browser).arg(value).spawn() {
        desktop::copy(value)?;
        return Err(format!("Could not launch the selected browser: {error}").into());
    }
    Ok(())
}

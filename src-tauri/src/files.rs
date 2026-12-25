use crate::{
    Result, field,
    prompt::{self, Pick},
    remote::{self, Access, Reader, Writer},
};
use russh_sftp::protocol::FileAttributes;
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use tauri::{AppHandle, Emitter};
use tokio::sync::watch;

pub enum Operation {
    Endpoint(std::sync::mpsc::SyncSender<Access>),
    List(String, bool),
    Compare(String, crate::compare::Target),
    Mkdir(String),
    Create(String),
    Rename(String, String),
    Delete(String, bool),
    Chmod(String, u32),
    Transfer(Box<Transfer>),
}

pub fn remote(p: &Value, key: &str) -> Result<String> {
    let path = field(p, key)?;
    if !path.starts_with('/')
        || path.len() > 4096
        || path[1..].split('/').any(|s| matches!(s, "" | "." | ".."))
    {
        return Err("Invalid remote path".into());
    }
    Ok(path.into())
}

pub fn safe_name(name: &str) -> bool {
    let stem = name
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end()
        .to_ascii_uppercase();
    !name.is_empty()
        && !name.ends_with([' ', '.'])
        && !name.contains(['/', '\\', ':', '*', '?', '"', '<', '>', '|'])
        && !name.chars().any(char::is_control)
        && !matches!(
            stem.as_str(),
            "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
        )
        && !["COM", "LPT"].iter().any(|prefix| {
            stem.strip_prefix(prefix).is_some_and(|s| {
                s.len() == 1 && s.as_bytes()[0].is_ascii_digit() || matches!(s, "¹" | "²" | "³")
            })
        })
}

#[derive(Default)]
pub struct Registry {
    pub relays: crate::relay::Relays,
    pub editors: crate::editor::Editors,
    pub generation: u64,
    pub saves: HashMap<PathBuf, bool>,
    uploads: HashMap<PathBuf, PathBuf>,
    folders: HashMap<PathBuf, PathBuf>,
    jobs: HashMap<String, watch::Sender<Phase>>,
}

pub fn select_key(app: &AppHandle) -> Option<PathBuf> {
    let found = prompt::pick(app, "client-key", "Select SSH private key", Pick::File)?;
    found.into_iter().next()
}

pub fn save_dialog(app: &AppHandle, p: &Value) -> Result<Option<PathBuf>> {
    let name = field(p, "defaultPath")?;
    if !safe_name(name) {
        return Err("Invalid save filename".into());
    }
    let dialog = prompt::picker(app).set_file_name(name);
    let dialog = match Path::new(name).extension().and_then(|ext| ext.to_str()) {
        Some("log") => dialog
            .set_title("Save terminal log")
            .add_filter("Log files", &["log", "txt"])
            .add_filter("All files", &["*"]),
        Some("csv") => dialog
            .set_title("Export ShellX security scan")
            .add_filter("CSV", &["csv"]),
        Some("json") => dialog
            .set_title("Export ShellX security scan")
            .add_filter("JSON", &["json"]),
        _ => return Err("Unsupported export format".into()),
    };
    if let Some(dir) = prompt::fixture() {
        return Ok(Some(dir.join("export.log")));
    }
    let chosen = dialog.blocking_save_file();
    Ok(chosen.map(|path| path.into_path()).transpose()?)
}

pub fn write_export(path: &Path, replace: bool, contents: &str) -> Result<()> {
    use std::io::Write;
    let mut file = tempfile::NamedTempFile::new_in(path.parent().ok_or("Invalid export path")?)?;
    file.write_all(contents.as_bytes())?;
    file.as_file().sync_all()?;
    if replace {
        file.persist(path)?;
    } else {
        file.persist_noclobber(path)?;
    }
    Ok(())
}

pub fn pick(app: &AppHandle, folder: bool) -> Option<Vec<PathBuf>> {
    if folder {
        prompt::pick(app, "downloads", "Select download folder", Pick::Folder)
    } else {
        prompt::pick(app, "upload.bin", "Select files to upload", Pick::Files)
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Phase {
    Running,
    Paused,
    Cancelled,
    Committing,
}

impl Registry {
    pub fn clear(&mut self) {
        for tx in self.jobs.values() {
            tx.send_replace(Phase::Cancelled);
        }
        *self = Self {
            generation: self.generation + 1,
            ..Default::default()
        };
    }
    pub fn grant(&mut self, paths: Vec<PathBuf>, folder: bool) -> Result<Value> {
        let map = if folder {
            &mut self.folders
        } else {
            &mut self.uploads
        };
        for path in &paths {
            map.insert(path.clone(), path.canonicalize()?);
        }
        Ok(json!(paths))
    }
    pub fn control(&self, cmd: &str, id: &str) -> bool {
        self.jobs.get(id).is_some_and(|tx| {
            tx.send_if_modified(|phase| {
                *phase = match (cmd, *phase) {
                    ("sftp:pause-transfer", Phase::Running) => Phase::Paused,
                    ("sftp:resume-transfer", Phase::Paused) => Phase::Running,
                    ("sftp:cancel-transfer", Phase::Running | Phase::Paused) => Phase::Cancelled,
                    _ => return false,
                };
                true
            })
        })
    }
    pub fn finish(&mut self, id: &str, generation: u64) {
        if generation == self.generation {
            self.jobs.remove(id);
        }
    }
    pub fn prepare(&mut self, cmd: &str, p: &Value, app: AppHandle) -> Result<Operation> {
        use Operation::*;
        Ok(match cmd {
            "sftp:list" | "sftp:entry-type" => {
                List(field(p, "path")?.into(), cmd == "sftp:entry-type")
            }
            "sftp:mkdir" => Mkdir(remote(p, "path")?),
            "sftp:create-file" => Create(remote(p, "path")?),
            "sftp:rename" => Rename(remote(p, "oldPath")?, remote(p, "newPath")?),
            "sftp:delete" => Delete(
                remote(p, "path")?,
                p["isDirectory"].as_bool().ok_or("Invalid entry type")?,
            ),
            "sftp:change-permissions" => Chmod(
                remote(p, "path")?,
                p["mode"]
                    .as_u64()
                    .filter(|m| *m <= 0o7777)
                    .ok_or("Invalid mode")? as u32,
            ),
            "sftp:upload" | "sftp:download" => {
                let id = field(p, "transferId")?.to_owned();
                if id.len() > 128 || self.jobs.contains_key(&id) {
                    return Err("Invalid or duplicate transfer ID".into());
                }
                let connection = field(p, "connectionId")?.to_owned();
                let upload = cmd == "sftp:upload";
                let target = remote(p, "remotePath")?;
                let path = Path::new(field(p, "localPath")?);
                let mut editor = None;
                let local = if upload {
                    self.uploads
                        .get(path)
                        .ok_or("Select the upload file first")?
                        .clone()
                } else {
                    let parent = path.parent().ok_or("Invalid destination")?;
                    let name = path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .filter(|n| safe_name(n))
                        .ok_or("Unsafe download filename")?;
                    if target.rsplit('/').next() != Some(name) {
                        return Err("Download filename mismatch".into());
                    }
                    editor = self.editors.bind(path, &connection, &target)?;
                    if let Some(b) = &editor {
                        b.local.clone()
                    } else {
                        self.folders
                            .get(parent)
                            .ok_or("Select the download folder first")?
                            .join(name)
                    }
                };
                let (tx, rx) = watch::channel(Phase::Running);
                self.jobs.insert(id.clone(), tx.clone());
                Transfer(Box::new(self::Transfer {
                    editor,
                    signature: None,
                    app,
                    id,
                    connection,
                    upload,
                    local,
                    target,
                    tx,
                    rx,
                    done: 0,
                    total: 0,
                    start: Instant::now(),
                }))
            }
            _ => return Err("Unsupported SFTP operation".into()),
        })
    }
}

pub async fn execute(s: &Access, op: Operation) -> Result<Value> {
    use Operation::*;
    match op {
        List(..) | Endpoint(..) => unreachable!(),
        Compare(path, target) => return crate::compare::read(s, &path, target).await,
        Mkdir(path) => s.create_dir(&path).await?,
        Create(path) => s.create_file(&path).await?,
        Rename(old, new) => s.rename(&old, &new).await?,
        Delete(path, true) => s.remove_dir(&path).await?,
        Delete(path, false) => s.remove_file(&path).await?,
        Chmod(path, mode) => {
            let old = s.lstat(&path).await?.ok_or("No such file")?;
            if !matches!(
                old.permissions.unwrap_or_default() & 0o170000,
                0o100000 | 0o040000
            ) {
                return Err("Expected regular file or directory".into());
            }
            s.set_attributes(&path, remote::mode(mode)).await?;
        }
        Transfer(mut t) => {
            let result = if t.upload {
                t.upload(s).await
            } else {
                t.download(s).await
            };
            match &result {
                Ok(()) => t.emit("completed", None),
                Err(e) => t.emit("error", Some(e.to_string())),
            }
            result?;
        }
    }
    Ok(Value::Null)
}

pub struct Transfer {
    editor: Option<std::sync::Arc<crate::editor::Binding>>,
    signature: Option<(u64, std::time::SystemTime)>,
    app: AppHandle,
    id: String,
    connection: String,
    upload: bool,
    local: PathBuf,
    target: String,
    tx: watch::Sender<Phase>,
    rx: watch::Receiver<Phase>,
    done: u64,
    total: u64,
    start: Instant,
}

async fn confirm(app: AppHandle, path: String) -> Result<()> {
    let agreed = tokio::task::spawn_blocking(move || {
        prompt::confirm(&app, "overwrite", "Replace existing file?", &path)
    })
    .await?;
    if !agreed {
        return Err("Overwrite declined".into());
    }
    Ok(())
}

impl Transfer {
    pub fn save_back(
        app: AppHandle,
        id: String,
        b: std::sync::Arc<crate::editor::Binding>,
        signature: (u64, std::time::SystemTime),
    ) -> Self {
        let (tx, rx) = watch::channel(Phase::Running);
        Self {
            app,
            id,
            connection: b.connection.clone(),
            upload: true,
            local: b.local.clone(),
            target: b.remote.clone(),
            tx,
            rx,
            done: 0,
            total: 0,
            start: Instant::now(),
            editor: Some(b),
            signature: Some(signature),
        }
    }
    async fn check_remote(&self, s: &Access, attrs: Option<FileAttributes>) -> Result<()> {
        if let Some(b) = &self.editor {
            let known = *b.version.lock().map_err(|_| "Editor unavailable")?;
            let now = match attrs {
                Some(attrs) if attrs.permissions.unwrap_or(0) & 0o170000 == 0o100000 => {
                    s.version(&self.target, &attrs).await?
                }
                _ => None,
            };
            if known.is_none() || known != now {
                return Err("Remote file changed. Reopen it before saving.".into());
            }
        }
        Ok(())
    }
    fn set_version(&self, version: Option<(u64, Option<u32>)>) -> Result<()> {
        if let Some(b) = &self.editor {
            *b.version.lock().map_err(|_| "Editor unavailable")? = version;
        }
        Ok(())
    }
    fn emit(&self, status: &str, error: Option<String>) {
        let _=self.app.emit_to("main","sftp:progress",json!({
            "id":self.id,"connectionId":self.connection,"type":if self.upload{"upload"}else{"download"},
            "filename":self.target.rsplit('/').next(),"status":status,"error":error,"transferredBytes":self.done,
            "totalBytes":self.total,"bytesPerSecond":(self.done as f64/self.start.elapsed().as_secs_f64().max(0.001)) as u64
        }));
    }
    async fn checkpoint(&mut self, commit: bool) -> Result<()> {
        loop {
            if let Some(b) = &self.editor {
                if !b.active() {
                    return Err("Editor closed".into());
                }
                if commit && self.upload && Some(b.signature()?) != self.signature {
                    return Err("Editor file changed during save".into());
                }
            }
            let phase = *self.rx.borrow_and_update();
            match phase {
                Phase::Paused => {
                    self.emit("paused", None);
                    self.rx.changed().await?;
                    self.emit("progress", None);
                }
                Phase::Running if !commit => return Ok(()),
                Phase::Running => {
                    if self.tx.send_if_modified(|p| {
                        if *p == Phase::Running {
                            *p = Phase::Committing;
                            true
                        } else {
                            false
                        }
                    }) {
                        return Ok(());
                    }
                }
                _ => return Err("Transfer cancelled".into()),
            }
        }
    }
    async fn copy(&mut self, src: &mut Reader, dst: &mut Writer) -> Result<()> {
        // A shell command can stay blocked for long, so cancelling interrupts it.
        // SFTP requests time out on their own and must not be left half done.
        let shell = matches!(src, Reader::Shell(_)) || matches!(dst, Writer::Shell(_));
        let mut phases = self.rx.clone();
        let mut buf = vec![0; 64 * 1024];
        self.start = Instant::now();
        let mut last = self.start;
        self.emit("progress", None);
        loop {
            self.checkpoint(false).await?;
            let step = async {
                let n = src.read(&mut buf).await?;
                if n as u64 > self.total - self.done {
                    return Err("Source grew during transfer".into());
                }
                dst.write(&buf[..n]).await?;
                Result::Ok(n)
            };
            let n = tokio::select! {
                n = step => n?,
                _ = phases.wait_for(|phase| *phase == Phase::Cancelled), if shell => {
                    return Err("Transfer cancelled".into());
                }
            };
            if n == 0 {
                break;
            }
            self.done += n as u64;
            if last.elapsed() >= Duration::from_millis(200) {
                self.emit("progress", None);
                last = Instant::now();
            }
        }
        if self.done != self.total {
            return Err("Transfer size mismatch".into());
        }
        Ok(())
    }
    async fn upload(&mut self, s: &Access) -> Result<()> {
        if !tokio::fs::symlink_metadata(&self.local).await?.is_file() {
            return Err("Invalid upload source".into());
        }
        let src = tokio::fs::File::open(&self.local).await?;
        self.total = src.metadata().await?.len();
        let target = self.target.clone();
        let previous = match s.lstat(&target).await? {
            Some(attrs) => {
                let mode = attrs.permissions.unwrap_or_default();
                if mode & 0o170000 != 0o100000 {
                    return Err("Invalid overwrite target".into());
                }
                if self.editor.is_some() {
                    self.check_remote(s, Some(attrs)).await?;
                } else {
                    confirm(self.app.clone(), target.clone()).await?;
                }
                Some(mode & 0o777)
            }
            None if self.editor.is_some() => {
                return Err("Remote file missing. Reopen it before saving.".into());
            }
            None => None,
        };
        self.checkpoint(false).await?;
        let mut src = Reader::Local(src);
        let mut dst = s
            .stage(&target, self.total, previous, previous.is_some())
            .await?;
        let ready: Result<Option<u32>> = async {
            self.copy(&mut src, &mut dst).await?;
            let modified = dst.finish().await?;
            if self.editor.is_some() {
                self.check_remote(s, s.lstat(&target).await?).await?;
            }
            self.checkpoint(true).await?;
            Ok(modified)
        }
        .await;
        let modified = match ready {
            Ok(modified) => modified,
            Err(e) => {
                dst.abort().await;
                return Err(e);
            }
        };
        dst.commit().await?;
        if self.editor.is_some() {
            let mut attrs = FileAttributes::empty();
            attrs.size = Some(self.total);
            attrs.mtime = modified;
            // Without a version the next save asks to reopen the file.
            self.set_version(s.version(&target, &attrs).await.unwrap_or(None))?;
        }
        Ok(())
    }
    async fn download(&mut self, s: &Access) -> Result<()> {
        let replace = match tokio::fs::symlink_metadata(&self.local).await {
            Ok(m) if m.is_file() => {
                confirm(self.app.clone(), self.local.display().to_string()).await?;
                true
            }
            Ok(_) => return Err("Invalid download destination".into()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(e) => return Err(e.into()),
        };
        let (mut src, attrs) = s.open(&self.target).await?;
        self.total = attrs.size.ok_or("Missing remote file size")?;
        if attrs.permissions.is_some_and(|m| m & 0o170000 != 0o100000) {
            return Err("Expected regular file".into());
        }
        // Taken before the content, so a change during the download is noticed.
        let version = match self.editor {
            Some(_) => s.version(&self.target, &attrs).await?,
            None => None,
        };
        let tmp =
            tempfile::NamedTempFile::new_in(self.local.parent().ok_or("Invalid destination")?)?;
        let mut dst = Writer::Local(tokio::fs::File::from_std(tmp.reopen()?));
        self.copy(&mut src, &mut dst).await?;
        src.close().await?;
        dst.finish().await?;
        drop(dst);
        self.checkpoint(true).await?;
        if replace {
            tmp.persist(&self.local)?;
        } else {
            tmp.persist_noclobber(&self.local)?;
        }
        self.set_version(version)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reject_unsafe_names_and_paths() {
        for name in [
            "", ".", "..", "a/b", "a\\b", "x:y", "con.txt", "LPT1", "aux .txt", "abc. ", "abc.",
        ] {
            assert!(!safe_name(name), "{name}");
        }
        assert!(safe_name("notes 1.txt"));
        for path in ["relative", "/", "/a/..", "/a/./b", "//root", "/a/"] {
            assert!(remote(&json!({"path":path}), "path").is_err());
        }
    }
    #[test]
    fn lock_invalidates_grants_and_cancels_paused_work() {
        let mut registry = Registry::default();
        let dir = tempfile::tempdir().unwrap();
        registry.grant(vec![dir.path().to_owned()], true).unwrap();
        let (tx, rx) = watch::channel(Phase::Running);
        registry.jobs.insert("id".into(), tx);
        assert!(registry.control("sftp:pause-transfer", "id"));
        assert!(!registry.control("sftp:pause-transfer", "id"));
        registry.clear();
        assert!(*rx.borrow() == Phase::Cancelled);
        assert!(registry.folders.is_empty());
        assert!(!registry.control("sftp:resume-transfer", "id"));
    }
}

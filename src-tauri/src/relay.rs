mod direct;
use crate::{
    Result, field,
    files::{self, Operation},
    remote::Access,
    terminal::{Link, Request, Terminal},
};
use russh_sftp::protocol::FileAttributes;
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU8, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};
use tauri::{AppHandle, Emitter};
use tokio::sync::mpsc::Sender;

const RUNNING: u8 = 0;
const CANCELLED: u8 = 1;
const COMMITTING: u8 = 2;

#[derive(Default)]
pub struct Relays(HashMap<String, Arc<AtomicU8>>);
impl Relays {
    pub fn start(&mut self, id: &str) -> Result<Arc<AtomicU8>> {
        if id.len() > 128 || self.0.contains_key(id) || self.0.len() >= 8 {
            return Err("Duplicate ID or too many relays".into());
        }
        let flag = Arc::new(AtomicU8::new(RUNNING));
        self.0.insert(id.into(), flag.clone());
        Ok(flag)
    }
    pub fn cancel(&self, id: &str) -> bool {
        self.0.get(id).is_some_and(|flag| {
            flag.compare_exchange(RUNNING, CANCELLED, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        })
    }
    pub fn finish(&mut self, id: &str, flag: &Arc<AtomicU8>) {
        if self.0.get(id).is_some_and(|f| Arc::ptr_eq(f, flag)) {
            self.0.remove(id);
        }
    }
}
impl Drop for Relays {
    fn drop(&mut self) {
        for id in self.0.keys() {
            self.cancel(id);
        }
    }
}
struct Endpoint {
    tx: Sender<Request>,
    live: Arc<AtomicBool>,
    link: Arc<Link>,
    profile: Value,
}
impl Endpoint {
    fn files(&self) -> Result<Access> {
        let (reply, response) = mpsc::sync_channel(1);
        let (send, receive) = mpsc::sync_channel(1);
        self.tx
            .try_send(Request::File(Operation::Endpoint(send), reply))
            .map_err(|_| "SSH busy or closed")?;
        response.recv_timeout(Duration::from_secs(25))??;
        Ok(receive.recv()?)
    }
}
struct Item {
    suffix: String,
    attrs: FileAttributes,
    dir: bool,
}

pub struct Job {
    app: AppHandle,
    p: Value,
    source: Endpoint,
    destination: Endpoint,
    path: String,
    base: String,
    name: String,
    policy: String,
    is_dir: bool,
    /// The transfer reads files through symbolic links.
    links: bool,
    mode: &'static str,
    message: String,
    reason: Option<String>,
    buffer: usize,
    start: Instant,
    last: Instant,
    total: u64,
    done: u64,
    files: usize,
    count: usize,
}

fn valid(name: &str) -> bool {
    !matches!(name, "" | "." | "..") && !name.contains(['/', '\0'])
}
/// Whether this is a folder, or nothing for anything but folders and files.
fn kind(attrs: &FileAttributes) -> Option<bool> {
    match attrs.permissions.unwrap_or_default() & 0o170000 {
        0o040000 => Some(true),
        0o100000 => Some(false),
        _ => None,
    }
}
fn copy_name(name: &str, dir: bool, index: usize) -> String {
    let split = name
        .rfind('.')
        .filter(|i| !dir && *i > 0)
        .unwrap_or(name.len());
    format!("{}_copy{}{}", &name[..split], index, &name[split..])
}
impl Job {
    pub fn new(app: AppHandle, sessions: &HashMap<String, Terminal>, p: Value) -> Result<Self> {
        let endpoint = |key| -> Result<Endpoint> {
            let t = sessions.get(field(&p, key)?).ok_or("Session closed")?;
            Ok(Endpoint {
                tx: t.tx.clone(),
                live: t.live.clone(),
                link: t.link.clone(),
                profile: t.profile.clone().unwrap_or_default(),
            })
        };
        if p["sourceConnectionId"] == p["destinationConnectionId"] {
            return Err("Choose a different destination connection".into());
        }
        let source = endpoint("sourceConnectionId")?;
        let destination = endpoint("destinationConnectionId")?;
        let path = files::remote(&p, "sourcePath")?;
        let base = if p["destinationDirectory"] == "/" {
            String::new()
        } else {
            files::remote(&p, "destinationDirectory")?
        };
        let name = field(&p, "sourceName")?.to_owned();
        if !valid(&name) || path.rsplit('/').next() != Some(name.as_str()) {
            return Err("Invalid relay name".into());
        }
        let policy = field(&p, "conflictPolicy")?.to_owned();
        if !matches!(policy.as_str(), "ask" | "skip" | "overwrite" | "rename") {
            return Err("Invalid conflict policy".into());
        }
        // For a link, the target decides once the session answers.
        let (is_dir, links) = match field(&p, "itemType")? {
            "directory" => (true, false),
            "file" => (false, false),
            "symlink" => (false, true),
            _ => return Err("Invalid item type".into()),
        };
        for k in ["preservePermissions", "preserveTimestamps"] {
            if !p[k].is_boolean() {
                return Err("Invalid metadata option".into());
            }
        }
        let buffer = if p["bufferSizeBytes"].is_null() {
            65536
        } else {
            p["bufferSizeBytes"]
                .as_u64()
                .filter(|n| (65536..=1048576).contains(n))
                .ok_or("Invalid buffer size")? as usize
        };
        Ok(Self {
            app,
            p,
            source,
            destination,
            path,
            base,
            name,
            policy,
            is_dir,
            links,
            mode: "relay",
            message: "Relaying through ShellX".into(),
            reason: None,
            buffer,
            start: Instant::now(),
            last: Instant::now(),
            total: 0,
            done: 0,
            files: 0,
            count: 0,
        })
    }
    fn check(&self, flag: &AtomicU8) -> Result<()> {
        if flag.load(Ordering::Acquire) == CANCELLED
            || !self.source.live.load(Ordering::Acquire)
            || !self.destination.live.load(Ordering::Acquire)
        {
            return Err("Relay cancelled or session closed".into());
        }
        Ok(())
    }
    fn event(&self, status: &str, phase: &str, error: Option<String>) {
        let p = &self.p;
        let _=self.app.emit_to("main","sftp:progress",json!({
            "type":"relay","relayMode":self.mode,"relayPhase":phase,"id":p["transferId"],"status":status,
            "connectionId":p["destinationConnectionId"],"sourceConnectionId":p["sourceConnectionId"],"destinationConnectionId":p["destinationConnectionId"],
            "sourcePath":self.path,"destinationDirectory":p["destinationDirectory"],"destinationPath":format!("{}/{}",self.base,self.name),
            "filename":self.name,"sourceLabel":p["sourceLabel"],"destinationLabel":p["destinationLabel"],
            "totalBytes":self.total,"transferredBytes":self.done,"overallTotalBytes":self.total,"overallTransferredBytes":self.done,
            "filesTransferred":self.files,"totalFiles":self.count,"bytesPerSecond":(self.done as f64/self.start.elapsed().as_secs_f64().max(0.001)) as u64,
            "routeMessage":self.message,"fallbackReason":self.reason,"error":error
        }));
    }
    pub fn run(mut self, flag: &AtomicU8) -> Result<Value> {
        self.event("progress", "queued", None);
        let result = (|| {
            self.check(flag)?;
            let src = self.source.files()?;
            self.check(flag)?;
            let dst = self.destination.files()?;
            tauri::async_runtime::block_on(self.relay(&src, &dst, flag))
        })();
        match &result {
            Ok(Value::Null) => self.event("completed", "completed", None),
            Err(e) => self.event("error", "transferring", Some(e.to_string())),
            _ => (),
        }
        result
    }
    async fn plan(&mut self, s: &Access, flag: &AtomicU8) -> Result<Vec<Item>> {
        let mut pending = vec![String::new()];
        let mut items = Vec::new();
        while let Some(suffix) = pending.pop() {
            self.check(flag)?;
            let path = format!("{}{}", self.path, suffix);
            let mut attrs = s.lstat(&path).await?.ok_or("Source changed before relay")?;
            let mut dir = kind(&attrs);
            if attrs.permissions.unwrap_or_default() & 0o170000 == 0o120000 {
                // The content of a linked file is copied. A linked folder inside
                // the tree could lead anywhere, also back to where it started.
                self.links = true;
                attrs = s
                    .stat(&path)
                    .await
                    .map_err(|e| format!("Cannot follow the link {path}: {e}"))?;
                dir = kind(&attrs).filter(|dir| !dir || suffix.is_empty());
            }
            let Some(dir) = dir else {
                return Err(format!("Cannot relay {path}. It is not a file or folder.").into());
            };
            if suffix.is_empty() && dir != self.is_dir {
                return Err("Source type changed".into());
            }
            if dir {
                for entry in s.read_dir(&path).await? {
                    let name = entry.name.as_str();
                    if matches!(name, "." | "..") {
                        continue;
                    }
                    if !valid(name)
                        || items.len() + pending.len() >= 100_000
                        || self.path.len() + suffix.len() + name.len() + 1 > 4096
                    {
                        return Err("Invalid or oversized relay tree".into());
                    }
                    pending.push(format!("{suffix}/{name}"));
                }
            } else {
                self.total = self
                    .total
                    .checked_add(attrs.size.ok_or("Missing file size")?)
                    .ok_or("Relay size overflow")?;
                self.count += 1;
            }
            items.push(Item { suffix, attrs, dir });
        }
        Ok(items)
    }
    async fn relay(&mut self, src: &Access, dst: &Access, flag: &AtomicU8) -> Result<Value> {
        if self.links {
            self.is_dir = kind(&src.stat(&self.path).await?).ok_or("Cannot relay this link")?;
        }
        let mut target = format!("{}/{}", self.base, self.name);
        let mut replace = false;
        if let Some(old) = dst.lstat(&target).await? {
            match self.policy.as_str() {
                "ask" => return Ok(json!("conflict")),
                "skip" => return Ok(Value::Null),
                "overwrite" => {
                    if self.is_dir || old.permissions.unwrap_or_default() & 0o170000 != 0o100000 {
                        return Err("Choose rename for directory or non-file conflicts".into());
                    }
                    replace = true;
                }
                _ => {
                    for index in 1..=999 {
                        self.check(flag)?;
                        let name = copy_name(&self.name, self.is_dir, index);
                        target = format!("{}/{}", self.base, name);
                        if dst.lstat(&target).await?.is_none() {
                            self.name = name;
                            break;
                        }
                        if index == 999 {
                            return Err("No available copy name".into());
                        }
                    }
                }
            }
        }
        let items = self.plan(src, flag).await?;
        let new_stage = || format!("{}/.shellx-{}.part", self.base, uuid::Uuid::new_v4());
        let mut stage = new_stage();
        let spare = new_stage();
        let direct = self.direct(src, dst, &stage, &items, flag).await?;
        // Leftovers of a failed direct copy must not get in the way.
        if direct.is_none() {
            stage = spare;
            self.event("progress", "transferring", None);
        }
        let mut created = vec![];
        let mut buf = vec![0; self.buffer];
        let result: Result<()> = async {
            for item in items.iter().filter(|_| direct.is_none()) {
                self.check(flag)?;
                let out = format!("{stage}{}", item.suffix);
                if item.dir {
                    dst.create_dir(&out).await?;
                    created.push((out, true));
                    continue;
                }
                let from = format!("{}{}", self.path, item.suffix);
                let (mut reader, before) = src.open(&from).await?;
                if before.size != item.attrs.size
                    || before.mtime != item.attrs.mtime
                    || before.permissions.unwrap_or(0) & 0o170000 != 0o100000
                {
                    return Err("Source changed before relay".into());
                }
                let size = item.attrs.size.unwrap_or_default();
                // Private until the final permissions are set, if they are kept.
                let mode = (self.p["preservePermissions"] == true).then_some(0o600);
                let mut writer = dst.create(&out, size, mode).await?;
                created.push((out, false));
                let mut remaining = size;
                let copied: Result<()> = async {
                    loop {
                        self.check(flag)?;
                        let n = reader.read(&mut buf).await?;
                        if n == 0 {
                            break;
                        }
                        remaining = remaining
                            .checked_sub(n as u64)
                            .ok_or("Source grew during relay")?;
                        writer.write(&buf[..n]).await?;
                        self.done += n as u64;
                        if self.last.elapsed() >= Duration::from_millis(200) {
                            self.event("progress", "transferring", None);
                            self.last = Instant::now();
                        }
                    }
                    if remaining != 0 || reader.modified().await? != before.mtime {
                        return Err("Source changed during relay".into());
                    }
                    writer.finish().await?;
                    Ok(())
                }
                .await;
                if copied.is_err() {
                    writer.abort().await;
                    return copied;
                }
                writer.commit().await?;
                reader.close().await?;
                self.files += 1;
            }
            self.event("progress", "finalizing", None);
            for (index, item) in items.iter().enumerate().rev() {
                if direct
                    .as_ref()
                    .is_some_and(|differ| differ.binary_search(&index).is_err())
                {
                    continue;
                }
                self.check(flag)?;
                let mut attrs = FileAttributes::empty();
                if self.p["preservePermissions"] == true {
                    attrs.permissions = item.attrs.permissions.map(|mode| mode & 0o777)
                }
                if self.p["preserveTimestamps"] == true && item.attrs.mtime.is_some() {
                    attrs.mtime = item.attrs.mtime;
                    attrs.atime = item.attrs.atime.or(attrs.mtime);
                }
                if attrs.permissions.is_some() || attrs.mtime.is_some() {
                    dst.set_attributes(&format!("{stage}{}", item.suffix), attrs)
                        .await?;
                }
            }
            self.check(flag)?;
            flag.compare_exchange(RUNNING, COMMITTING, Ordering::AcqRel, Ordering::Acquire)
                .map_err(|_| "Relay cancelled")?;
            if replace {
                dst.replace(&stage, &target).await?;
            } else {
                dst.rename(&stage, &target).await?;
            }
            Ok(())
        }
        .await;
        if result.is_err() {
            if let (Some(_), Some(session)) = (&direct, self.destination.link.ssh.get()) {
                self.discard(session, &stage).await;
            }
            for (path, dir) in created.into_iter().rev() {
                if dir {
                    let _ = dst.remove_dir(&path).await;
                } else {
                    let _ = dst.remove_file(&path).await;
                }
            }
        }
        result?;
        Ok(Value::Null)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn copy_names() {
        assert_eq!(copy_name("a.tar.gz", false, 1), "a.tar_copy1.gz");
        assert_eq!(copy_name(".env", false, 2), ".env_copy2");
        assert_eq!(copy_name("dir.b", true, 3), "dir.b_copy3");
    }
    #[test]
    fn cancellation_respects_commit() {
        let mut jobs = Relays::default();
        let flag = jobs.start("job").unwrap();
        assert!(jobs.start("job").is_err());
        flag.store(COMMITTING, Ordering::Release);
        assert!(!jobs.cancel("job"));
        jobs.finish("job", &flag);
        assert!(jobs.start("job").is_ok());
        assert!(jobs.cancel("job"));
    }
}

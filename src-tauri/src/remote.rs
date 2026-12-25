//! Remote files over SFTP, or over plain shell commands when a server has no
//! SFTP subsystem. Callers see one interface, so transfers, relay, comparison
//! and editor saves behave the same with both.
use crate::{
    Result, js,
    terminal::ssh::{self, Command, Handle},
};
use russh_sftp::{
    client::{SftpSession, error::Error as SftpError, fs::File},
    protocol::{FileAttributes, OpenFlags, StatusCode},
};
use serde_json::{Value, json};
use shellx_ssh_shell_files as shell;
use std::{sync::Arc, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const COMMAND_LIMIT: Duration = Duration::from_secs(20);
const LISTING_LIMIT: usize = 16 * 1024 * 1024;
/// Login scripts may print this much before the command starts.
const PREAMBLE: usize = 32 * 1024;
/// A download asks for one block at a time and stays this many blocks ahead.
/// `cat` would keep sending during a pause and block the whole SSH connection.
const BLOCK: u64 = 1024 * 1024;
const AHEAD: u64 = 2;
const IDLE: Duration = Duration::from_secs(30);
const MISSING: u32 = 44;

#[derive(Clone)]
pub enum Access {
    Sftp(Arc<SftpSession>),
    Shell(Arc<Handle>),
}

pub struct Entry {
    pub name: String,
    pub attrs: FileAttributes,
}

pub fn mode(bits: u32) -> FileAttributes {
    let mut attrs = FileAttributes::empty();
    attrs.permissions = Some(bits);
    attrs
}

impl Access {
    /// Checks that the login shell can run file commands at all.
    pub async fn probe_shell(session: Arc<Handle>) -> Result<Self> {
        attributes(&collect(&session, "ls -ldn \"$p\"", &["."]).await?)?;
        Ok(Self::Shell(session))
    }
    pub fn method(&self) -> &'static str {
        match self {
            Self::Sftp(_) => "sftp",
            Self::Shell(_) => "ssh-shell",
        }
    }
    pub async fn canonicalize(&self, path: &str) -> Result<String> {
        Ok(match self {
            Self::Sftp(s) => s.canonicalize(path).await?,
            Self::Shell(s) => {
                let output = collect(s, "cd -P \"$p\" && pwd -P", &[path]).await?;
                shell::parse_realpath_output(&output).map_err(js::error)?
            }
        })
    }
    pub async fn stat(&self, path: &str) -> Result<FileAttributes> {
        match self {
            Self::Sftp(s) => Ok(s.metadata(path).await?),
            Self::Shell(s) => attributes(&collect(s, "ls -Ldn \"$p\"", &[path]).await?),
        }
    }
    /// Describes the entry itself, not what a link points to.
    pub async fn lstat(&self, path: &str) -> Result<Option<FileAttributes>> {
        match self {
            Self::Sftp(s) => match s.symlink_metadata(path).await {
                Ok(attrs) => Ok(Some(attrs)),
                Err(SftpError::Status(e)) if e.status_code == StatusCode::NoSuchFile => Ok(None),
                Err(e) => Err(e.into()),
            },
            Self::Shell(s) => {
                let (code, text) = attempt(s, &shell::build_lstat_script(), &[path]).await?;
                match code {
                    Some(MISSING) => Ok(None),
                    _ => Ok(Some(attributes(&text?)?)),
                }
            }
        }
    }
    pub async fn read_dir(&self, path: &str) -> Result<Vec<Entry>> {
        match self {
            Self::Sftp(s) => Ok(s
                .read_dir(path)
                .await?
                .map(|entry| Entry {
                    name: entry.file_name(),
                    attrs: entry.metadata(),
                })
                .collect()),
            Self::Shell(s) => {
                let output = collect(s, &shell::build_readdir_script(), &[path]).await?;
                shell::parse_directory_listing_data(&output)
                    .map_err(js::error)?
                    .into_iter()
                    .map(|item| {
                        Ok(Entry {
                            name: item["filename"].as_str().ok_or("Invalid name")?.into(),
                            attrs: convert(&item["attrs"])?,
                        })
                    })
                    .collect()
            }
        }
    }
    async fn run(&self, script: &str, paths: &[&str]) -> Result<()> {
        let Self::Shell(session) = self else {
            return Err("SSH shell file access is not in use".into());
        };
        collect(session, script, paths).await.map(drop)
    }
    pub async fn create_dir(&self, path: &str) -> Result<()> {
        match self {
            Self::Sftp(s) => Ok(s.create_dir(path).await?),
            _ => self.run("mkdir \"$p\"", &[path]).await,
        }
    }
    pub async fn remove_dir(&self, path: &str) -> Result<()> {
        match self {
            Self::Sftp(s) => Ok(s.remove_dir(path).await?),
            _ => self.run("rmdir \"$p\"", &[path]).await,
        }
    }
    pub async fn remove_file(&self, path: &str) -> Result<()> {
        match self {
            Self::Sftp(s) => Ok(s.remove_file(path).await?),
            _ => self.run("rm -f \"$p\"", &[path]).await,
        }
    }
    /// Fails when the file exists.
    pub async fn create_file(&self, path: &str) -> Result<()> {
        match self {
            Self::Sftp(s) => Ok(s.open_with_flags(path, exclusive()).await?.close().await?),
            _ => {
                let script =
                    "if [ -e \"$p\" ] || [ -L \"$p\" ]; then exit 1; fi; (set -C; : > \"$p\")";
                self.run(script, &[path]).await
            }
        }
    }
    /// Fails when the new name exists.
    pub async fn rename(&self, old: &str, new: &str) -> Result<()> {
        match self {
            Self::Sftp(s) => Ok(s.rename(old, new).await?),
            _ => {
                let script = "decode \"$1\"; if [ -e \"$value\" ] || [ -L \"$value\" ]; \
                    then exit 1; fi; mv \"$p\" \"$value\"";
                self.run(script, &[old, new]).await
            }
        }
    }
    /// Swaps in a new regular file in one step.
    pub async fn replace(&self, from: &str, target: &str) -> Result<()> {
        match self {
            Self::Sftp(s) => {
                if !s.posix_rename(from, target).await? {
                    return Err("Server does not support atomic replacement".into());
                }
                Ok(())
            }
            _ => {
                let script = "decode \"$1\"; if [ -L \"$value\" ]; then exit 1; fi; \
                    [ -f \"$value\" ] || exit 1; mv -f \"$p\" \"$value\"";
                self.run(script, &[from, target]).await
            }
        }
    }
    /// Changes permissions and times. Plain commands have no portable way to set
    /// exact times, so the shell leaves those as they are.
    pub async fn set_attributes(&self, path: &str, attrs: FileAttributes) -> Result<()> {
        match (self, attrs.permissions) {
            (Self::Sftp(s), _) => Ok(s.set_metadata(path, attrs).await?),
            (_, Some(bits)) => {
                let octal = shell::normalize_chmod_mode(&json!(bits)).map_err(js::error)?;
                self.run(&format!("chmod {octal} \"$p\""), &[path]).await
            }
            _ => Ok(()),
        }
    }
    /// Identifies the content of a file, to notice changes made by others.
    /// `ls` has no exact time, so the shell compares a checksum instead.
    pub async fn version(
        &self,
        path: &str,
        attrs: &FileAttributes,
    ) -> Result<Option<(u64, Option<u32>)>> {
        let mark = match self {
            Self::Sftp(_) => attrs.mtime,
            Self::Shell(s) => {
                let output = collect(s, "cksum < \"$p\"", &[path]).await?;
                let sum = output
                    .split_whitespace()
                    .next()
                    .and_then(|v| v.parse().ok());
                Some(sum.ok_or("The server returned an invalid checksum")?)
            }
        };
        Ok(attrs.size.map(|size| (size, mark)))
    }

    pub async fn open(&self, path: &str) -> Result<(Reader, FileAttributes)> {
        match self {
            Self::Sftp(s) => {
                let file = s.open(path).await?;
                let attrs = file.metadata().await?;
                Ok((Reader::Sftp(Box::new(file)), attrs))
            }
            Self::Shell(s) => {
                let attrs = self.stat(path).await?;
                let marker = marker();
                let script = format!(
                    "test -f \"$p\" && test -r \"$p\" || exit 1; exec 3< \"$p\" || exit 1; \
                     printf '%s\\000' {marker}; \
                     while read -r next; do dd bs=262144 count=4 <&3 2>/dev/null || exit 1; done; exit 0"
                );
                let command = Command::open(s, &wrap(&script, &[path])?, LISTING_LIMIT).await?;
                let blocks = attrs.size.unwrap_or(0) / BLOCK + 1;
                Ok((
                    Reader::Shell(Box::new(Download {
                        command,
                        start: Start::new(&marker),
                        pending: Vec::new(),
                        used: 0,
                        received: 0,
                        asked: 0,
                        blocks,
                        ended: false,
                    })),
                    attrs,
                ))
            }
        }
    }

    /// Prepares a new version of `target` beside it. Nothing at `target` changes
    /// before `commit`. `mode` is missing for the server's own default. Without
    /// `replace` an existing file is refused.
    pub async fn stage(
        &self,
        target: &str,
        size: u64,
        mode: Option<u32>,
        replace: bool,
    ) -> Result<Writer> {
        let parent = target.rsplit_once('/').ok_or("Invalid remote path")?.0;
        let staged = format!("{parent}/.shellx-{}.part", uuid::Uuid::new_v4());
        self.writer(staged, target, size, mode, replace).await
    }
    /// Writes a new file directly, for a folder that is itself still staged.
    pub async fn create(&self, path: &str, size: u64, mode: Option<u32>) -> Result<Writer> {
        self.writer(path.into(), path, size, mode, false).await
    }
    async fn writer(
        &self,
        staged: String,
        target: &str,
        size: u64,
        bits: Option<u32>,
        replace: bool,
    ) -> Result<Writer> {
        Ok(match self {
            Self::Sftp(s) => {
                let attrs = bits.map_or_else(FileAttributes::empty, mode);
                let file = s
                    .open_with_flags_and_attributes(staged.clone(), exclusive(), attrs)
                    .await?;
                Writer::Sftp {
                    session: s.clone(),
                    file: Some(Box::new(file)),
                    staged,
                    target: target.into(),
                    size,
                    replace,
                }
            }
            Self::Shell(s) => {
                let marker = marker();
                let mode = match bits {
                    // A replaced file keeps what it has.
                    Some(bits) if !replace => {
                        let octal = shell::normalize_chmod_mode(&json!(bits)).map_err(js::error)?;
                        format!("chmod {octal} \"$temp/file\" || exit 1;")
                    }
                    _ => String::new(),
                };
                Writer::Shell(Box::new(Upload {
                    session: s.clone(),
                    command: None,
                    line: wrap(&upload_script(&marker, size, &mode, replace), &[target])?,
                    marker,
                    held: Vec::new(),
                }))
            }
        })
    }
}

pub fn exclusive() -> OpenFlags {
    OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::EXCLUDE
}

/// Collects the file in a private folder, checks its size and then moves it. A
/// replaced file keeps its owner and permissions. The trap removes the folder.
fn upload_script(marker: &str, size: u64, mode: &str, replace: bool) -> String {
    let (prepare, check) = if replace {
        (
            "[ -f \"$p\" ] && [ -w \"$p\" ] && cp -p \"$p\" \"$temp/file\" || exit 1;",
            "[ -f \"$p\" ] && [ -w \"$p\" ] || exit 1;",
        )
    } else {
        ("", "if [ -e \"$p\" ]; then exit 1; fi;")
    };
    format!(
        "base=${{p%/*}}; temp=${{base:-/}}/.{marker}; \
         (umask 077; mkdir \"$temp\") || exit 1; \
         trap 'rm -f \"$temp/file\"; rmdir \"$temp\"' 0; \
         trap 'exit 1' HUP INT TERM; \
         if [ -L \"$p\" ]; then exit 1; fi; {prepare} \
         cat > \"$temp/file\" || exit 1; \
         actual=$(wc -c < \"$temp/file\") || exit 1; \
         [ \"$actual\" -eq {size} ] || exit 1; \
         if [ -L \"$p\" ]; then exit 1; fi; {check} {mode} \
         mv -f \"$temp/file\" \"$p\" && printf '%s\\000' {marker};"
    )
}

fn marker() -> String {
    format!("shellx_{}", uuid::Uuid::new_v4().simple())
}

/// The login shell sees a fixed command and encoded paths only.
fn wrap(script: &str, paths: &[&str]) -> Result<String> {
    use shellx_direct_transfer::shell_quote;
    let mut line = format!(
        "sh -c {} sh",
        shell_quote(&format!("{} {script}", shell::build_shell_prelude()))
    );
    for path in paths {
        line.push(' ');
        line.push_str(&shell_quote(&shell::encode_path(path).map_err(js::error)?));
    }
    Ok(line)
}

/// Runs a script and returns its exit code with its output or failure.
async fn attempt(
    session: &Handle,
    script: &str,
    paths: &[&str],
) -> Result<(Option<u32>, Result<String>)> {
    let marker = marker();
    let line = wrap(&format!("printf '%s\\000' {marker}; {script}"), paths)?;
    let out = ssh::exec(
        session,
        &line,
        None,
        LISTING_LIMIT + PREAMBLE,
        COMMAND_LIMIT,
        "SSH shell file operation timed out.",
    )
    .await?;
    if out.code != Some(0) {
        return Ok((out.code, Err(refused(&out))));
    }
    let mut start = Start::new(&marker);
    let text = start
        .strip(&out.stdout)?
        .ok_or("The SSH shell did not return file data.")?;
    let text = String::from_utf8(text)
        .map_err(|_| "The directory contains a name this SSH browser cannot safely represent.")?;
    Ok((out.code, Ok(text)))
}
async fn collect(session: &Handle, script: &str, paths: &[&str]) -> Result<String> {
    attempt(session, script, paths).await?.1
}
fn refused(out: &ssh::Output) -> crate::Error {
    let text: String = out.stderr().trim().chars().take(4096).collect();
    if text.is_empty() {
        "The SSH shell refused the file operation.".into()
    } else {
        text.into()
    }
}

fn attributes(line: &str) -> Result<FileAttributes> {
    convert(&shell::parse_attributes_data(line).map_err(js::error)?)
}
fn convert(data: &Value) -> Result<FileAttributes> {
    // Very large values arrive as floating point numbers.
    let number = |key: &str| data[key].as_u64().or(data[key].as_f64().map(|n| n as u64));
    let mut attrs = FileAttributes::empty();
    attrs.size = number("size");
    attrs.permissions = number("mode").map(|n| n as u32);
    attrs.uid = number("uid").map(|n| n as u32);
    attrs.gid = number("gid").map(|n| n as u32);
    if attrs.size.is_none() || attrs.permissions.is_none() {
        return Err("The SSH shell returned an unrecognized file listing.".into());
    }
    Ok(attrs)
}

/// Drops whatever login scripts print before the marker.
struct Start {
    marker: Vec<u8>,
    seen: Option<Vec<u8>>,
}
impl Start {
    fn new(marker: &str) -> Self {
        Self {
            marker: format!("{marker}\0").into_bytes(),
            seen: Some(Vec::new()),
        }
    }
    /// Returns nothing until the marker has arrived.
    fn strip(&mut self, bytes: &[u8]) -> Result<Option<Vec<u8>>> {
        let Some(seen) = &mut self.seen else {
            return Ok(Some(bytes.to_vec()));
        };
        seen.extend_from_slice(bytes);
        let width = self.marker.len();
        match seen.windows(width).position(|part| part == self.marker) {
            Some(at) if at <= PREAMBLE => {
                let rest = seen.split_off(at + width);
                self.seen = None;
                Ok(Some(rest))
            }
            None if seen.len() <= PREAMBLE + width => Ok(None),
            _ => Err("The SSH shell returned unexpected output.".into()),
        }
    }
}

pub struct Download {
    command: Command,
    start: Start,
    pending: Vec<u8>,
    used: usize,
    received: u64,
    asked: u64,
    /// One more than the size needs, so that a growing file is noticed.
    blocks: u64,
    ended: bool,
}
impl Download {
    async fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        loop {
            if self.used < self.pending.len() {
                let count = buf.len().min(self.pending.len() - self.used);
                buf[..count].copy_from_slice(&self.pending[self.used..self.used + count]);
                self.used += count;
                self.received += count as u64;
                return Ok(count);
            }
            if self.ended {
                return Ok(0);
            }
            while self.asked < self.blocks && self.asked < self.received / BLOCK + AHEAD {
                self.asked += 1;
                let mut sent = self.command.send(b"\n".to_vec()).await;
                if sent.is_ok() && self.asked == self.blocks {
                    sent = self.command.eof().await;
                }
                if sent.is_err() {
                    // The script has ended. What it sent last says why.
                    self.asked = self.blocks;
                }
            }
            let next = tokio::time::timeout(IDLE, self.command.read())
                .await
                .map_err(|_| "The server stopped sending the file.")??;
            match next {
                Some(bytes) => {
                    self.pending = self.start.strip(&bytes)?.unwrap_or_default();
                    self.used = 0;
                }
                None if self.command.out().code != Some(0) => {
                    return Err(refused(self.command.out()));
                }
                None if self.start.seen.is_some() => {
                    return Err("The SSH shell did not return file data.".into());
                }
                None => self.ended = true,
            }
        }
    }
}

pub enum Reader {
    Local(tokio::fs::File),
    Sftp(Box<File>),
    Shell(Box<Download>),
}
impl Reader {
    /// Returns zero at the end of the file.
    pub async fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        match self {
            Self::Local(file) => Ok(file.read(buf).await?),
            Self::Sftp(file) => Ok(file.read(buf).await?),
            Self::Shell(download) => download.read(buf).await,
        }
    }
    /// The modification time of the open file, where the server reports one.
    pub async fn modified(&self) -> Result<Option<u32>> {
        match self {
            Self::Sftp(file) => Ok(file.metadata().await?.mtime),
            _ => Ok(None),
        }
    }
    pub async fn close(self) -> Result<()> {
        if let Self::Sftp(file) = self {
            file.close().await?;
        }
        Ok(())
    }
}

pub struct Upload {
    session: Arc<Handle>,
    command: Option<Command>,
    line: String,
    marker: String,
    /// The end of the input makes the script publish the file, and a lost
    /// connection looks the same to it. So the last piece is sent on commit:
    /// without it the size is wrong and the script gives up.
    held: Vec<u8>,
}
impl Upload {
    async fn command(&mut self) -> Result<&mut Command> {
        if self.command.is_none() {
            self.command = Some(Command::open(&self.session, &self.line, LISTING_LIMIT).await?);
        }
        Ok(self.command.as_mut().ok_or("Command closed")?)
    }
    async fn write(&mut self, bytes: &[u8]) -> Result<()> {
        if bytes.is_empty() {
            return Ok(());
        }
        let ready = std::mem::replace(&mut self.held, bytes.to_vec());
        if ready.is_empty() {
            return Ok(());
        }
        let command = self.command().await?;
        if let Err(e) = command.send(ready).await {
            // The script says why it stopped reading.
            return Err(match command.out().stderr.is_empty() {
                true => e,
                false => refused(command.out()),
            });
        }
        Ok(())
    }
    async fn commit(mut self) -> Result<()> {
        let last = std::mem::take(&mut self.held);
        let marker = format!("{}\0", self.marker).into_bytes();
        let command = self.command().await?;
        if !last.is_empty() {
            command.send(last).await?;
        }
        command.eof().await?;
        let mut answer = Vec::new();
        while let Some(bytes) = command.read().await? {
            answer.extend_from_slice(&bytes);
            let extra = answer.len().saturating_sub(PREAMBLE + marker.len());
            answer.drain(..extra);
        }
        if command.out().code != Some(0) {
            return Err(refused(command.out()));
        }
        if !answer.windows(marker.len()).any(|part| part == marker) {
            return Err("The SSH shell did not confirm the upload.".into());
        }
        Ok(())
    }
    /// Lets the script remove its folder before the caller cleans up around it.
    async fn abort(mut self) {
        if let Some(command) = &mut self.command {
            let _ = tokio::time::timeout(Duration::from_secs(10), async {
                command.eof().await?;
                while command.read().await?.is_some() {}
                Result::Ok(())
            })
            .await;
        }
    }
}

pub enum Writer {
    Local(tokio::fs::File),
    Sftp {
        session: Arc<SftpSession>,
        file: Option<Box<File>>,
        staged: String,
        target: String,
        size: u64,
        replace: bool,
    },
    Shell(Box<Upload>),
}
impl Writer {
    pub async fn write(&mut self, bytes: &[u8]) -> Result<()> {
        match self {
            Self::Local(file) => Ok(file.write_all(bytes).await?),
            Self::Sftp { file, .. } => {
                let file = file.as_mut().ok_or("File closed")?;
                Ok(file.write_all(bytes).await?)
            }
            Self::Shell(upload) => upload.write(bytes).await,
        }
    }
    /// Finishes writing, checks the size and returns the modification time. The
    /// shell script checks the size on its own during `commit`.
    pub async fn finish(&mut self) -> Result<Option<u32>> {
        match self {
            Self::Local(file) => {
                file.flush().await?;
                file.sync_all().await?;
                Ok(None)
            }
            Self::Sftp {
                session,
                file,
                staged,
                size,
                ..
            } => {
                let mut file = file.take().ok_or("File closed")?;
                let flushed = file.flush().await;
                file.close().await?;
                flushed?;
                let attrs = session.symlink_metadata(staged.clone()).await?;
                if attrs.size != Some(*size) {
                    return Err("Remote size mismatch".into());
                }
                Ok(attrs.mtime)
            }
            Self::Shell(_) => Ok(None),
        }
    }
    /// Puts the file in its place.
    pub async fn commit(self) -> Result<()> {
        match self {
            Self::Local(_) => Ok(()),
            Self::Sftp {
                session,
                staged,
                target,
                replace,
                ..
            } => {
                if staged == target {
                    return Ok(());
                }
                let access = Access::Sftp(session.clone());
                let moved = if replace {
                    access.replace(&staged, &target).await
                } else {
                    access.rename(&staged, &target).await
                };
                if moved.is_err() {
                    let _ = session.remove_file(staged).await;
                }
                moved
            }
            Self::Shell(upload) => upload.commit().await,
        }
    }
    /// Removes what was written so far.
    pub async fn abort(self) {
        match self {
            Self::Local(_) => (),
            Self::Sftp {
                session,
                file,
                staged,
                ..
            } => {
                if let Some(file) = file {
                    let _ = file.close().await;
                }
                let _ = session.remove_file(staged).await;
            }
            Self::Shell(upload) => upload.abort().await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn login_text_before_the_marker_is_dropped() {
        let mut start = Start::new("shellx_1");
        assert_eq!(start.strip(b"Welcome\nshell").unwrap(), None);
        assert_eq!(start.strip(b"x_1").unwrap(), None);
        assert_eq!(start.strip(b"\0da").unwrap().unwrap(), b"da");
        assert_eq!(start.strip(b"ta\0").unwrap().unwrap(), b"ta\0");
        assert!(Start::new("m").strip(&vec![b'x'; PREAMBLE + 3]).is_err());
    }
    #[test]
    fn paths_never_reach_the_shell_as_text() {
        let line = wrap("ls \"$p\"", &["/a b/$(id)'\n"]).unwrap();
        assert!(line.starts_with("sh -c '"));
        assert!(!line.contains("$(id)") && !line.contains('\n'));
        assert!(wrap("ls", &["a\0b"]).is_err());
        // csh and tcsh expand history even inside single quotes.
        for replace in [false, true] {
            let script = upload_script("m", 1, "chmod 600 \"$temp/file\" || exit 1;", replace);
            assert!(!script.contains(['!', '\n']));
        }
    }
    #[test]
    fn listing_becomes_attributes() {
        let attrs = attributes("-rw-r-----+ 1 1000 100 5368709120 Jan  1 10:00 x").unwrap();
        assert_eq!(attrs.permissions, Some(0o100640));
        assert_eq!((attrs.uid, attrs.gid), (Some(1000), Some(100)));
        assert_eq!(attrs.size, Some(5_368_709_120));
        assert_eq!(attrs.mtime, None);
        assert!(attributes("total 4").is_err());
    }
}

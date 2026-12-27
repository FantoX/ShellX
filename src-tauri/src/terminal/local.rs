//! Shells on this computer: detection, administrator launch and the PTY itself.
use super::{Link, Request, home};
use crate::Result;
use portable_pty::{Child, CommandBuilder, MasterPty, PtySize, native_pty_system};
use serde_json::{Value, json};
use std::{
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::Arc,
    thread,
};
use tokio::sync::{mpsc::Receiver, oneshot};

struct Shell {
    id: String,
    label: String,
    kind: &'static str,
    bundled: Option<bool>,
    file: PathBuf,
    args: Vec<String>,
    env: Vec<(&'static str, &'static str)>,
}

fn shell(id: &str, label: &str, kind: &'static str, file: PathBuf, args: &[&str]) -> Shell {
    Shell {
        id: id.into(),
        label: label.into(),
        kind,
        bundled: None,
        file,
        args: args.iter().map(|a| (*a).into()).collect(),
        env: vec![],
    }
}

#[cfg(windows)]
mod windows {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::{sync::Mutex, time::Duration};

    const ELEVATION_HASH: Option<&str> = if cfg!(target_arch = "x86_64") {
        Some("80429dbaf959263030c87fc610c2f1052b08c63575e1dad56cac5e502eecb414")
    } else if cfg!(target_arch = "aarch64") {
        Some("ce3c046b52a8a9c244bb4a7c9714c51aad8cf98e9c638c35e9b4a2a8fc874833")
    } else {
        None
    };
    static DISTRIBUTIONS: Mutex<Vec<String>> = Mutex::new(Vec::new());

    fn system32() -> PathBuf {
        PathBuf::from(std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into()))
            .join("System32")
    }

    /// Tools shipped beside the program. Only development builds may move them.
    fn bundled() -> PathBuf {
        #[cfg(debug_assertions)]
        if let Some(dir) = std::env::var_os("SHELLX_DEV_LOCAL_SHELL") {
            return dir.into();
        }
        std::env::current_exe()
            .ok()
            .and_then(|exe| exe.parent().map(|dir| dir.join("local-shell")))
            .unwrap_or_default()
    }

    /// The bundled shells print errors at their first start without these folders. They are
    /// empty, so the packages leave them out.
    pub fn complete_bundle() {
        for name in ["shm", "mqueue"] {
            let _ = std::fs::create_dir_all(bundled().join("dev").join(name));
        }
    }

    pub fn helper() -> PathBuf {
        bundled().join("gsudo").join("gsudo.exe")
    }

    pub fn shells() -> Vec<Shell> {
        let mut list = vec![];
        let bundled = bundled();
        let installed = ["ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"]
            .iter()
            .filter_map(|key| {
                let mut dir = PathBuf::from(std::env::var_os(key)?);
                if *key == "LOCALAPPDATA" {
                    dir.push("Programs");
                }
                Some(dir.join("Git"))
            })
            .find(|dir| dir.join("bin/bash.exe").is_file());
        let has_bundle = bundled.join("bin/bash.exe").is_file();
        let env = |system| {
            vec![
                ("CHERE_INVOKING", "1"),
                ("MSYSTEM", system),
                ("MSYS2_PATH_TYPE", "minimal"),
            ]
        };
        let root = if has_bundle {
            Some(bundled.clone())
        } else {
            installed.clone()
        };
        if let Some(root) = root {
            let git = installed.unwrap_or_else(|| root.clone());
            let args = ["--login", "-i"];
            list.push(Shell {
                bundled: Some(has_bundle),
                env: env("MINGW64"),
                ..shell("bash", "Bash", "shell", root.join("bin/bash.exe"), &args)
            });
            list.push(Shell {
                bundled: Some(git == bundled),
                env: env("MINGW64"),
                ..shell(
                    "git-bash",
                    "Git Bash",
                    "git",
                    git.join("bin/bash.exe"),
                    &args,
                )
            });
        }
        if let Some(root) = [bundled.clone(), "C:\\msys64".into()]
            .into_iter()
            .find(|dir| dir.join("usr/bin/zsh.exe").is_file())
        {
            let system = ["UCRT64", "MINGW64", "CLANGARM64"]
                .into_iter()
                .find(|name| {
                    root.join(name.to_ascii_lowercase())
                        .join("bin/git.exe")
                        .is_file()
                })
                .unwrap_or("MSYS");
            list.push(Shell {
                bundled: Some(root == bundled),
                env: env(system),
                ..shell(
                    "zsh",
                    "Zsh",
                    "shell",
                    root.join("usr/bin/zsh.exe"),
                    &["-il"],
                )
            });
        }
        let system = system32();
        let cmd = system.join("cmd.exe");
        let powershell = system.join("WindowsPowerShell/v1.0/powershell.exe");
        list.push(shell(
            "cmd",
            "Command Prompt",
            "windows",
            cmd.clone(),
            &["/D"],
        ));
        list.push(shell(
            "powershell",
            "Windows PowerShell",
            "windows",
            powershell.clone(),
            &["-NoLogo"],
        ));
        if ELEVATION_HASH.is_some() {
            let elevated = |id, label, file: &Path, args: &[&str]| {
                let (dir, file) = (system.to_string_lossy(), file.to_string_lossy());
                let mut all = vec!["--inline", "--direct", "--chdir", &dir, "--", &file];
                all.extend(args);
                shell(id, label, "admin", helper(), &all)
            };
            if cmd.is_file() {
                list.push(elevated(
                    "cmd-admin",
                    "Command Prompt (Admin)",
                    &cmd,
                    &["/D"],
                ));
            }
            if powershell.is_file() {
                list.push(elevated(
                    "powershell-admin",
                    "Windows PowerShell (Admin)",
                    &powershell,
                    &["-NoLogo", "-NoProfile"],
                ));
            }
        }
        let distributions = DISTRIBUTIONS.lock().unwrap_or_else(|e| e.into_inner());
        let wsl = system.join("wsl.exe");
        if !distributions.is_empty() {
            list.push(shell(
                "wsl",
                "WSL default",
                "wsl",
                wsl.clone(),
                &["--cd", "~"],
            ));
        }
        for name in distributions.iter() {
            list.push(shell(
                &format!("wsl:{name}"),
                name,
                "wsl",
                wsl.clone(),
                &["--distribution", name, "--cd", "~"],
            ));
        }
        list
    }

    pub async fn refresh() {
        let wsl = system32().join("wsl.exe");
        let names = if wsl.is_file() {
            capture(&wsl, &["--list", "--quiet"])
                .await
                .map(|bytes| distributions(&bytes))
                .unwrap_or_default()
        } else {
            vec![]
        };
        *DISTRIBUTIONS.lock().unwrap_or_else(|e| e.into_inner()) = names;
    }

    async fn capture(file: &Path, args: &[&str]) -> Result<Vec<u8>> {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let child = tokio::process::Command::new(file)
            .args(args)
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(std::process::Stdio::null())
            .kill_on_drop(true)
            .output();
        let output = tokio::time::timeout(Duration::from_secs(4), child).await??;
        if !output.status.success() || output.stdout.len() > 256 * 1024 {
            return Err("Command failed".into());
        }
        Ok(output.stdout)
    }

    /// WSL commonly sends UTF-16LE without a byte order mark.
    fn distributions(bytes: &[u8]) -> Vec<String> {
        let text = if bytes.starts_with(&[0xff, 0xfe]) || bytes.contains(&0) {
            let units: Vec<u16> = bytes
                .chunks_exact(2)
                .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                .collect();
            String::from_utf16_lossy(&units)
        } else {
            String::from_utf8_lossy(bytes).into_owned()
        };
        let mut names: Vec<String> = vec![];
        for name in text
            .lines()
            .map(|l| l.trim_matches(['\u{feff}', ' ', '\t']))
        {
            if !name.is_empty()
                && !name.contains(char::is_control)
                && !names.iter().any(|n| n == name)
            {
                names.push(name.into());
            }
        }
        names
    }

    /// Checks before every launch that this is the expected helper, and that the
    /// tab cannot silently reuse an earlier administrator approval.
    pub async fn check_helper() -> Result<()> {
        let helper = helper();
        let bytes = tokio::fs::read(&helper).await?;
        let hash: String = Sha256::digest(&bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        if ELEVATION_HASH != Some(hash.as_str()) {
            return Err(
                "The Windows administrator launcher failed its integrity check. Reinstall or rebuild ShellX."
                    .into(),
            );
        }
        let status: Value = capture(&helper, &["status", "--json"])
            .await
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .ok_or("Could not check the Windows administrator launcher.")?;
        if !fresh(&status) {
            return Err("An administrator tab requires a fresh UAC request. End the active gsudo cache or turn off automatic caching and try again.".into());
        }
        Ok(())
    }

    fn fresh(status: &Value) -> bool {
        status["CacheAvailable"] == false
            && matches!(status["CacheMode"].as_str(), Some("Explicit" | "Disabled"))
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn reads_wsl_names_in_both_encodings() {
            let wide: Vec<u8> = "\u{feff}Ubuntu-24.04\r\nDebian\r\nDebian\r\n\r\n"
                .encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect();
            assert_eq!(distributions(&wide), ["Ubuntu-24.04", "Debian"]);
            assert_eq!(distributions(&wide[2..]), ["Ubuntu-24.04", "Debian"]);
            assert_eq!(distributions(b"kali\n"), ["kali"]);
        }

        #[test]
        fn administrator_tabs_need_a_fresh_request() {
            for (mode, cached, expected) in [
                ("Explicit", false, true),
                ("Disabled", false, true),
                ("Auto", false, false),
                ("Explicit", true, false),
            ] {
                let status = json!({"CacheMode": mode, "CacheAvailable": cached});
                assert_eq!(fresh(&status), expected);
            }
            assert!(!fresh(&json!({})));
        }
    }
}

#[cfg(not(windows))]
fn shells() -> Vec<Shell> {
    let mut list = vec![];
    for (name, label) in [("bash", "Bash"), ("zsh", "Zsh")] {
        if let Some(file) = ["/bin", "/usr/bin", "/usr/local/bin", "/opt/homebrew/bin"]
            .iter()
            .map(|dir| Path::new(dir).join(name))
            .find(|file| file.is_file())
        {
            list.push(shell(name, label, "shell", file, &["-l"]));
        }
    }
    if let Some(sudo) = ["/run/wrappers/bin/sudo", "/usr/bin/sudo", "/bin/sudo"]
        .iter()
        .map(PathBuf::from)
        .find(|file| file.is_file())
    {
        list.push(shell(
            "sudo-admin",
            "Administrator Shell",
            "admin",
            sudo,
            &["-u", "root", "-i"],
        ));
    }
    list
}
#[cfg(windows)]
use windows::shells;

fn available() -> impl Iterator<Item = Shell> {
    shells().into_iter().filter(|s| s.file.is_file())
}

pub fn profiles() -> Value {
    #[cfg(windows)]
    tokio::runtime::Handle::current().block_on(windows::refresh());
    available()
        .map(|s| {
            let mut item = json!({"id": s.id, "label": s.label, "kind": s.kind});
            if let Some(bundled) = s.bundled {
                item["bundled"] = json!(bundled);
            }
            item
        })
        .collect()
}

pub(super) struct Local {
    label: String,
    master: Box<dyn MasterPty + Send>,
    child: Box<dyn Child + Send + Sync>,
}

pub(super) async fn open(id: &str, size: PtySize, link: &Link) -> Result<Local> {
    #[cfg(windows)]
    if id.starts_with("wsl") && !available().any(|s| s.id == id) {
        windows::refresh().await;
    }
    let shell = available()
        .find(|s| s.id == id)
        .ok_or("Unavailable local profile")?;
    #[cfg(windows)]
    if shell.bundled == Some(true) {
        windows::complete_bundle();
    }
    #[cfg(windows)]
    if shell.kind == "admin" {
        tokio::select! {
            checked = windows::check_helper() => checked?,
            () = link.cancelled() => return Err("Connection cancelled".into()),
        }
    }
    let mut command = CommandBuilder::new(shell.file);
    command.args(shell.args);
    if let Some(home) = home() {
        command.cwd(home);
    }
    command.env("TERM", "xterm-256color");
    for (key, value) in shell.env {
        command.env(key, value);
    }
    let pair = native_pty_system()
        .openpty(size)
        .map_err(|e| e.to_string())?;
    if !link.active() {
        return Err("Connection cancelled".into());
    }
    let child = pair
        .slave
        .spawn_command(command)
        .map_err(|e| e.to_string())?;
    let mut killer = child.clone_killer();
    link.install(Box::new(move || {
        let _ = killer.kill();
    }))?;
    Ok(Local {
        label: shell.label,
        master: pair.master,
        child,
    })
}

impl Local {
    /// Returns the message for the closed tab.
    pub async fn run(self, mut rx: Receiver<Request>, link: &Arc<Link>) -> Result<String> {
        let Self {
            label,
            master,
            mut child,
        } = self;
        let mut reader = master.try_clone_reader().map_err(|e| e.to_string())?;
        let mut writer = master.take_writer().map_err(|e| e.to_string())?;
        let runtime = tokio::runtime::Handle::current();
        let (output, handle) = (link.clone(), runtime.clone());
        let drain = thread::spawn(move || {
            let mut bytes = vec![0; 16384];
            while let Ok(n @ 1..) = reader.read(&mut bytes) {
                output.output(&bytes[..n]);
                handle.block_on(output.flow.room());
            }
        });
        // A full input pipe blocks the writing thread, not resizing or closing.
        let (input, queue) = std::sync::mpsc::channel::<String>();
        let sent = link.clone();
        thread::spawn(move || {
            for text in queue {
                if writer
                    .write_all(text.as_bytes())
                    .and_then(|()| writer.flush())
                    .is_err()
                {
                    break;
                }
                sent.sent(text.len());
            }
        });
        let mut killer = child.clone_killer();
        let (exited, mut exit) = oneshot::channel();
        thread::spawn(move || {
            let _ = exited.send(child.wait());
        });
        let status = loop {
            tokio::select! {
                status = &mut exit => break status.ok().and_then(|s| s.ok()),
                () = link.cancelled() => break None,
                request = rx.recv() => match request {
                    None => break None,
                    Some(Request::Input(text)) => { let _ = input.send(text); }
                    Some(Request::Resize(size)) => master.resize(size).map_err(|e| e.to_string())?,
                    Some(Request::File(_, reply)) => {
                        let _ = reply.send(Err("Local terminals do not support SFTP".into()));
                    }
                    Some(Request::Keepalive(_) | Request::Screen(_)) => (),
                }
            }
        };
        let _ = killer.kill();
        drop(input);
        // Closing the console ends its reader. That can wait for output, so it
        // must not hold a runtime thread.
        tokio::task::spawn_blocking(move || {
            drop(master);
            let _ = drain.join();
        })
        .await?;
        Ok(match status {
            Some(status) => format!("{label} exited ({}).", status.exit_code()),
            None => format!("{label} closed."),
        })
    }
}

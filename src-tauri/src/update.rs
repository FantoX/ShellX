//! Looks for a newer release on GitHub. A ShellX of the Windows setup program downloads the
//! next one and starts it. Everywhere else the page opens the release in the browser.
use crate::{Result, prompt};
use reqwest::{Client, Method, Response, StatusCode, redirect::Policy};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::PathBuf,
    process::Command,
    sync::Mutex,
    time::Duration,
};
use tauri::{AppHandle, Emitter, Manager};

/// Compares like a version: 0.10.0 is newer than 0.9.9.
type Version = [u64; 3];

/// Installs without questions, keeps the shortcuts as they are, and opens ShellX again.
const SETUP: [&str; 3] = ["/P", "/UPDATE", "/R"];

#[derive(Default)]
pub struct Updates {
    /// What the last check found. The page cannot ask for another version.
    found: Mutex<Option<Version>>,
    /// Locked while a download runs.
    ready: tokio::sync::Mutex<Option<Setup>>,
}
struct Setup {
    version: Version,
    file: PathBuf,
    hash: Vec<u8>,
}

impl Updates {
    pub async fn check(&self, app: &AppHandle) -> Result<Value> {
        let current = app.package_info().version.to_string();
        let own = parse(&current).ok_or("This build of ShellX has no release number.")?;
        let mut newer = None;
        if let Some(site) = site() {
            newer = newest(&site).await?.filter(|version| *version > own);
            // The files for macOS follow some time after the others.
            if let Some(version) = newer
                && !has_package(&site, version).await?
            {
                newer = None;
            }
        }
        *self.found.lock().map_err(|_| "Updates unavailable")? = newer;
        let mut ready = false;
        if let Ok(mut setup) = self.ready.try_lock() {
            ready = setup.as_ref().is_some_and(|s| Some(s.version) == newer);
            if !ready {
                // Also what the setup program left behind that has just updated ShellX.
                *setup = None;
                let _ = fs::remove_dir_all(folder(app)?);
            }
        }
        Ok(json!({"current":current,"version":newer.map(text),"installs":installs(),"ready":ready}))
    }

    pub async fn download(&self, app: &AppHandle) -> Result<()> {
        let mut ready = self
            .ready
            .try_lock()
            .map_err(|_| "ShellX is already downloading the update.")?;
        let found = *self.found.lock().map_err(|_| "Updates unavailable")?;
        let version = found.ok_or("There is no update to download.")?;
        if ready.as_ref().is_some_and(|s| s.version == version) {
            return Ok(());
        }
        *ready = None;
        let site = site()
            .filter(|_| installs())
            .ok_or("This ShellX cannot update itself. Download the new version instead.")?;
        let folder = folder(app)?;
        let _ = fs::remove_dir_all(&folder);
        fs::create_dir_all(&folder)?;

        let request = client()?.get(address(&site, version));
        let mut response = request.send().await.map_err(network)?;
        let total = response.content_length().filter(|size| *size > 0);
        let total = total
            .filter(|_| response.status().is_success())
            .ok_or_else(|| refused(&response))?;
        let file = folder.join(package(version));
        let mut out = File::create(&file)?;
        let (mut hash, mut done, mut shown) = (Sha256::new(), 0, None);
        while let Some(bytes) = response.chunk().await.map_err(network)? {
            out.write_all(&bytes)?;
            hash.update(&bytes);
            done += bytes.len() as u64;
            let percent = Some(done * 100 / total);
            if percent != shown {
                shown = percent;
                let _ = app.emit_to("main", "update:progress", percent);
            }
        }
        out.sync_all()?;
        if done != total {
            return Err("The download is incomplete. Try again.".into());
        }
        *ready = Some(Setup {
            version,
            file,
            hash: hash.finalize().to_vec(),
        });
        Ok(())
    }

    /// Ends ShellX when the setup program runs.
    pub fn install(&self, app: &AppHandle) -> Result<()> {
        let mut ready = self
            .ready
            .try_lock()
            .map_err(|_| "ShellX is still downloading the update.")?;
        let setup = ready.take().ok_or("Download the update first.")?;
        // Nobody can change the file between this check and its start.
        let mut file = open_locked(&setup.file)?;
        let (mut hash, mut bytes) = (Sha256::new(), vec![0; 1024 * 1024]);
        while let length @ 1.. = file.read(&mut bytes)? {
            hash.update(&bytes[..length]);
        }
        if hash.finalize().as_slice() != setup.hash {
            return Err("The downloaded update was changed. Download it again.".into());
        }
        if let Some(dir) = prompt::fixture() {
            let started = format!("{} {}", package(setup.version), SETUP.join(" "));
            fs::write(dir.join("setup-started.txt"), started)?;
        } else {
            Command::new(&setup.file).args(SETUP).spawn()?;
        }
        app.exit(0);
        Ok(())
    }
}

fn parse(text: &str) -> Option<Version> {
    let mut parts = text.split('.').map(|part| part.parse().ok());
    let version = [parts.next()??, parts.next()??, parts.next()??];
    parts.next().is_none().then_some(version)
}
fn text([major, minor, patch]: Version) -> String {
    format!("{major}.{minor}.{patch}")
}

/// The file of a release for this system, under the name that the release workflow gives it.
fn package(version: Version) -> String {
    let kind = match (std::env::consts::OS, std::env::consts::ARCH) {
        ("windows", "x86_64") => "x64-setup.exe",
        ("windows", "aarch64") => "arm64-setup.exe",
        ("windows", _) => "x86-setup.exe",
        ("macos", "aarch64") => "aarch64.dmg",
        ("macos", _) => "x64.dmg",
        (_, "aarch64") => "arm64.deb",
        _ => "amd64.deb",
    };
    format!("ShellX_{}_{kind}", text(version))
}
fn address(site: &str, version: Version) -> String {
    format!("{site}/download/v{}/{}", text(version), package(version))
}

/// An end-to-end test has its own releases, or none.
fn site() -> Option<String> {
    #[cfg(debug_assertions)]
    if prompt::fixture().is_some() {
        return std::env::var("SHELLX_TEST_RELEASES").ok();
    }
    Some("https://github.com/FantoX/ShellX/releases".into())
}
/// Only the setup program puts an uninstaller beside ShellX. The portable copy has none.
fn installs() -> bool {
    if let Some(dir) = prompt::fixture() {
        return dir.join("installed").exists();
    }
    cfg!(windows)
        && std::env::current_exe().is_ok_and(|exe| exe.with_file_name("uninstall.exe").is_file())
}
fn folder(app: &AppHandle) -> Result<PathBuf> {
    let base = match prompt::fixture() {
        Some(dir) => dir,
        None => app.path().app_local_data_dir()?,
    };
    Ok(base.join("updates"))
}
fn open_locked(file: &PathBuf) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    #[cfg(windows)]
    std::os::windows::fs::OpenOptionsExt::share_mode(&mut options, 1); // Others may only read.
    options.read(true).open(file)
}

/// Release files come from github.com and its storage. Nothing may lead anywhere else.
fn trusted(url: &tauri::Url) -> bool {
    let host = url.host_str().unwrap_or("");
    let github = host == "github.com" || host.ends_with(".githubusercontent.com");
    (url.scheme() == "https" && github) || (prompt::fixture().is_some() && host == "127.0.0.1")
}
fn client() -> Result<Client> {
    let policy = Policy::custom(|attempt| {
        if attempt.previous().len() < 5 && trusted(attempt.url()) {
            attempt.follow()
        } else {
            attempt.error("the release leads to an unknown address")
        }
    });
    Ok(Client::builder()
        .user_agent(concat!("ShellX/", env!("CARGO_PKG_VERSION")))
        .redirect(policy)
        .connect_timeout(Duration::from_secs(30))
        .read_timeout(Duration::from_secs(30))
        .build()?)
}
async fn head(url: &str) -> Result<Response> {
    let request = client()?.request(Method::HEAD, url);
    let request = request.timeout(Duration::from_secs(45));
    Ok(request.send().await.map_err(network)?)
}

/// GitHub forwards to the page of the newest release. Its API would name the version too, but
/// answers only 60 questions per hour from one address, which a whole office can share.
async fn newest(site: &str) -> Result<Option<Version>> {
    let response = head(&format!("{site}/latest")).await?;
    if !response.status().is_success() {
        return Err(refused(&response).into());
    }
    let tag = response.url().path().rsplit_once("/tag/v");
    Ok(tag.and_then(|(_, version)| parse(version)))
}
async fn has_package(site: &str, version: Version) -> Result<bool> {
    let response = head(&address(site, version)).await?;
    match response.status() {
        StatusCode::NOT_FOUND => Ok(false),
        status if status.is_success() => Ok(true),
        _ => Err(refused(&response).into()),
    }
}

fn refused(response: &Response) -> String {
    let status = response.status().as_u16();
    format!("GitHub did not deliver the release (HTTP {status}). Try again later.")
}
fn network(error: reqwest::Error) -> String {
    let mut cause: &dyn std::error::Error = &error;
    while let Some(next) = cause.source() {
        cause = next;
    }
    let cause = if error.is_timeout() {
        "no answer in time".into()
    } else {
        cause.to_string()
    };
    let cause = cause.trim_end_matches('.');
    format!("ShellX could not reach GitHub ({cause}). Check your internet connection.")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_versions_by_their_numbers() {
        assert!(parse("0.10.0") > parse("0.9.9"));
        assert!(parse("1.0.0") > parse("0.99.99"));
        assert!(parse("0.2.0") == Some([0, 2, 0]));
        for wrong in ["", "1", "1.2", "1.2.3.4", "1.2.x", "v1.2.3", "1.2.3-beta"] {
            assert_eq!(parse(wrong), None, "{wrong}");
        }
    }

    #[test]
    fn follows_only_github() {
        let ok = |url: &str| trusted(&url.parse().unwrap());
        assert!(ok("https://github.com/FantoX/ShellX/releases/tag/v0.2.1"));
        assert!(ok("https://release-assets.githubusercontent.com/a?b=c"));
        for wrong in [
            "http://github.com/FantoX/ShellX",
            "https://github.com.example.org/",
            "https://examplegithubusercontent.com/",
            "https://127.0.0.1/",
        ] {
            assert!(!ok(wrong), "{wrong}");
        }
    }
}

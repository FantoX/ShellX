use crate::{
    Result,
    electron::{Data, Electron},
    field, secret,
    terminal::{screen, serial, tunnel},
};
use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, OsRng, Payload, rand_core::RngCore},
};
use serde_json::{Map, Value, json};
use std::{
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

const HEADER: &[u8] = b"ShellX vault v1\n";
const AUTO_UNLOCK: &[u8] = b"ShellX vault auto-unlock v1";
const SALT: usize = 32;
const NONCE: usize = 12;
const TAG: usize = 16;
/// The salt of a vault without a master password. Its key is random, and only the
/// key file can open it.
const NO_PASSWORD: [u8; SALT] = [0; SALT];

/// Everything that is encrypted together.
#[derive(Clone, Default)]
struct Document {
    entries: Vec<Value>,
    ai: Value,
    file_access: Map<String, Value>,
    /// Fingerprints of the remote desktop servers that the person trusts.
    certificates: Map<String, Value>,
}
impl Document {
    fn parse(bytes: &[u8]) -> Result<Self> {
        let mut value: Value = serde_json::from_slice(bytes)?;
        let Value::Array(entries) = value["entries"].take() else {
            return Err("Damaged vault".into());
        };
        Ok(Self {
            entries,
            ai: value["ai"].take(),
            file_access: value["fileAccess"].as_object().cloned().unwrap_or_default(),
            certificates: value["certificates"]
                .as_object()
                .cloned()
                .unwrap_or_default(),
        })
    }
    fn bytes(&self) -> Result<Zeroizing<Vec<u8>>> {
        Ok(Zeroizing::new(serde_json::to_vec(&json!({
            "entries":self.entries,"ai":self.ai,"fileAccess":self.file_access,
            "certificates":self.certificates
        }))?))
    }
}
impl From<Data> for Document {
    fn from(data: Data) -> Self {
        Self {
            entries: data.entries,
            ai: data.ai,
            file_access: data.file_access,
            certificates: Map::new(),
        }
    }
}

struct Open {
    salt: [u8; SALT],
    key: Zeroizing<[u8; 32]>,
    document: Document,
}
pub const NEEDS_PASSWORD: &str = "Set a master password first.";
pub struct Vault {
    file: PathBuf,
    /// Holds the vault key, protected by the OS, while auto-unlock is on.
    key_file: PathBuf,
    /// The data of the Electron version, after the person agreed to copy it and
    /// until the vault of this version exists.
    electron: Option<Electron>,
    open: Option<Open>,
}

pub fn derive(password: &str, salt: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    if password.len() > 16384 {
        return Err("Password too long".into());
    }
    let mut key = Zeroizing::new([0; 32]);
    scrypt::scrypt(
        password.as_bytes(),
        salt,
        &scrypt::Params::new(15, 8, 1, 32)?,
        key.as_mut(),
    )?;
    Ok(key)
}

/// Checks a session profile and drops unknown fields.
pub fn clean_profile(mut profile: Value) -> Result<Value> {
    // Assigning a field of anything else would panic.
    if !profile.is_object() {
        return Err("Invalid profile".into());
    }
    if profile["connectionType"].is_null() {
        profile["connectionType"] = json!("ssh");
    }
    profile["username"] = json!(profile["username"].as_str().unwrap_or("").trim());
    for (key, limit) in [("id", 256), ("host", 253), ("name", 120), ("groupName", 80)] {
        if field(&profile, key)?.encode_utf16().count() > limit {
            return Err("Profile field too long".into());
        }
    }
    let one_of = |key: &str, allowed: &[&str]| {
        profile[key]
            .as_str()
            .is_some_and(|value| allowed.contains(&value))
    };
    let username = profile["username"].as_str().unwrap_or("");
    // The name of a serial port is all there is to its address.
    let is_serial = profile["connectionType"] == "serial";
    let is_desktop = one_of("connectionType", &["rdp", "vnc"]);
    if is_serial {
        serial::check_port(field(&profile, "host")?)?;
    }
    let port_is_valid = match profile["port"].as_u64() {
        Some(0) => is_serial,
        port => !is_serial && matches!(port, Some(1..=65535)),
    };
    if !one_of(
        "connectionType",
        &["ssh", "raw", "telnet", "serial", "rdp", "vnc"],
    ) || !(profile["x11Forwarding"].is_null() || profile["x11Forwarding"].is_boolean())
        || !one_of("authType", &["password", "privateKey"])
        || !one_of("environment", &["dev", "prod", "staging", "custom"])
        || !port_is_valid
        || !matches!(profile["keepAliveIntervalSeconds"].as_u64(), Some(5..=3600))
        || !profile["keepAliveEnabled"].is_boolean()
        || !profile["loggingEnabled"].is_boolean()
        || !(profile["favorite"].is_null() || profile["favorite"].is_boolean())
        || username.encode_utf16().count() > 120
        || username.contains('\0')
        || !(profile["networkRoute"].is_null() || valid_route(&profile["networkRoute"]))
    {
        return Err("Invalid session profile".into());
    }
    let ssh = profile["connectionType"] == "ssh";
    let tunnels = profile["tunnels"].take();
    if ssh {
        profile["tunnels"] = tunnel::clean_all(&tunnels)?;
    } else {
        profile["x11Forwarding"].take();
    }
    let settings = profile["serial"].take();
    if is_serial {
        profile["serial"] = serial::clean(&settings)?;
    }
    let settings = profile["desktop"].take();
    if is_desktop {
        profile["desktop"] = screen::clean(&settings)?;
    }
    profile
        .as_object_mut()
        .ok_or("Invalid profile")?
        .retain(|key, value| {
            !value.is_null()
                && matches!(
                    key.as_str(),
                    "id" | "name"
                        | "connectionType"
                        | "host"
                        | "port"
                        | "username"
                        | "authType"
                        | "groupName"
                        | "environment"
                        | "keepAliveEnabled"
                        | "keepAliveIntervalSeconds"
                        | "loggingEnabled"
                        | "favorite"
                        | "networkRoute"
                        | "tunnels"
                        | "x11Forwarding"
                        | "serial"
                        | "desktop"
                )
        });
    Ok(profile)
}

pub fn clean_credentials(value: &Value) -> Value {
    let mut clean = json!({});
    for key in ["password", "privateKeyPath", "passphrase"] {
        if let Some(text) = value[key].as_str().filter(|text| !text.is_empty()) {
            clean[key] = json!(text);
        }
    }
    clean
}

/// Checks a network route that was remembered for a session.
pub fn valid_route(route: &Value) -> bool {
    let text = |key: &str, limit: usize, required: bool| match &route[key] {
        Value::Null => !required,
        Value::String(s) => !s.is_empty() && s.encode_utf16().count() <= limit,
        _ => false,
    };
    let number = |key: &str, range: std::ops::RangeInclusive<u64>, required: bool| {
        let value = &route[key];
        value.as_u64().is_some_and(|n| range.contains(&n)) || (!required && value.is_null())
    };
    matches!(route["kind"].as_str(), Some("lan" | "default"))
        && text("host", 253, true)
        && text("remoteAddress", 253, true)
        && number("remotePort", 1..=65535, true)
        && text("localAddress", 253, true)
        && number("localPort", 1..=65535, false)
        && text("interfaceName", 160, false)
        && matches!(
            route["interfaceFamily"].as_str(),
            None | Some("IPv4" | "IPv6")
        )
        && text("interfaceCidr", 160, false)
        && number("interfacePrefixLength", 0..=128, false)
        && text("interfaceMac", 80, false)
        && text("detectedAt", 64, true)
}

impl Vault {
    pub fn new(file: PathBuf) -> Self {
        Self {
            key_file: file.with_extension("key"),
            file,
            electron: None,
            open: None,
        }
    }
    pub fn exists(&self) -> bool {
        self.file.exists()
    }
    pub fn unlocked(&self) -> bool {
        self.open.is_some()
    }
    pub fn status(&self) -> Value {
        let automatic = self.key_file.exists();
        let waiting = |check: fn(&Electron) -> bool| self.electron.as_ref().is_some_and(check);
        let configured = self.exists() || waiting(Electron::has_vault);
        json!({"configured":configured,"unlocked":self.unlocked(),
            "hasPassword":configured && self.has_password(),
            "askForPasswordOnOpen":!automatic,"autoUnlockAvailable":automatic,
            "canUseAutoUnlock":secret::available(),"hasLegacyData":waiting(Electron::has_plain)})
    }
    /// A file that cannot be read counts as one with a password, the usual kind.
    pub fn has_password(&self) -> bool {
        if let Some(open) = &self.open {
            return open.salt != NO_PASSWORD;
        }
        let mut start = [0; HEADER.len() + SALT];
        let read = fs::File::open(&self.file).and_then(|mut file| file.read_exact(&mut start));
        read.is_err() || start[HEADER.len()..] != NO_PASSWORD
    }
    /// Continues with the data of the Electron version. Its vault still needs its
    /// password, unless that version opened without asking for it.
    pub fn upgrade(&mut self, electron: Electron) {
        if self.exists() {
            return;
        }
        let opened = electron.auto_unlock();
        self.electron = Some(electron);
        if let Ok(opened) = opened
            && self
                .create(opened.salt, opened.key, opened.data, None)
                .is_ok()
        {
            // Without this the next start asks for the password again.
            let _ = self.ask_on_open(false);
        }
    }
    /// `sealed` is the key for the key file. Nothing is left behind if this fails.
    fn create(
        &mut self,
        salt: [u8; SALT],
        key: Zeroizing<[u8; 32]>,
        data: Data,
        sealed: Option<Vec<u8>>,
    ) -> Result<()> {
        let state = Open {
            salt,
            key,
            document: data.into(),
        };
        // A key left behind by an earlier vault would only fail to open this one.
        if self.key_file.exists() {
            fs::remove_file(&self.key_file)?;
        }
        // The key comes first, so a vault that nothing can open never exists.
        if let Some(sealed) = &sealed {
            write_new(&self.key_file, &[sealed], false)?;
        }
        if let Err(error) = self.persist(&state, &state.document, true) {
            if sealed.is_some() {
                let _ = fs::remove_file(&self.key_file);
            }
            return Err(error);
        }
        self.open = Some(state);
        self.electron = None;
        Ok(())
    }
    pub fn lock(&mut self) {
        self.open = None
    }
    /// The data of the Electron version stays where it is.
    pub fn reset(&mut self) -> Result<()> {
        self.lock();
        self.electron = None;
        for file in [&self.key_file, &self.file] {
            if file.exists() {
                fs::remove_file(file)?
            }
        }
        Ok(())
    }
    /// Creates the vault. Without a password, only this user account can open it.
    pub fn setup(&mut self, password: Option<&str>, ask_on_open: bool) -> Result<()> {
        if self.status()["configured"] == true {
            return Err("The vault already exists.".into());
        }
        if !(ask_on_open && password.is_some()) && !secret::available() {
            return Err("OS credential encryption is unavailable, so ShellX cannot auto-unlock the master vault safely.".into());
        }
        let (salt, key) = if let Some(password) = password {
            Self::password_key(password)?
        } else {
            let mut key = Zeroizing::new([0; 32]);
            OsRng.fill_bytes(key.as_mut());
            (NO_PASSWORD, key)
        };
        let sealed = (!ask_on_open || password.is_none())
            .then(|| Self::seal(&key))
            .transpose()?;
        let plain = self.electron.clone().filter(Electron::has_plain);
        let data = plain.as_ref().map(Electron::plain).unwrap_or_default();
        self.create(salt, key, data, sealed)?;
        if let Some(plain) = plain {
            plain.remove_plain()?;
        }
        Ok(())
    }
    /// Protects the key for this user account, and checks that it can be read again.
    fn seal(key: &[u8; 32]) -> Result<Vec<u8>> {
        let sealed = secret::protect(key, AUTO_UNLOCK)?;
        if *Zeroizing::new(secret::unprotect(&sealed, AUTO_UNLOCK)?) != *key {
            return Err("This computer could not keep the vault key.".into());
        }
        Ok(sealed)
    }
    /// Gives a vault without a master password one.
    pub fn set_password(&mut self, password: &str, ask_on_open: bool) -> Result<()> {
        let document = self.state()?.document.clone();
        if self.has_password() {
            return Err("ShellX already has a master password.".into());
        }
        let (salt, key) = Self::password_key(password)?;
        let sealed = (!ask_on_open).then(|| Self::seal(&key)).transpose()?;
        let state = Open {
            salt,
            key,
            document,
        };
        // The key file still opens the old vault until the new one is written.
        self.persist(&state, &state.document, false)?;
        self.open = Some(state);
        // It does not fit the new vault. The next start removes it if this fails.
        let _ = fs::remove_file(&self.key_file);
        if let Some(sealed) = sealed {
            write_new(&self.key_file, &[&sealed], false).map_err(|_| "Your master password is set, but ShellX could not save the key that opens it without asking.")?;
        }
        Ok(())
    }
    fn password_key(password: &str) -> Result<([u8; SALT], Zeroizing<[u8; 32]>)> {
        if password.encode_utf16().count() < 8
            || password.encode_utf16().count() > 4096
            || password.contains(char::is_whitespace)
            || !password.bytes().any(|b| b.is_ascii_lowercase())
            || !password.bytes().any(|b| b.is_ascii_uppercase())
            || !password.bytes().any(|b| b.is_ascii_digit())
            || !password.bytes().any(|b| !b.is_ascii_alphanumeric())
        {
            return Err(
                "Use 8 or more characters with uppercase, lowercase, digit, symbol and no spaces."
                    .into(),
            );
        }
        let mut salt = [0; SALT];
        OsRng.fill_bytes(&mut salt);
        Ok((salt, derive(password, &salt)?))
    }
    pub fn ask_on_open(&mut self, ask: bool) -> Result<()> {
        let state = self.state()?;
        if ask {
            if !self.has_password() {
                return Err(NEEDS_PASSWORD.into());
            }
            if self.key_file.exists() {
                fs::remove_file(&self.key_file)?;
            }
            return Ok(());
        }
        write_new(&self.key_file, &[&Self::seal(&state.key)?], false)
    }
    /// Runs once at start. A key that no longer fits is removed, and the person
    /// signs in with the master password again. Without such a password the key is
    /// the only way in, so it stays for another try.
    pub fn auto_unlock(&mut self) {
        if !self.key_file.exists() {
            return;
        }
        match self.open_with_key_file() {
            Ok(open) => self.open = Some(open),
            Err(_) if self.has_password() => {
                let _ = fs::remove_file(&self.key_file);
            }
            Err(_) => (),
        }
    }
    fn open_with_key_file(&self) -> Result<Open> {
        let sealed = fs::read(&self.key_file)?;
        let bytes = Zeroizing::new(secret::unprotect(&sealed, AUTO_UNLOCK)?);
        let key = Zeroizing::new(<[u8; 32]>::try_from(bytes.as_slice())?);
        self.decrypt(|_| Ok(key))
    }
    fn persist(&self, state: &Open, document: &Document, first: bool) -> Result<()> {
        let mut nonce = [0; NONCE];
        OsRng.fill_bytes(&mut nonce);
        let data = Aes256Gcm::new((&*state.key).into())
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &document.bytes()?,
                    aad: HEADER,
                },
            )
            .map_err(|_| "Cannot encrypt vault")?;
        write_new(&self.file, &[HEADER, &state.salt, &nonce, &data], first)
    }
    fn update(&mut self, change: impl FnOnce(&mut Document) -> Result<()>) -> Result<()> {
        let state = self.state()?;
        let mut document = state.document.clone();
        change(&mut document)?;
        self.persist(state, &document, false)?;
        self.open.as_mut().ok_or("Vault locked")?.document = document;
        Ok(())
    }
    pub fn unlock(&mut self, password: &str) -> Result<()> {
        if !self.exists()
            && let Some(electron) = &self.electron
        {
            let opened = electron.unlock(password)?;
            return self.create(opened.salt, opened.key, opened.data, None);
        }
        self.open = Some(if self.has_password() {
            self.decrypt(|salt| derive(password, salt))?
        } else {
            self.open_with_key_file().map_err(|_| "This user account could not open the saved ShellX data. Sign in to the computer as the user who created it, then try again.")?
        });
        Ok(())
    }
    fn decrypt(
        &self,
        key: impl FnOnce(&[u8; SALT]) -> Result<Zeroizing<[u8; 32]>>,
    ) -> Result<Open> {
        let bytes = fs::read(&self.file)?;
        let body = bytes
            .strip_prefix(HEADER)
            .filter(|b| b.len() >= SALT + NONCE + TAG)
            .ok_or("Invalid vault")?;
        let (salt, body) = body.split_at(SALT);
        let (nonce, sealed) = body.split_at(NONCE);
        let salt: [u8; SALT] = salt.try_into()?;
        let key = key(&salt)?;
        let plaintext = Zeroizing::new(
            Aes256Gcm::new((&*key).into())
                .decrypt(
                    Nonce::from_slice(nonce),
                    Payload {
                        msg: sealed,
                        aad: HEADER,
                    },
                )
                .map_err(|_| "Wrong password or damaged vault")?,
        );
        Ok(Open {
            salt,
            key,
            document: Document::parse(&plaintext)?,
        })
    }
    fn state(&self) -> Result<&Open> {
        self.open.as_ref().ok_or_else(|| "Vault locked".into())
    }

    pub fn list(&self) -> Result<Value> {
        Ok(self
            .state()?
            .document
            .entries
            .iter()
            .map(|e| {
                let mut p = e["profile"].clone();
                let needed = if p["authType"] == "privateKey" {
                    "privateKeyPath"
                } else {
                    "password"
                };
                let signs_in = ["ssh", "rdp", "vnc"]
                    .iter()
                    .any(|kind| p["connectionType"] == *kind);
                p["hasStoredCredentials"] = json!(signs_in && e["credentials"][needed].is_string());
                p
            })
            .collect())
    }
    pub fn change(&mut self, request: &Value, remove: bool) -> Result<Value> {
        let removed = remove
            .then(|| request.as_str().ok_or("Invalid id"))
            .transpose()?;
        self.update(|document| {
            let entries = &mut document.entries;
            if let Some(id) = removed {
                entries.retain(|e| e["profile"]["id"] != id);
                return Ok(());
            }
            let mut profile = clean_profile(request["profile"].clone())?;
            let old = entries
                .iter()
                .position(|e| e["profile"]["id"] == profile["id"]);
            let mut credentials = json!({});
            if let Some(old) = old.map(|i| &entries[i]) {
                if same_target(&old["profile"], &profile) {
                    credentials = old["credentials"].clone();
                }
                if profile["networkRoute"].is_null()
                    && ["host", "port", "username"]
                        .iter()
                        .all(|k| profile[*k] == old["profile"][*k])
                    && !old["profile"]["networkRoute"].is_null()
                {
                    profile["networkRoute"] = old["profile"]["networkRoute"].clone();
                }
            }
            if let Value::Object(new) = clean_credentials(&request["credentials"]) {
                for (key, value) in new {
                    credentials[key] = value;
                }
            }
            let entry = json!({"profile":profile,"credentials":credentials});
            match old {
                Some(i) => entries[i] = entry,
                None => entries.push(entry),
            }
            Ok(())
        })?;
        self.list()
    }
    /// Whether a saved session already goes to the same place.
    pub fn knows(&self, profile: &Value) -> bool {
        self.state().is_ok_and(|state| {
            let place = |p: &Value| {
                let host = p["host"].as_str().unwrap_or("").to_lowercase();
                (
                    host,
                    p["port"].clone(),
                    p["username"].clone(),
                    p["connectionType"].clone(),
                )
            };
            let wanted = place(profile);
            let mut entries = state.document.entries.iter();
            entries.any(|entry| place(&entry["profile"]) == wanted)
        })
    }
    /// Adds sessions of another program. New ids keep them from replacing a saved one.
    pub fn import(&mut self, sessions: &Value) -> Result<Value> {
        let sessions = sessions
            .as_array()
            .filter(|sessions| !sessions.is_empty())
            .ok_or("Choose the connections to import.")?;
        let limit = crate::import::LIMIT;
        if sessions.len() > limit {
            return Err(format!("ShellX imports up to {limit} connections at once.").into());
        }
        let mut added = Vec::with_capacity(sessions.len());
        for session in sessions {
            let mut profile = session["profile"].clone();
            if !profile.is_object() {
                return Err("Invalid profile".into());
            }
            profile["id"] = json!(uuid::Uuid::new_v4());
            added.push(json!({"profile":clean_profile(profile)?,
                "credentials":clean_credentials(&session["credentials"])}));
        }
        self.update(|document| {
            document.entries.append(&mut added);
            Ok(())
        })?;
        self.list()
    }
    pub fn resolve(&self, mut p: Value) -> Result<Value> {
        let clean = clean_profile(p.clone())?;
        for (key, value) in clean.as_object().into_iter().flatten() {
            p[key] = value.clone();
        }
        let saved = self
            .state()?
            .document
            .entries
            .iter()
            .find(|e| e["profile"]["id"] == p["id"] && same_target(&e["profile"], &p));
        if let Some(entry) = saved {
            for k in ["password", "privateKeyPath", "passphrase"] {
                if p[k].as_str().is_none_or(str::is_empty) {
                    p[k] = entry["credentials"][k].clone();
                }
            }
            if p["networkRoute"].is_null() {
                p["networkRoute"] = entry["profile"]["networkRoute"].clone();
            }
        }
        if p["connectionType"] == "rdp" && !p["password"].is_string() {
            return Err("No saved password found for this profile. Enter the password and use Save & Connect.".into());
        }
        if p["connectionType"] == "ssh" {
            if p["authType"] == "password" && !p["password"].is_string() {
                return Err("No saved password found for this profile. Enter the SSH password and use Save & Connect.".into());
            }
            if p["authType"] == "privateKey" && !p["privateKeyPath"].is_string() {
                return Err("No saved private key found for this profile. Select the private key and use Save & Connect.".into());
            }
        }
        Ok(p)
    }
    pub fn remember_route(&mut self, session: &Value, route: &Value) -> Result<()> {
        // The time and the local port change on every connection.
        let stable = |route: &Value| {
            let mut route = route.clone();
            route["detectedAt"].take();
            route["localPort"].take();
            route
        };
        let saved = self
            .state()?
            .document
            .entries
            .iter()
            .position(|e| e["profile"]["id"] == *session);
        match saved {
            Some(i)
                if stable(&self.state()?.document.entries[i]["profile"]["networkRoute"])
                    != stable(route) =>
            {
                self.update(|document| {
                    document.entries[i]["profile"]["networkRoute"] = route.clone();
                    Ok(())
                })
            }
            _ => Ok(()),
        }
    }

    pub fn prefers_shell_files(&self, profile: &Value) -> bool {
        self.state().is_ok_and(|s| {
            s.document
                .file_access
                .get(&file_access_key(profile))
                .is_some_and(|m| m == "ssh-shell")
        })
    }
    pub fn remember_file_access(&mut self, profile: &Value, method: &str) -> Result<()> {
        let key = file_access_key(profile);
        if self.state()?.document.file_access.get(&key) == Some(&json!(method)) {
            return Ok(());
        }
        self.update(|document| {
            document.file_access.insert(key, json!(method));
            Ok(())
        })
    }

    /// The certificate that a remote desktop server had when the person trusted it.
    pub fn certificate(&self, host: &str, port: u16) -> Option<String> {
        let state = self.state().ok()?;
        let saved = state.document.certificates.get(&server(host, port))?;
        saved.as_str().map(Into::into)
    }
    pub fn trust_certificate(&mut self, host: &str, port: u16, fingerprint: &str) -> Result<()> {
        self.update(|document| {
            let place = server(host, port);
            document.certificates.insert(place, json!(fingerprint));
            Ok(())
        })
    }

    pub fn ai(&self) -> Result<&Value> {
        Ok(&self.state()?.document.ai)
    }
    pub fn set_ai(&mut self, value: Value) -> Result<()> {
        self.update(|document| {
            document.ai = value;
            Ok(())
        })
    }
}

fn server(host: &str, port: u16) -> String {
    format!("{}:{port}", host.trim().to_lowercase())
}
fn file_access_key(profile: &Value) -> String {
    let text = |key: &str| profile[key].as_str().unwrap_or("").trim().to_owned();
    json!([
        text("host").to_lowercase(),
        profile["port"],
        text("username")
    ])
    .to_string()
}

/// Whether saved credentials may be used. They must never go to another server.
fn same_target(saved: &Value, p: &Value) -> bool {
    let same = |key: &&str| saved[*key] == p[*key];
    // Without a saved user name, ShellX asks for one each time.
    let user = saved["username"].as_str().unwrap_or("").is_empty() || same(&"username");
    user && ["host", "port", "authType", "connectionType"]
        .iter()
        .all(same)
}

/// Replaces a file in one step, so a crash leaves the old or the new version.
fn write_new(file: &Path, blocks: &[&[u8]], first: bool) -> Result<()> {
    let tmp = file.with_extension(uuid::Uuid::new_v4().to_string());
    let mut opts = fs::OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.create_new(true).write(true).open(&tmp)?;
    let result = (|| -> Result<()> {
        for block in blocks {
            f.write_all(block)?;
        }
        f.sync_all()?;
        drop(f);
        if first {
            fs::hard_link(&tmp, file)?
        } else {
            replace(&tmp, file)?
        }
        Ok(())
    })();
    let _ = fs::remove_file(tmp);
    result
}

/// On Windows, a virus scanner or backup may hold the old file for a moment.
fn replace(from: &Path, to: &Path) -> std::io::Result<()> {
    for wait in [10, 20, 50, 100, 200, 400] {
        match fs::rename(from, to) {
            Err(e) if cfg!(windows) && e.kind() == std::io::ErrorKind::PermissionDenied => {
                std::thread::sleep(std::time::Duration::from_millis(wait));
            }
            result => return result,
        }
    }
    fs::rename(from, to)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::electron;

    fn session() -> Value {
        json!({"id":"s","name":"Demo","connectionType":"ssh","username":"test","host":"localhost","port":22,
            "groupName":"test","environment":"dev","authType":"password","keepAliveEnabled":false,
            "keepAliveIntervalSeconds":30,"loggingEnabled":false})
    }
    fn vault(dir: &Path) -> Vault {
        Vault::new(dir.join("shellx.vault"))
    }
    const PASSWORD: &str = "ExampleOnly!123";

    #[cfg(windows)]
    #[test]
    fn saving_waits_for_a_program_that_reads_the_file() {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("shellx.vault");
        fs::write(&file, "old").unwrap();
        let reader = fs::OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(&file)
            .unwrap();
        let scan = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(100));
            drop(reader);
        });
        write_new(&file, &[b"new"], false).unwrap();
        scan.join().unwrap();
        assert_eq!(fs::read(&file).unwrap(), b"new");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn every_kind_of_connection_keeps_its_own_settings() {
        let dir = tempfile::tempdir().unwrap();
        let mut vault = vault(dir.path());
        vault.setup(Some(PASSWORD), true).unwrap();
        let tunnel = json!({"id":"t","kind":"local","listenHost":"127.0.0.1","listenPort":8080,
            "targetHost":"db","targetPort":5432,"autoStart":true});
        let everything = json!({"tunnels":[tunnel],"x11Forwarding":true,
            "serial":{"baudRate":115200},"desktop":{"size":"1920x1080","clipboard":false}});
        let kind = |id: &str, kind: &str, host: &str, port: u16| {
            let mut p = session();
            for (key, value) in everything.as_object().unwrap() {
                p[key] = value.clone();
            }
            for (key, value) in [
                ("id", json!(id)),
                ("connectionType", json!(kind)),
                ("host", json!(host)),
                ("port", json!(port)),
            ] {
                p[key] = value;
            }
            p
        };
        let cable = if cfg!(windows) {
            "COM7"
        } else {
            "/dev/ttyUSB0"
        };
        for (id, name, host, port) in [
            ("s", "ssh", "localhost", 22),
            ("c", "serial", cable, 0),
            ("r", "rdp", "desk", 3389),
            ("v", "vnc", "desk", 5900),
        ] {
            let profile = kind(id, name, host, port);
            vault.change(&json!({"profile":profile}), false).unwrap();
        }
        let list = vault.list().unwrap();
        let has = |i: usize, key: &str| !list[i][key].is_null();
        for (i, keys) in [
            (0, vec!["tunnels", "x11Forwarding"]),
            (1, vec!["serial"]),
            (2, vec!["desktop"]),
            (3, vec!["desktop"]),
        ] {
            for key in ["tunnels", "x11Forwarding", "serial", "desktop"] {
                assert_eq!(has(i, key), keys.contains(&key), "{i} {key}");
            }
        }
        assert_eq!(list[0]["tunnels"], json!([tunnel]));
        assert_eq!(list[1]["serial"]["baudRate"], 115_200);
        assert_eq!(list[2]["desktop"]["size"], "1920x1080");

        // A remote desktop needs a password to sign in. VNC servers may have none.
        assert!(vault.resolve(kind("r", "rdp", "desk", 3389)).is_err());
        assert!(vault.resolve(kind("v", "vnc", "desk", 5900)).is_ok());
        for (name, host, port) in [
            ("serial", "disk", 0),
            ("serial", cable, 1),
            ("ssh", "localhost", 0),
            ("rdp", "desk", 0),
        ] {
            assert!(
                clean_profile(kind("x", name, host, port)).is_err(),
                "{name} {host}"
            );
        }
        let mut odd = session();
        odd["tunnels"] = json!([{"id":"t","kind":"local"}]);
        assert!(clean_profile(odd).is_err());
    }

    #[test]
    fn trusted_certificates_stay_with_their_server() {
        let dir = tempfile::tempdir().unwrap();
        let mut vault = vault(dir.path());
        vault.setup(Some(PASSWORD), true).unwrap();
        vault.trust_certificate("Desk.example", 3389, "AB").unwrap();
        vault.trust_certificate("desk.example", 3390, "CD").unwrap();
        vault.change(&json!({"profile":session()}), false).unwrap();
        vault.lock();
        assert!(vault.certificate("desk.example", 3389).is_none());
        vault.unlock(PASSWORD).unwrap();
        assert_eq!(
            vault.certificate("desk.example", 3389).as_deref(),
            Some("AB")
        );
        vault.trust_certificate("desk.example", 3389, "EF").unwrap();
        assert_eq!(
            vault.certificate("DESK.example", 3389).as_deref(),
            Some("EF")
        );
        assert_eq!(
            vault.certificate("desk.example", 3390).as_deref(),
            Some("CD")
        );
        assert!(vault.certificate("other.example", 3389).is_none());
    }

    #[test]
    fn change_of_destination_never_inherits_credentials() {
        let dir = tempfile::tempdir().unwrap();
        let mut vault = vault(dir.path());
        assert!(vault.setup(Some("weak"), true).is_err());
        assert!(vault.list().is_err());
        vault.setup(Some(PASSWORD), true).unwrap();
        assert!(vault.change(&json!({"profile":5}), false).is_err());
        let mut p = session();
        let result = vault
            .change(
                &json!({"profile":p,"credentials":{"password":"canary"}}),
                false,
            )
            .unwrap();
        assert!(!result.to_string().contains("canary"));
        assert_eq!(vault.resolve(p.clone()).unwrap()["password"], "canary");
        // A session without a user name keeps its password for whoever signs in.
        let mut open = session();
        open["id"] = json!("open");
        open["username"] = json!("");
        let saved = json!({"profile":open,"credentials":{"password":"shared"}});
        vault.change(&saved, false).unwrap();
        open["username"] = json!("somebody");
        assert_eq!(vault.resolve(open.clone()).unwrap()["password"], "shared");
        open["host"] = json!("different.invalid");
        assert!(vault.resolve(open).is_err());
        vault.change(&json!("open"), true).unwrap();
        p["host"] = json!("different.invalid");
        assert!(
            vault
                .resolve(p.clone())
                .unwrap_err()
                .to_string()
                .contains("No saved password")
        );
        vault.change(&json!({"profile":p}), false).unwrap();
        vault.lock();
        assert!(vault.unlock("ExampleOnly!124").is_err());
        vault.unlock(PASSWORD).unwrap();
        assert_eq!(vault.list().unwrap()[0]["hasStoredCredentials"], false);
        vault.reset().unwrap();
        assert!(!vault.file.exists());
    }

    #[test]
    fn routes_and_file_access_are_remembered_per_server() {
        let dir = tempfile::tempdir().unwrap();
        let mut vault = vault(dir.path());
        vault.setup(Some(PASSWORD), true).unwrap();
        vault.change(&json!({"profile":session()}), false).unwrap();
        let route = json!({"kind":"lan","host":"localhost","remoteAddress":"10.0.0.2","remotePort":22,
            "localAddress":"10.0.0.1","interfaceName":"Ethernet","interfaceFamily":"IPv4","detectedAt":"now"});
        assert!(valid_route(&route));
        vault.remember_route(&json!("s"), &route).unwrap();
        vault.remember_route(&json!("missing"), &route).unwrap();
        // The editor does not send the route back.
        vault.change(&json!({"profile":session()}), false).unwrap();
        let connect = json!({"password":"typed"});
        let mut request = session();
        request["password"] = connect["password"].clone();
        assert_eq!(
            vault.resolve(request).unwrap()["networkRoute"]["localAddress"],
            "10.0.0.1"
        );
        let mut moved = session();
        moved["host"] = json!("other");
        vault.change(&json!({"profile":moved}), false).unwrap();
        assert!(vault.list().unwrap()[0]["networkRoute"].is_null());
        let mut bad = route.clone();
        bad["remotePort"] = json!(0);
        assert!(!valid_route(&bad));

        vault
            .remember_file_access(
                &json!({"host":" Host ","port":22,"username":"u"}),
                "ssh-shell",
            )
            .unwrap();
        vault.lock();
        vault.unlock(PASSWORD).unwrap();
        assert!(vault.prefers_shell_files(&json!({"host":"host","port":22,"username":"u"})));
        assert!(!vault.prefers_shell_files(&json!({"host":"host","port":23,"username":"u"})));
    }

    #[test]
    fn upgrade_keeps_the_password_and_the_old_vault() {
        let dir = tempfile::tempdir().unwrap();
        let mut vault = vault(dir.path());
        let payload = json!({"sessions":[session()],"credentials":{"s":{"password":"canary"}},
            "fileAccessMethods":{"[\"localhost\",22,\"test\"]":"ssh-shell"}});
        electron::tests::write_vault(dir.path(), PASSWORD, &payload);
        let old = dir.path().join("shellx-secure-vault.json");
        let stored = fs::read_to_string(&old).unwrap();
        assert_eq!(vault.status()["configured"], false);
        vault.upgrade(Electron::new(dir.path().into()));
        let status = vault.status();
        assert!(status["configured"] == true && status["unlocked"] == false);
        assert!(!vault.exists() && vault.setup(Some(PASSWORD), true).is_err());
        assert!(vault.unlock("ExampleOnly!124").is_err() && !vault.exists());
        vault.unlock(PASSWORD).unwrap();
        fs::remove_file(&old).unwrap();
        vault.lock();
        vault.unlock(PASSWORD).unwrap();
        assert_eq!(vault.list().unwrap()[0]["hasStoredCredentials"], true);
        assert!(vault.prefers_shell_files(&session()));
        assert!(
            !fs::read(&vault.file)
                .unwrap()
                .windows(6)
                .any(|w| w == b"canary")
        );

        // Starting fresh leaves the old data for another try.
        fs::write(&old, &stored).unwrap();
        vault.reset().unwrap();
        vault.upgrade(Electron::new(dir.path().into()));
        vault.reset().unwrap();
        assert_eq!(vault.status()["configured"], false);
        vault.setup(Some("Another!Pass1"), true).unwrap();
        vault.upgrade(Electron::new(dir.path().into()));
        assert!(vault.list().unwrap().as_array().unwrap().is_empty());
        assert_eq!(fs::read_to_string(&old).unwrap(), stored);
    }

    #[test]
    fn upgrade_encrypts_sessions_from_before_the_vault() {
        let dir = tempfile::tempdir().unwrap();
        let mut vault = vault(dir.path());
        let plain = dir.path().join("shellx-sessions.json");
        fs::write(&plain, json!({"sessions":[session()]}).to_string()).unwrap();
        vault.upgrade(Electron::new(dir.path().into()));
        let status = vault.status();
        assert!(status["configured"] == false && status["hasLegacyData"] == true);
        assert!(vault.setup(Some("weak"), true).is_err() && plain.exists());
        // A vault that could not be written leaves no key, and another try still
        // finds the sessions.
        fs::write(&vault.file, "in the way").unwrap();
        let key = Zeroizing::new([1; 32]);
        let failed = vault.create(NO_PASSWORD, key, Data::default(), Some(vec![1]));
        assert!(failed.is_err() && !vault.key_file.exists() && !vault.unlocked());
        fs::remove_file(&vault.file).unwrap();
        vault.setup(Some(PASSWORD), true).unwrap();
        assert_eq!(vault.list().unwrap()[0]["name"], "Demo");
        assert!(!plain.exists() && vault.status()["hasLegacyData"] == false);
    }

    #[cfg(windows)]
    #[test]
    fn auto_unlock_needs_this_user_and_this_vault() {
        let dir = tempfile::tempdir().unwrap();
        let mut first = vault(dir.path());
        first.setup(Some(PASSWORD), false).unwrap();
        assert_eq!(first.status()["askForPasswordOnOpen"], false);
        let mut again = vault(dir.path());
        again.auto_unlock();
        assert!(again.unlocked());
        again.ask_on_open(true).unwrap();
        assert!(!again.key_file.exists());
        again.lock();
        again.auto_unlock();
        assert!(!again.unlocked() && again.ask_on_open(false).is_err());
        // A key of another vault is dropped instead of being tried forever.
        fs::write(
            &again.key_file,
            secret::protect(&[1; 32], AUTO_UNLOCK).unwrap(),
        )
        .unwrap();
        again.auto_unlock();
        assert!(!again.unlocked() && !again.key_file.exists());
    }

    #[test]
    fn imported_sessions_never_replace_a_saved_one() {
        let dir = tempfile::tempdir().unwrap();
        let mut vault = vault(dir.path());
        vault.setup(Some(PASSWORD), true).unwrap();
        vault.change(&json!({"profile":session()}), false).unwrap();
        assert!(vault.knows(&session()));
        let mut other = session();
        other["host"] = json!("LOCALHOST");
        assert!(vault.knows(&other));
        other["username"] = json!("other");
        assert!(!vault.knows(&other));
        let mut broken = session();
        broken["port"] = json!(0);
        for bad in [
            json!([]),
            json!([5]),
            json!({}),
            json!([{"profile":other},{"profile":broken}]),
        ] {
            assert!(vault.import(&bad).is_err());
        }
        let many = json!(vec![0; crate::import::LIMIT + 1]);
        let error = vault.import(&many).unwrap_err().to_string();
        assert!(error.contains("up to 5000"), "{error}");
        assert_eq!(vault.list().unwrap().as_array().unwrap().len(), 1);
        let key = json!({"privateKeyPath":"C:\\keys\\one.ppk"});
        other["authType"] = json!("privateKey");
        let list = vault
            .import(&json!([{"profile":session()},{"profile":other,"credentials":key}]))
            .unwrap();
        let list = list.as_array().unwrap();
        assert_eq!(list.len(), 3);
        assert!(list[0]["id"] == "s" && list[1]["id"] != "s" && list[1]["id"] != list[2]["id"]);
        assert_eq!(list[2]["hasStoredCredentials"], true);
    }

    #[cfg(windows)]
    #[test]
    fn a_vault_without_a_password_opens_for_this_user_and_can_get_one() {
        let dir = tempfile::tempdir().unwrap();
        let mut first = vault(dir.path());
        first.setup(None, true).unwrap();
        first.change(&json!({"profile":session()}), false).unwrap();
        let status = first.status();
        assert!(status["hasPassword"] == false && status["askForPasswordOnOpen"] == false);
        assert!(first.ask_on_open(true).is_err() && first.setup(None, true).is_err());

        let mut again = vault(dir.path());
        assert!(!again.has_password());
        again.auto_unlock();
        assert_eq!(again.list().unwrap()[0]["name"], "Demo");
        // A key that cannot be read now may be readable later.
        let key = fs::read(&again.key_file).unwrap();
        fs::write(&again.key_file, "broken").unwrap();
        again.lock();
        again.auto_unlock();
        assert!(!again.unlocked() && again.key_file.exists());
        assert!(again.unlock(PASSWORD).is_err());
        fs::write(&again.key_file, key).unwrap();
        again.unlock("").unwrap();

        assert!(again.set_password("weak", true).is_err() && !again.has_password());
        again.set_password(PASSWORD, true).unwrap();
        assert!(!again.key_file.exists() && again.set_password(PASSWORD, true).is_err());
        let mut last = vault(dir.path());
        last.auto_unlock();
        assert!(!last.unlocked() && last.has_password() && last.unlock("").is_err());
        last.unlock(PASSWORD).unwrap();
        assert_eq!(last.list().unwrap()[0]["name"], "Demo");
    }

    #[cfg(windows)]
    #[test]
    fn a_new_password_can_keep_opening_without_asking() {
        let dir = tempfile::tempdir().unwrap();
        let mut first = vault(dir.path());
        first.setup(None, false).unwrap();
        first.set_password(PASSWORD, false).unwrap();
        let mut again = vault(dir.path());
        again.auto_unlock();
        assert!(again.unlocked() && again.has_password());
        again.reset().unwrap();
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    }
}

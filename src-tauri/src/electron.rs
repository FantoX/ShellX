//! Read-only access to the data of the Electron version of ShellX.
//!
//! Nothing here writes to that folder. The one exception is `remove_plain`, for
//! session files from before the encrypted vault existed.
#[cfg(windows)]
use crate::secret;
use crate::{Result, ai, vault};
use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Map, Value, json};
use std::{
    fs,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

const AAD: &[u8] = b"ShellX secure session vault v1";
const LIMIT: u64 = 64 * 1024 * 1024;
/// The page storage of a packaged Electron app belongs to this origin.
const ORIGIN: &[u8] = b"_file://\0";
/// Everything the page stores. None of it is secret.
const PAGE_KEYS: [&str; 11] = [
    "shellx.settings",
    "shellx.frequentCommands",
    "shellx.customCommands",
    "shellx.recentSessionIds",
    "shellx.visibleActivityIds",
    "shellx.visibleActivityIds.scanner.v1",
    "shellx.activityOrder",
    "shellx.commandAudit.v1",
    "shellx.ai.activeProfileId",
    "shellx.healthPanel.preferences",
    "shellx.fileAppAssociations",
];

#[derive(Clone)]
pub struct Electron {
    dir: PathBuf,
}

/// The salt and key of the old vault go on protecting the copy, so the same
/// master password opens it.
pub struct Opened {
    pub salt: [u8; 32],
    pub key: Zeroizing<[u8; 32]>,
    pub data: Data,
}

#[derive(Default)]
pub struct Data {
    pub entries: Vec<Value>,
    pub file_access: Map<String, Value>,
    pub ai: Value,
}

struct Stored {
    salt: [u8; 32],
    nonce: [u8; 12],
    sealed: Vec<u8>,
}

impl Electron {
    pub fn new(dir: PathBuf) -> Self {
        Self { dir }
    }
    pub fn has_vault(&self) -> bool {
        self.dir.join("shellx-secure-vault.json").is_file()
    }
    /// Sessions from before the encrypted vault, still waiting for a password.
    pub fn has_plain(&self) -> bool {
        !self.has_vault() && self.dir.join("shellx-sessions.json").is_file()
    }

    pub fn unlock(&self, password: &str) -> Result<Opened> {
        let stored = self.stored()?;
        let key = vault::derive(password, &stored.salt)?;
        self.open(stored, key)
    }
    /// Works only while that version opens without asking for the password.
    pub fn auto_unlock(&self) -> Result<Opened> {
        let saved = self.json("shellx-master-key.json")?;
        let stored = self.stored()?;
        let text = self.safe_storage()?.decrypt(&saved["encryptedKey"])?;
        let key = Zeroizing::new(STANDARD.decode(text.as_bytes())?);
        let key = Zeroizing::new(<[u8; 32]>::try_from(key.as_slice())?);
        self.open(stored, key)
    }

    fn json(&self, name: &str) -> Result<Value> {
        Ok(serde_json::from_slice(&small(&self.dir.join(name))?)?)
    }
    fn stored(&self) -> Result<Stored> {
        let file = self.json("shellx-secure-vault.json")?;
        if file["version"] != 1
            || file["kdf"]["name"] != "scrypt"
            || file["cipher"]["name"] != "aes-256-gcm"
            // ShellX has only ever written these. Others could exhaust memory.
            || file["kdf"]["N"] != 32768
            || file["kdf"]["r"] != 8
            || file["kdf"]["p"] != 1
            || file["kdf"]["keyLength"] != 32
        {
            return Err("Unknown vault format".into());
        }
        let bytes = |value: &Value| -> Result<Vec<u8>> {
            Ok(STANDARD.decode(value.as_str().ok_or("Damaged vault")?)?)
        };
        let mut sealed = bytes(&file["encryptedPayload"])?;
        sealed.extend(bytes(&file["cipher"]["tag"])?);
        Ok(Stored {
            salt: bytes(&file["kdf"]["salt"])?
                .try_into()
                .map_err(|_| "Damaged vault")?,
            nonce: bytes(&file["cipher"]["iv"])?
                .try_into()
                .map_err(|_| "Damaged vault")?,
            sealed,
        })
    }
    fn open(&self, stored: Stored, key: Zeroizing<[u8; 32]>) -> Result<Opened> {
        let sealed = Payload {
            msg: &stored.sealed,
            aad: AAD,
        };
        let plaintext = Zeroizing::new(
            Aes256Gcm::new((&*key).into())
                .decrypt(Nonce::from_slice(&stored.nonce), sealed)
                .map_err(|_| "Wrong password or damaged vault")?,
        );
        let payload: Value = serde_json::from_slice(&plaintext)?;
        let file_access = payload["fileAccessMethods"].as_object().into_iter();
        Ok(Opened {
            salt: stored.salt,
            key,
            data: Data {
                entries: entries(&payload["sessions"], &payload["credentials"]),
                file_access: file_access
                    .flatten()
                    .filter(|(_, method)| matches!(method.as_str(), Some("sftp" | "ssh-shell")))
                    .map(|(key, method)| (key.clone(), method.clone()))
                    .collect(),
                ai: self.ai(),
            },
        })
    }

    /// A profile whose key cannot be read is kept, and asks for the key again.
    fn ai(&self) -> Value {
        let Ok(file) = self.json("shellx-ai-profiles.json") else {
            return Value::Null;
        };
        let storage = self.safe_storage();
        let profiles = file["profiles"].as_array().into_iter().flatten();
        let profiles = profiles.filter_map(|saved| {
            let mut profile = ai::clean(saved).ok()?;
            if let Ok(storage) = &storage
                && let Ok(key) = storage.decrypt(&saved["encryptedApiKey"])
            {
                profile["apiKey"] = json!(key.trim());
            }
            Some(profile)
        });
        json!({ "profiles": profiles.collect::<Vec<_>>() })
    }

    pub fn plain(&self) -> Data {
        let sessions = self.json("shellx-sessions.json").unwrap_or_default();
        let vault = self.json("shellx-vault.json").unwrap_or_default();
        let mut credentials = json!({});
        if let Ok(storage) = self.safe_storage() {
            for item in vault["items"].as_object().into_iter().flatten() {
                if let (Some(session), Some(kind), Ok(secret)) = (
                    item.1["sessionId"].as_str(),
                    item.1["kind"].as_str(),
                    storage.decrypt(&item.1["encryptedValue"]),
                ) {
                    credentials[session][kind] = json!(secret.as_str());
                }
            }
        }
        Data {
            entries: entries(&sessions["sessions"], &credentials),
            ai: self.ai(),
            ..Data::default()
        }
    }
    /// The setup screen announces this, and the Electron version did the same.
    pub fn remove_plain(&self) -> Result<()> {
        // Secrets that only that version can read stay where they are.
        let readable = self.safe_storage().is_ok();
        for name in ["shellx-vault.json", "shellx-sessions.json"] {
            let file = self.dir.join(name);
            if file.exists() && (readable || name != "shellx-vault.json") {
                fs::remove_file(file)?;
            }
        }
        Ok(())
    }

    /// Settings, snippets, history and layout, which the page keeps itself.
    pub fn page_data(&self) -> Result<Map<String, Value>> {
        let source = self.dir.join("Local Storage").join("leveldb");
        if !source.is_dir() {
            return Ok(Map::new());
        }
        // Opening a LevelDB changes it, so only a copy in memory is opened. That
        // also works while the other version is running.
        let mut options = rusty_leveldb::in_memory();
        options.create_if_missing = false;
        let root = Path::new("copy");
        options.env.mkdir(root)?;
        let mut total = 0;
        for entry in fs::read_dir(source)? {
            let entry = entry?;
            let name = entry.file_name();
            if name == "LOCK" || name.to_string_lossy().starts_with("LOG") {
                continue;
            }
            total += entry.metadata()?.len();
            if total > LIMIT {
                return Err("Page storage too large".into());
            }
            let mut copy = options.env.open_writable_file(&root.join(name))?;
            copy.write_all(&fs::read(entry.path())?)?;
            copy.flush()?;
        }
        let mut database = rusty_leveldb::DB::open(root, options)?;
        let mut found = Map::new();
        for key in PAGE_KEYS {
            let name = [ORIGIN, &[1], key.as_bytes()].concat();
            if let Some(text) = database.get(&name).and_then(|value| page_text(&value)) {
                found.insert(key.into(), json!(text));
            }
        }
        Ok(found)
    }

    #[cfg(windows)]
    fn safe_storage(&self) -> Result<SafeStorage> {
        let state = self.json("Local State")?;
        let sealed = state["os_crypt"]["encrypted_key"].as_str();
        let sealed = STANDARD.decode(sealed.ok_or("Missing storage key")?)?;
        let sealed = sealed.strip_prefix(b"DPAPI").ok_or("Unknown storage key")?;
        let key = Zeroizing::new(secret::unprotect(sealed, &[])?);
        Ok(SafeStorage(Zeroizing::new(key.as_slice().try_into()?)))
    }
    /// Other systems keep that key where only the Electron version may read it.
    #[cfg(not(windows))]
    fn safe_storage(&self) -> Result<SafeStorage> {
        Err("The key of the Electron version is not available".into())
    }
}

/// `safeStorage` of Electron, as it works on Windows.
struct SafeStorage(Zeroizing<[u8; 32]>);
impl SafeStorage {
    fn decrypt(&self, value: &Value) -> Result<Zeroizing<String>> {
        let sealed = STANDARD.decode(value.as_str().ok_or("Missing secret")?)?;
        let body = sealed
            .strip_prefix(b"v10")
            .filter(|body| body.len() >= 28)
            .ok_or("Unknown secret format")?;
        let plaintext = Aes256Gcm::new((&*self.0).into())
            .decrypt(Nonce::from_slice(&body[..12]), &body[12..])
            .map_err(|_| "The saved secret belongs to another Windows user")?;
        Ok(Zeroizing::new(String::from_utf8(plaintext)?))
    }
}

fn small(file: &Path) -> Result<Vec<u8>> {
    if fs::metadata(file)?.len() > LIMIT {
        return Err("File too large".into());
    }
    Ok(fs::read(file)?)
}

fn entries(sessions: &Value, credentials: &Value) -> Vec<Value> {
    let sessions = sessions.as_array().into_iter().flatten();
    sessions
        .filter_map(|session| {
            // Electron also skips saved sessions that no longer validate.
            let profile = vault::clean_profile(session.clone()).ok()?;
            let saved = &credentials[profile["id"].as_str()?];
            Some(json!({"profile": profile, "credentials": vault::clean_credentials(saved)}))
        })
        .collect()
}

/// Chromium stores a string as Latin-1 after a 1, or as UTF-16 after a 0.
fn page_text(value: &[u8]) -> Option<String> {
    match value.split_first()? {
        (1, text) => Some(text.iter().map(|&byte| char::from(byte)).collect()),
        (0, text) if text.len() % 2 == 0 => {
            let units: Vec<u16> = text
                .chunks_exact(2)
                .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                .collect();
            Some(String::from_utf16_lossy(&units))
        }
        _ => None,
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// Written the way secure-session-vault.ts writes it.
    pub fn write_vault(dir: &Path, password: &str, payload: &Value) -> Zeroizing<[u8; 32]> {
        let (salt, iv) = ([7u8; 32], [9u8; 12]);
        let key = vault::derive(password, &salt).unwrap();
        let mut sealed = Aes256Gcm::new((&*key).into())
            .encrypt(
                Nonce::from_slice(&iv),
                Payload {
                    msg: payload.to_string().as_bytes(),
                    aad: AAD,
                },
            )
            .unwrap();
        let tag = sealed.split_off(sealed.len() - 16);
        let file = json!({"version":1,"kdf":{"name":"scrypt","salt":STANDARD.encode(salt),"N":32768,"r":8,"p":1,
            "keyLength":32,"maxmem":67108864},"cipher":{"name":"aes-256-gcm","iv":STANDARD.encode(iv),
            "tag":STANDARD.encode(tag)},"askForPasswordOnOpen":true,"encryptedPayload":STANDARD.encode(sealed)});
        fs::write(dir.join("shellx-secure-vault.json"), file.to_string()).unwrap();
        key
    }
    /// Returns a function that encrypts like Electron's `safeStorage`.
    #[cfg(windows)]
    fn safe_storage(dir: &Path) -> impl Fn(&str) -> String {
        let key = [5u8; 32];
        let sealed = [&b"DPAPI"[..], &secret::protect(&key, &[]).unwrap()].concat();
        let state = json!({"os_crypt":{"encrypted_key":STANDARD.encode(sealed)}});
        fs::write(dir.join("Local State"), state.to_string()).unwrap();
        move |text| {
            let nonce = [4u8; 12];
            let data = Aes256Gcm::new((&key).into())
                .encrypt(Nonce::from_slice(&nonce), text.as_bytes())
                .unwrap();
            STANDARD.encode([&b"v10"[..], &nonce, &data].concat())
        }
    }
    fn session(id: &str) -> Value {
        json!({"id":id,"name":"A","host":"h.invalid","port":22,"username":" me ",
            "authType":"password","groupName":"g","environment":"prod","keepAliveEnabled":true,
            "keepAliveIntervalSeconds":30,"loggingEnabled":false,"hasStoredCredentials":true})
    }

    #[test]
    fn reads_valid_sessions_without_changing_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let old = Electron::new(dir.path().into());
        let file = dir.path().join("shellx-secure-vault.json");
        assert!(!old.has_vault() && !old.has_plain() && old.unlock("x").is_err());
        let payload = json!({"version":1,"sessions":[session("a"), {"id":"broken"}],
            "credentials":{"a":{"password":"canary","other":1}},
            "fileAccessMethods":{"k":"sftp","x":"other"}});
        write_vault(dir.path(), "Right!Pass1", &payload);
        let stored = fs::read_to_string(&file).unwrap();
        assert!(old.has_vault());
        assert!(old.unlock("Wrong!Pass1").is_err() && old.auto_unlock().is_err());
        let data = old.unlock("Right!Pass1").unwrap().data;
        assert_eq!(data.entries.len(), 1);
        let entry = &data.entries[0];
        assert_eq!(entry["profile"]["connectionType"], "ssh");
        assert_eq!(entry["profile"]["username"], "me");
        assert!(entry["profile"]["hasStoredCredentials"].is_null());
        assert_eq!(entry["credentials"], json!({"password":"canary"}));
        assert_eq!(json!(data.file_access), json!({"k":"sftp"}));
        assert_eq!(fs::read_to_string(&file).unwrap(), stored);
        let mut hostile: Value = serde_json::from_str(&stored).unwrap();
        hostile["kdf"]["N"] = json!(1u64 << 30);
        fs::write(&file, hostile.to_string()).unwrap();
        assert!(old.unlock("Right!Pass1").is_err());
    }

    #[cfg(windows)]
    #[test]
    fn reads_what_windows_protects_for_this_user() {
        let dir = tempfile::tempdir().unwrap();
        let old = Electron::new(dir.path().into());
        let seal = safe_storage(dir.path());
        let profile = json!({"id":"p","name":"P","provider":"openai","baseUrl":"https://x.invalid",
            "model":"m","contextLineCount":100,"temperature":0.2,"maxTokens":2048,"stream":true,
            "agenticMode":false,"createdAt":"a","updatedAt":"b","encryptedApiKey":seal("ai-canary")});
        let mut foreign = profile.clone();
        foreign["id"] = json!("q");
        foreign["encryptedApiKey"] = json!(STANDARD.encode([b'v'; 60]));
        let write = |name: &str, value: Value| {
            fs::write(dir.path().join(name), value.to_string()).unwrap();
        };
        write(
            "shellx-ai-profiles.json",
            json!({"version":1,"profiles":[profile, foreign, {"id":"broken"}]}),
        );

        // From before the encrypted vault.
        write(
            "shellx-sessions.json",
            json!({"sessions":[session("a"), 5]}),
        );
        write(
            "shellx-vault.json",
            json!({"items":{"1":{"sessionId":"a","kind":"password","encryptedValue":seal("canary")},
                "2":{"sessionId":"a","kind":"passphrase","encryptedValue":"broken"}}}),
        );
        assert!(old.has_plain());
        let plain = old.plain();
        assert_eq!(
            plain.entries[0]["credentials"],
            json!({"password":"canary"})
        );
        assert_eq!(plain.ai["profiles"][0]["apiKey"], "ai-canary");
        assert_eq!(plain.ai["profiles"][1]["id"], "q");
        assert!(plain.ai["profiles"][1]["apiKey"].is_null());
        assert_eq!(plain.ai["profiles"].as_array().unwrap().len(), 2);
        old.remove_plain().unwrap();
        assert!(!old.has_plain() && old.plain().entries.is_empty());

        let payload = json!({"sessions":[session("b")]});
        let key = write_vault(dir.path(), "Right!Pass1", &payload);
        assert!(old.auto_unlock().is_err());
        write(
            "shellx-master-key.json",
            json!({"version":1,"encryptedKey":seal(&STANDARD.encode(*key))}),
        );
        let opened = old.auto_unlock().unwrap();
        assert_eq!(opened.key, key);
        assert_eq!(opened.data.entries[0]["profile"]["id"], "b");
        assert_eq!(opened.data.ai["profiles"][0]["apiKey"], "ai-canary");
    }

    #[test]
    fn page_storage_strings_have_two_encodings() {
        assert_eq!(page_text(b"\x01caf\xe9").unwrap(), "caf\u{e9}");
        assert_eq!(page_text(&[0, 0x42, 0x30]).unwrap(), "\u{3042}");
        assert!(page_text(&[]).is_none() && page_text(&[0, 1]).is_none());
        let dir = tempfile::tempdir().unwrap();
        let old = Electron::new(dir.path().into());
        assert!(old.page_data().unwrap().is_empty());
        fs::create_dir_all(dir.path().join("Local Storage/leveldb")).unwrap();
        assert!(old.page_data().is_err());
    }

    #[cfg(not(windows))]
    #[test]
    fn secrets_that_cannot_be_read_are_kept() {
        let dir = tempfile::tempdir().unwrap();
        for name in ["shellx-sessions.json", "shellx-vault.json"] {
            fs::write(dir.path().join(name), "{}").unwrap();
        }
        let old = Electron::new(dir.path().into());
        old.remove_plain().unwrap();
        assert!(!old.has_plain() && dir.path().join("shellx-vault.json").is_file());
    }
}

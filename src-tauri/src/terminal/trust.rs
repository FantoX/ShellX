//! Server identity checks against the OpenSSH known_hosts file.
//!
//! An unknown key is saved only after the person confirms its fingerprint in a
//! native dialog. The page cannot answer that dialog. A changed or revoked key
//! is always refused.
use crate::{Result, prompt};
use russh::{
    Preferred,
    keys::{self, Algorithm, HashAlg, PublicKey, PublicKeyBase64},
};
use std::{borrow::Cow, fs, path::PathBuf, sync::Mutex};

#[derive(Clone)]
pub struct Check {
    pub host: String,
    pub port: u16,
    pub path: PathBuf,
}

pub enum Verdict {
    Trusted,
    /// `replaces` is set when another type of key is already saved.
    Unknown {
        key: Box<PublicKey>,
        replaces: bool,
    },
    Refused(String),
}

impl Check {
    pub fn new(host: &str, port: u16, path: PathBuf) -> Self {
        Self {
            // OpenSSH stores and matches host names in lower case.
            host: host.to_ascii_lowercase(),
            port,
            path,
        }
    }

    pub fn verify(&self, key: &PublicKey) -> Verdict {
        match self.marked(key) {
            Err(e) => {
                return Verdict::Refused(format!("Cannot read {}: {e}", self.path.display()));
            }
            Ok(true) => {
                return Verdict::Refused(format!(
                    "The server key for {} is marked as revoked in {}. Connection refused.",
                    self.host,
                    self.path.display()
                ));
            }
            Ok(false) => (),
        }
        match keys::check_known_hosts_path(&self.host, self.port, key, &self.path) {
            Ok(true) => Verdict::Trusted,
            Ok(false) => Verdict::Unknown {
                key: Box::new(key.clone()),
                replaces: !self.saved().is_empty(),
            },
            Err(keys::Error::KeyChanged { .. }) => Verdict::Refused(format!(
                "The server key for {}:{} has changed and does not match {}. Someone could be \
                 intercepting the connection, or the server was rebuilt. ShellX did not sign in. \
                 If you trust the new key ({}), remove the old known_hosts entry first.",
                self.host,
                self.port,
                self.path.display(),
                fingerprint(key)
            )),
            Err(e) => Verdict::Refused(format!(
                "Cannot check the server key in {}: {e}",
                self.path.display()
            )),
        }
    }

    fn marked(&self, key: &PublicKey) -> std::io::Result<bool> {
        let text = match fs::read(&self.path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e),
        };
        let encoded = key.public_key_base64();
        Ok(String::from_utf8_lossy(&text).lines().any(|line| {
            let mut fields = line.split_whitespace();
            fields.next() == Some("@revoked") && fields.nth(2) == Some(encoded.as_str())
        }))
    }

    fn saved(&self) -> Vec<Algorithm> {
        keys::known_hosts::known_host_keys_path(&self.host, self.port, &self.path)
            .unwrap_or_default()
            .into_iter()
            .map(|(_, key)| key.algorithm())
            .collect()
    }

    /// Asks the server for the key type that is already saved. Otherwise a server
    /// with several keys could answer with one that was never confirmed.
    pub fn preferred(&self) -> Preferred {
        let saved = self.saved();
        let rsa = |a: &Algorithm| matches!(a, Algorithm::Rsa { .. });
        let known = |a: &Algorithm| saved.iter().any(|s| s == a || (rsa(s) && rsa(a)));
        let mut order = Preferred::DEFAULT.key.to_vec();
        order.sort_by_key(|a| !known(a));
        Preferred {
            key: Cow::Owned(order),
            ..Preferred::DEFAULT
        }
    }

    /// Blocks until the person answers. Call it without an open connection, so a
    /// slow answer cannot run into the login timeout of the server.
    pub fn confirm(&self, app: &tauri::AppHandle, key: &PublicKey) -> Result<()> {
        static PROMPT: Mutex<()> = Mutex::new(());
        let _one = PROMPT.lock().unwrap_or_else(|e| e.into_inner());
        // Another tab may have asked about the same server meanwhile.
        let replaces = match self.verify(key) {
            Verdict::Trusted => return Ok(()),
            Verdict::Refused(reason) => return Err(reason.into()),
            Verdict::Unknown { replaces, .. } => replaces,
        };
        if !prompt::confirm(
            app,
            "trust",
            "Trust this server?",
            &self.question(key, replaces),
        ) {
            return Err("Connection cancelled. The server key was not trusted.".into());
        }
        keys::known_hosts::learn_known_hosts_path(&self.host, self.port, key, &self.path)?;
        Ok(())
    }

    fn question(&self, key: &PublicKey, replaces: bool) -> String {
        let host: String = self.host.chars().filter(|c| !c.is_control()).collect();
        let first = if replaces {
            format!(
                "{host}:{} sent a different type of key than the one saved for it. Unless you \
                 expected a new key, choose No.",
                self.port
            )
        } else {
            format!(
                "This is the first connection to {host}:{}, so ShellX cannot confirm that it is \
                 the right server.",
                self.port
            )
        };
        format!(
            "{first}\n\n{} key fingerprint:\n{}\n\nCompare it with the fingerprint from the \
             server's owner. Choose Yes to save the key in your OpenSSH known_hosts file and \
             connect.",
            label(&key.algorithm()),
            fingerprint(key)
        )
    }
}

fn fingerprint(key: &PublicKey) -> String {
    key.fingerprint(HashAlg::Sha256).to_string()
}

fn label(algorithm: &Algorithm) -> &'static str {
    match algorithm {
        Algorithm::Ed25519 => "ED25519",
        Algorithm::Ecdsa { .. } => "ECDSA",
        Algorithm::Rsa { .. } => "RSA",
        _ => "Server",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use russh::keys::PrivateKey;

    fn key(algorithm: Algorithm) -> PublicKey {
        PrivateKey::random(&mut rand::rng(), algorithm)
            .unwrap()
            .public_key()
            .clone()
    }

    #[test]
    fn verdicts_follow_known_hosts() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".ssh/known_hosts");
        let check = Check::new("Server.Example", 2222, path.clone());
        let (first, second) = (key(Algorithm::Ed25519), key(Algorithm::Ed25519));
        let other = key(Algorithm::Ecdsa {
            curve: keys::EcdsaCurve::NistP256,
        });
        assert!(matches!(
            check.verify(&first),
            Verdict::Unknown {
                replaces: false,
                ..
            }
        ));
        keys::known_hosts::learn_known_hosts_path(&check.host, 2222, &first, &path).unwrap();
        assert!(matches!(check.verify(&first), Verdict::Trusted));
        assert!(matches!(check.verify(&second), Verdict::Refused(m) if m.contains("has changed")));
        assert!(matches!(
            check.verify(&other),
            Verdict::Unknown { replaces: true, .. }
        ));
        // The saved type is requested first.
        assert_eq!(check.preferred().key[0], Algorithm::Ed25519);
        // The same key on another port is a separate, unknown server.
        let port = Check::new("server.example", 22, path.clone());
        assert!(matches!(
            port.verify(&first),
            Verdict::Unknown {
                replaces: false,
                ..
            }
        ));
        fs::write(
            &path,
            format!("@revoked * ssh-ed25519 {}\r\n", first.public_key_base64()),
        )
        .unwrap();
        assert!(matches!(check.verify(&first), Verdict::Refused(m) if m.contains("revoked")));
    }

    #[test]
    fn windows_line_endings_and_saved_order() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("known_hosts");
        let curve = keys::EcdsaCurve::NistP256;
        let saved = key(Algorithm::Ecdsa { curve });
        let line = format!(
            "# note\r\nhost.invalid ecdsa-sha2-nistp256 {}\r\n",
            saved.public_key_base64()
        );
        fs::write(&path, line).unwrap();
        let check = Check::new("host.invalid", 22, path);
        assert!(matches!(check.verify(&saved), Verdict::Trusted));
        assert_eq!(check.preferred().key[0], Algorithm::Ecdsa { curve });
        assert_eq!(check.preferred().key.len(), Preferred::DEFAULT.key.len());
    }

    #[test]
    fn question_names_server_and_fingerprint() {
        let check = Check::new("a\nb", 22, "none".into());
        let key = key(Algorithm::Ed25519);
        let text = check.question(&key, false);
        assert!(text.contains("ab:22") && text.contains(&fingerprint(&key)));
        assert!(text.contains("ED25519") && check.question(&key, true).contains("different type"));
    }
}

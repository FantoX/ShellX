//! Encryption by the operating system for the current user of this computer.
#[cfg(windows)]
use crate::Result;

/// Without it, ShellX keeps asking for the master password.
#[cfg(windows)]
pub fn available() -> bool {
    true
}

#[cfg(windows)]
pub fn protect(data: &[u8], purpose: &[u8]) -> Result<Vec<u8>> {
    use windows_sys::Win32::Security::Cryptography::CryptProtectData;
    // SAFETY: see `call`; the unused parameters may be null.
    call(data, purpose, |input, entropy, flags, output| unsafe {
        CryptProtectData(
            input,
            std::ptr::null(),
            entropy,
            std::ptr::null(),
            std::ptr::null(),
            flags,
            output,
        )
    })
}

#[cfg(windows)]
pub fn unprotect(data: &[u8], purpose: &[u8]) -> Result<Vec<u8>> {
    use windows_sys::Win32::Security::Cryptography::CryptUnprotectData;
    // SAFETY: see `call`; the unused parameters may be null.
    call(data, purpose, |input, entropy, flags, output| unsafe {
        CryptUnprotectData(
            input,
            std::ptr::null_mut(),
            entropy,
            std::ptr::null(),
            std::ptr::null(),
            flags,
            output,
        )
    })
}

#[cfg(windows)]
fn call(
    data: &[u8],
    purpose: &[u8],
    run: impl FnOnce(
        *const windows_sys::Win32::Security::Cryptography::CRYPT_INTEGER_BLOB,
        *const windows_sys::Win32::Security::Cryptography::CRYPT_INTEGER_BLOB,
        u32,
        *mut windows_sys::Win32::Security::Cryptography::CRYPT_INTEGER_BLOB,
    ) -> i32,
) -> Result<Vec<u8>> {
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::Cryptography::{CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN},
    };
    let blob = |bytes: &[u8]| -> Result<CRYPT_INTEGER_BLOB> {
        Ok(CRYPT_INTEGER_BLOB {
            cbData: bytes.len().try_into()?,
            pbData: bytes.as_ptr().cast_mut(),
        })
    };
    let (input, purpose) = (blob(data)?, blob(purpose)?);
    let entropy = if purpose.cbData == 0 {
        std::ptr::null()
    } else {
        &raw const purpose
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    if run(&input, entropy, CRYPTPROTECT_UI_FORBIDDEN, &mut output) == 0 {
        return Err("Windows could not protect or read the saved key".into());
    }
    // SAFETY: on success Windows returns an allocation of cbData bytes, which is
    // wiped and must be released with LocalFree.
    unsafe {
        let bytes = std::slice::from_raw_parts_mut(output.pbData, output.cbData as usize);
        let copy = bytes.to_vec();
        zeroize::Zeroize::zeroize(bytes);
        LocalFree(output.pbData.cast());
        Ok(copy)
    }
}

/// The keychain of macOS or the secret service of a Linux desktop holds one random
/// key, and that key encrypts the data.
#[cfg(not(windows))]
mod keychain {
    use crate::Result;
    use aes_gcm::{
        Aes256Gcm, KeyInit, Nonce,
        aead::{Aead, OsRng, Payload, rand_core::RngCore},
    };
    use keyring::{Entry, Error};
    use zeroize::Zeroizing;

    fn entry() -> keyring::Result<Entry> {
        // Tests must not touch the entry of a real ShellX.
        let user = crate::prompt::fixture().map_or_else(
            || "vault auto-unlock".to_owned(),
            |dir| dir.to_string_lossy().into_owned(),
        );
        Entry::new("ShellX", &user)
    }
    /// Runs on every start, so it must not read the entry: a locked keyring would
    /// ask for its password, even if nobody uses automatic unlock.
    #[cfg(target_os = "linux")]
    pub fn available() -> bool {
        use secret_service::{EncryptionType, blocking::SecretService};
        static AVAILABLE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        *AVAILABLE.get_or_init(|| {
            // On its own thread, because the library panics when async code calls it.
            let check = std::thread::spawn(|| {
                SecretService::connect(EncryptionType::Plain)
                    .is_ok_and(|service| service.get_default_collection().is_ok())
            });
            check.join().unwrap_or(false)
        })
    }
    #[cfg(not(target_os = "linux"))]
    pub fn available() -> bool {
        true
    }
    fn cipher(create: bool) -> Result<Aes256Gcm> {
        let entry = entry()?;
        let key = match entry.get_secret() {
            Err(Error::NoEntry) if create => {
                let mut key = Zeroizing::new(vec![0; 32]);
                OsRng.fill_bytes(&mut key);
                entry.set_secret(&key)?;
                key
            }
            key => Zeroizing::new(key?),
        };
        Aes256Gcm::new_from_slice(&key).map_err(|_| "Damaged keychain entry".into())
    }
    pub fn protect(data: &[u8], purpose: &[u8]) -> Result<Vec<u8>> {
        let mut nonce = [0; 12];
        OsRng.fill_bytes(&mut nonce);
        let payload = Payload {
            msg: data,
            aad: purpose,
        };
        let sealed = cipher(true)?
            .encrypt(Nonce::from_slice(&nonce), payload)
            .map_err(|_| "Cannot protect the key")?;
        Ok([&nonce[..], &sealed].concat())
    }
    pub fn unprotect(data: &[u8], purpose: &[u8]) -> Result<Vec<u8>> {
        let (nonce, sealed) = data.split_at_checked(12).ok_or("Damaged key")?;
        let payload = Payload {
            msg: sealed,
            aad: purpose,
        };
        cipher(false)?
            .decrypt(Nonce::from_slice(nonce), payload)
            .map_err(|_| "Cannot read the protected key".into())
    }
}
#[cfg(not(windows))]
pub use keychain::{available, protect, unprotect};

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    #[test]
    fn round_trip_is_bound_to_its_purpose() {
        let sealed = protect(b"key bytes", b"one").unwrap();
        assert!(!sealed.windows(9).any(|w| w == b"key bytes"));
        assert_eq!(unprotect(&sealed, b"one").unwrap(), b"key bytes");
        assert!(unprotect(&sealed, b"two").is_err());
    }
}

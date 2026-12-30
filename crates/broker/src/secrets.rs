use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use std::fmt;
use std::fs::File;
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use thiserror::Error;
use zeroize::Zeroizing;

pub const SECRETS_KEY_PATH_ENV: &str = "CI_ROUTER_SECRETS_KEY_PATH";
/// Scope for secrets shared by every repository.
pub const GLOBAL_SCOPE: &str = "*";

const KEY_BYTES: usize = 32;
const NONCE_BYTES: usize = 24;
const MAX_KEY_FILE_BYTES: usize = 256;

#[derive(Debug, Error)]
pub enum SecretError {
    #[error("failed to read secrets key file '{path}': {source}")]
    KeyIo {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("refusing secrets key file '{path}': {reason}")]
    KeyRejected { path: PathBuf, reason: &'static str },
    #[error("system random source is unavailable: {0}")]
    Random(getrandom::Error),
    #[error("failed to encrypt secret '{0}'")]
    Encrypt(String),
    #[error("secret '{0}' cannot be decrypted with the configured master key")]
    Decrypt(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedSecret {
    pub nonce: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

/// XChaCha20-Poly1305 with a random 192-bit nonce per write. The scope and name are authenticated,
/// so a stored row cannot be moved to another repository or secret name.
pub struct SecretCipher(XChaCha20Poly1305);

impl fmt::Debug for SecretCipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretCipher([redacted])")
    }
}

impl SecretCipher {
    #[must_use]
    pub fn from_key(key: &[u8; KEY_BYTES]) -> Self {
        Self(XChaCha20Poly1305::new(key.into()))
    }

    /// Loads 32 raw bytes or 64 hex characters. Returns `None` when the file does not exist.
    pub fn load(path: &Path) -> Result<Option<Self>, SecretError> {
        let io_err = |source| SecretError::KeyIo {
            path: path.to_path_buf(),
            source,
        };
        let rejected = |reason| SecretError::KeyRejected {
            path: path.to_path_buf(),
            reason,
        };

        let file = match File::open(path) {
            Ok(file) => file,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(io_err(err)),
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = file.metadata().map_err(io_err)?.permissions().mode();
            if mode & 0o077 != 0 {
                return Err(rejected("group or other access is allowed; use chmod 600"));
            }
        }

        // One byte past the limit, so an oversized file is rejected instead of cut short.
        let read_limit = MAX_KEY_FILE_BYTES + 1;
        let mut raw = Zeroizing::new(Vec::with_capacity(read_limit));
        file.take(read_limit as u64)
            .read_to_end(&mut raw)
            .map_err(io_err)?;
        if raw.len() > MAX_KEY_FILE_BYTES {
            return Err(rejected("the file is larger than 256 bytes"));
        }
        let key = parse_key(&raw)
            .ok_or_else(|| rejected("expected 32 raw bytes or 64 hexadecimal characters"))?;
        Ok(Some(Self::from_key(&key)))
    }

    pub fn encrypt(
        &self,
        scope: &str,
        name: &str,
        value: &str,
    ) -> Result<EncryptedSecret, SecretError> {
        let mut nonce = [0u8; NONCE_BYTES];
        getrandom::fill(&mut nonce).map_err(SecretError::Random)?;
        let ciphertext = self
            .0
            .encrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: value.as_bytes(),
                    aad: &associated_data(scope, name),
                },
            )
            .map_err(|_| SecretError::Encrypt(name.to_owned()))?;
        Ok(EncryptedSecret {
            nonce: nonce.to_vec(),
            ciphertext,
        })
    }

    pub fn decrypt(
        &self,
        scope: &str,
        name: &str,
        secret: &EncryptedSecret,
    ) -> Result<String, SecretError> {
        let failed = || SecretError::Decrypt(name.to_owned());
        let nonce: [u8; NONCE_BYTES] = secret.nonce.as_slice().try_into().map_err(|_| failed())?;
        let plaintext = self
            .0
            .decrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: &secret.ciphertext,
                    aad: &associated_data(scope, name),
                },
            )
            .map_err(|_| failed())?;
        String::from_utf8(plaintext).map_err(|_| failed())
    }
}

fn associated_data(scope: &str, name: &str) -> Vec<u8> {
    format!("{scope}\0{name}").into_bytes()
}

fn parse_key(raw: &[u8]) -> Option<Zeroizing<[u8; KEY_BYTES]>> {
    let mut key = Zeroizing::new([0u8; KEY_BYTES]);
    if raw.len() == KEY_BYTES {
        key.copy_from_slice(raw);
    } else {
        hex::decode_to_slice(raw.trim_ascii(), key.as_mut_slice()).ok()?;
    }
    Some(key)
}

/// Generates a fresh master key as 64 hex characters.
pub fn generate_key_hex() -> Result<String, SecretError> {
    let mut key = Zeroizing::new([0u8; KEY_BYTES]);
    getrandom::fill(key.as_mut_slice()).map_err(SecretError::Random)?;
    Ok(hex::encode(key.as_slice()))
}

/// Canonicalizes a secret scope to `*` or lowercase `owner/repo`.
pub fn normalize_scope(raw: &str) -> Result<String, String> {
    let scope = raw.trim().to_ascii_lowercase();
    if scope == GLOBAL_SCOPE {
        return Ok(scope);
    }
    let valid_part = |part: &str| {
        !matches!(part, "" | "." | "..")
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    };
    match scope.split_once('/') {
        Some((owner, repo)) if valid_part(owner) && valid_part(repo) => Ok(scope),
        _ => Err("secret scope must be 'owner/repo' or '*'".to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn write_key(path: &Path, contents: &[u8]) -> std::io::Result<()> {
        std::fs::write(path, contents)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        }
        Ok(())
    }

    #[test]
    fn roundtrip_uses_fresh_nonce_and_rejects_tampering_or_transplant() -> TestResult {
        let cipher = SecretCipher::from_key(&[7; KEY_BYTES]);
        let first = cipher.encrypt("owner/app", "TOKEN", "plaintext-canary")?;
        let second = cipher.encrypt("owner/app", "TOKEN", "plaintext-canary")?;
        assert_ne!(first.nonce, second.nonce);
        assert_ne!(first.ciphertext, second.ciphertext);
        assert!(!first.ciphertext.windows(9).any(|w| w == b"plaintext"));
        assert_eq!(
            cipher.decrypt("owner/app", "TOKEN", &first)?,
            "plaintext-canary"
        );

        for (scope, name) in [
            ("owner/other", "TOKEN"),
            ("*", "TOKEN"),
            ("owner/app", "OTHER"),
        ] {
            assert!(cipher.decrypt(scope, name, &first).is_err());
        }

        let mut tampered = first.clone();
        tampered.ciphertext[0] ^= 1;
        assert!(cipher.decrypt("owner/app", "TOKEN", &tampered).is_err());
        let mut bad_nonce = first.clone();
        bad_nonce.nonce[0] ^= 1;
        assert!(cipher.decrypt("owner/app", "TOKEN", &bad_nonce).is_err());
        bad_nonce.nonce.pop();
        assert!(cipher.decrypt("owner/app", "TOKEN", &bad_nonce).is_err());

        let other_key = SecretCipher::from_key(&[8; KEY_BYTES]);
        let Err(err) = other_key.decrypt("owner/app", "TOKEN", &first) else {
            return Err("a different key must not decrypt".into());
        };
        assert!(err.to_string().contains("'TOKEN'"));
        assert!(!format!("{err:?} {cipher:?}").contains("canary"));
        Ok(())
    }

    #[test]
    fn key_file_accepts_raw_or_hex_and_tolerates_absence() -> TestResult {
        let dir = TempDir::new()?;
        let path = dir.path().join("secrets.key");
        assert!(SecretCipher::load(&path)?.is_none());

        let sealed =
            SecretCipher::from_key(&[0xab; KEY_BYTES]).encrypt("*", "TOKEN", "same-key")?;
        for contents in [
            vec![0xab; KEY_BYTES],
            format!(" {}\r\n", "ab".repeat(KEY_BYTES)).into_bytes(),
        ] {
            write_key(&path, &contents)?;
            let loaded = SecretCipher::load(&path)?.ok_or("key file must load")?;
            assert_eq!(loaded.decrypt("*", "TOKEN", &sealed)?, "same-key");
        }

        for contents in [
            Vec::new(),
            vec![1; KEY_BYTES - 1],
            "zz".repeat(KEY_BYTES).into_bytes(),
            "ab".repeat(KEY_BYTES + 1).into_bytes(),
            // A valid key padded with whitespace up to the limit, then trailing data.
            format!("{:<MAX_KEY_FILE_BYTES$}trailing", "ab".repeat(KEY_BYTES)).into_bytes(),
        ] {
            write_key(&path, &contents)?;
            assert!(matches!(
                SecretCipher::load(&path),
                Err(SecretError::KeyRejected { .. })
            ));
        }

        let generated = generate_key_hex()?;
        assert_eq!(generated.len(), KEY_BYTES * 2);
        assert_ne!(generated, generate_key_hex()?);
        write_key(&path, generated.as_bytes())?;
        assert!(SecretCipher::load(&path)?.is_some());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn key_file_with_group_or_other_access_is_refused() -> TestResult {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new()?;
        let path = dir.path().join("secrets.key");
        std::fs::write(&path, "ab".repeat(KEY_BYTES))?;
        for (mode, accepted) in [(0o600, true), (0o400, true), (0o640, false), (0o604, false)] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))?;
            assert_eq!(SecretCipher::load(&path).is_ok(), accepted, "mode {mode:o}");
        }
        Ok(())
    }

    #[test]
    fn scopes_are_canonicalized() {
        assert_eq!(normalize_scope("*").as_deref(), Ok("*"));
        assert_eq!(
            normalize_scope(" Owner/My.Repo ").as_deref(),
            Ok("owner/my.repo")
        );
        for bad in [
            "", "owner", "owner/", "/repo", "a/b/c", "owner/..", "o/r\0", "**",
        ] {
            assert!(normalize_scope(bad).is_err(), "accepted {bad:?}");
        }
    }
}

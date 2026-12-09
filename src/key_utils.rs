//! Utilities

use crate::{
    error::{Error, ErrorKind::*},
    keyring::ed25519,
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use k256::ecdsa;
use rand_core::{OsRng, RngCore};
use std::{
    fs::{self, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::Path,
};
use zeroize::Zeroizing;

/// File permissions for secret data
pub const SECRET_FILE_PERMS: u32 = 0o600;

/// Load Base64-encoded secret data (i.e. key) from the given path
///
/// Refuses files that the group or others can access.
pub fn load_base64_secret(path: impl AsRef<Path>) -> Result<Zeroizing<Vec<u8>>, Error> {
    let path = path.as_ref();
    let mut file = fs::File::open(path)
        .map_err(|e| format_err!(IoError, "couldn't read key from {}: {}", path.display(), e))?;

    let mode = file.metadata()?.permissions().mode();
    if mode & 0o077 != 0 {
        fail!(
            AccessError,
            "key file {} is accessible by other users (mode {:o}): `chmod 600` it",
            path.display(),
            mode & 0o777
        );
    }

    let mut base64_data = Zeroizing::new(String::new());
    file.read_to_string(&mut base64_data)
        .map_err(|e| format_err!(IoError, "couldn't read key from {}: {}", path.display(), e))?;

    // TODO(tarcieri): constant-time string trimming
    let data =
        Zeroizing::new(BASE64.decode(base64_data.trim_end()).map_err(|e| {
            format_err!(IoError, "can't decode key from `{}`: {}", path.display(), e)
        })?);

    Ok(data)
}

/// Load a Base64-encoded Ed25519 secret key
pub fn load_identity_key(path: impl AsRef<Path>) -> Result<ed25519_dalek::SigningKey, Error> {
    let key_bytes = load_base64_secret(path)?;

    let signing_key = ed25519::SigningKey::try_from(key_bytes.as_slice())
        .map_err(|e| format_err!(InvalidKey, "invalid Ed25519 key: {}", e))?;

    let seed = signing_key.as_bytes().ok_or_else(|| {
        format_err!(
            InvalidKey,
            "Ed25519 identity key must be provided as a 32-byte seed"
        )
    })?;

    Ok(ed25519_dalek::SigningKey::from_bytes(seed))
}

/// Load a Base64-encoded Ed25519 secret key
pub fn load_signing_key(path: impl AsRef<Path>) -> Result<ed25519::SigningKey, Error> {
    let key_bytes = load_base64_secret(path)?;

    ed25519::SigningKey::try_from(key_bytes.as_slice())
}

/// Load a Base64-encoded Secp256k1 secret key
pub fn load_base64_secp256k1_key(
    path: impl AsRef<Path>,
) -> Result<(ecdsa::SigningKey, ecdsa::VerifyingKey), Error> {
    let key_bytes = load_base64_secret(path)?;

    let signing = ecdsa::SigningKey::try_from(key_bytes.as_slice())
        .map_err(|e| format_err!(InvalidKey, "invalid ECDSA key: {}", e))?;

    let verifying = ecdsa::VerifyingKey::from(&signing);

    Ok((signing, verifying))
}

/// Store Base64-encoded secret data in a new file at the given path.
///
/// Never replaces an existing file (a key in use could be lost) and never follows a symlink.
pub fn write_base64_secret(path: impl AsRef<Path>, data: &[u8]) -> Result<(), Error> {
    let base64_data = Zeroizing::new(BASE64.encode(data));

    OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(SECRET_FILE_PERMS)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(path.as_ref())
        .and_then(|mut file| file.write_all(base64_data.as_bytes()))
        .map_err(|e| {
            format_err!(
                IoError,
                "couldn't write `{}`: {}",
                path.as_ref().display(),
                e
            )
            .into()
        })
}

/// Generate a Secret Connection key at the given path
pub fn generate_key(path: impl AsRef<Path>) -> Result<(), Error> {
    let mut secret_key = Zeroizing::new([0u8; ed25519::SigningKey::BYTE_SIZE]);
    OsRng.fill_bytes(&mut *secret_key);
    write_base64_secret(path, &*secret_key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secrets_are_never_overwritten_and_must_be_private() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key");

        write_base64_secret(&path, b"first").unwrap();
        assert!(write_base64_secret(&path, b"second").is_err());
        assert_eq!(load_base64_secret(&path).unwrap().as_slice(), b"first");

        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
        let err = load_base64_secret(&path).err().unwrap();
        assert!(err.to_string().contains("chmod 600"), "{err}");
    }

    #[test]
    fn secrets_are_not_written_through_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        assert!(write_base64_secret(&link, b"key").is_err());
        assert!(!target.exists());
    }
}

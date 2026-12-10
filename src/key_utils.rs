//! Utilities

use crate::error::{Error, ErrorKind::*};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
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

/// Load the Ed25519 identity key of the Secret Connection: a base64 32-byte seed, or the
/// 64-byte `seed || public key` layout of `priv_validator_key.json`
pub fn load_identity_key(path: impl AsRef<Path>) -> Result<ed25519_dalek::SigningKey, Error> {
    let key_bytes = load_base64_secret(path)?;

    let seed: &[u8; 32] = key_bytes
        .get(..32)
        .and_then(|seed| seed.try_into().ok())
        .ok_or_else(|| format_err!(InvalidKey, "Ed25519 identity key must be a 32-byte seed"))?;
    let key = ed25519_dalek::SigningKey::from_bytes(seed);

    match key_bytes.len() {
        32 => Ok(key),
        64 if key.verifying_key().as_bytes() == &key_bytes[32..] => Ok(key),
        len => fail!(
            InvalidKey,
            "Ed25519 identity key must be a 32-byte seed or `seed || public key`, got {} bytes",
            len
        ),
    }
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
    let mut secret_key = Zeroizing::new([0u8; ed25519_dalek::SECRET_KEY_LENGTH]);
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
    fn identity_keys_are_seeds_or_seed_and_public_key() {
        let dir = tempfile::tempdir().unwrap();
        let seed = [9u8; 32];
        let expected = ed25519_dalek::SigningKey::from_bytes(&seed);

        let path = dir.path().join("seed");
        write_base64_secret(&path, &seed).unwrap();
        assert_eq!(load_identity_key(&path).unwrap().to_bytes(), seed);

        let mut keypair = seed.to_vec();
        keypair.extend_from_slice(expected.verifying_key().as_bytes());
        let path = dir.path().join("keypair");
        write_base64_secret(&path, &keypair).unwrap();
        assert_eq!(load_identity_key(&path).unwrap().to_bytes(), seed);

        keypair[40] ^= 1;
        let path = dir.path().join("bad");
        write_base64_secret(&path, &keypair).unwrap();
        assert!(load_identity_key(&path).is_err());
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

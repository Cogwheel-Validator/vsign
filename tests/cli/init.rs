//! Integration tests for the `init` subcommand

use crate::cli;
use std::{ffi::OsStr, fs};
use vsign::{commands::init::networks::Network, config::KmsConfig};

#[test]
fn test_command() {
    let parent_dir = tempfile::tempdir().unwrap();

    let output_dir = parent_dir.path().join("vsignd");
    assert!(!output_dir.exists());

    // Network names to test with
    let networks = Network::all()
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>();

    let result = cli::run([
        OsStr::new("init"),
        OsStr::new("-n"),
        OsStr::new(&networks.join(",")),
        output_dir.as_os_str(),
    ]);

    assert!(result.status.success());

    // Ensure generated configuration file parses
    let kms_config_path = output_dir.join("vsign.toml");
    let kms_config = KmsConfig::parse_toml(&fs::read_to_string(kms_config_path).unwrap()).unwrap();

    // Ensure all expected chain IDs are present
    assert_eq!(
        &kms_config
            .chain
            .iter()
            .map(|c| c.id.as_str().split('-').next().unwrap().to_owned())
            .collect::<Vec<_>>(),
        &networks
    )
}

#[test]
fn init_keeps_an_existing_config_unless_forced() {
    let parent_dir = tempfile::tempdir().unwrap();
    let output_dir = parent_dir.path().join("vsignd");
    let config_path = output_dir.join("vsign.toml");
    let key_path = output_dir.join("secrets").join("kms-identity.key");

    assert!(
        cli::run([OsStr::new("init"), output_dir.as_os_str()])
            .status
            .success()
    );
    let key = fs::read(&key_path).unwrap();

    fs::write(&config_path, "# edited by the operator\n").unwrap();
    let refused = cli::run([OsStr::new("init"), output_dir.as_os_str()]);
    assert!(!refused.status.success());
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("--force"),
        "{}",
        String::from_utf8_lossy(&refused.stderr)
    );
    assert_eq!(
        fs::read_to_string(&config_path).unwrap(),
        "# edited by the operator\n"
    );

    let forced = cli::run([
        OsStr::new("init"),
        OsStr::new("--force"),
        output_dir.as_os_str(),
    ]);
    assert!(forced.status.success());
    KmsConfig::parse_toml(&fs::read_to_string(&config_path).unwrap()).unwrap();
    assert_eq!(
        fs::read(&key_path).unwrap(),
        key,
        "the identity key must be kept"
    );
}

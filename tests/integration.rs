//! KMS integration test

use chrono::{DateTime, Utc};
use cometbft_p2p::{self as p2p, IdentitySecret, PublicKey, ReadMsg, SecretConnection, WriteMsg};
use rand::Rng;
use signature::Verifier;
use std::{
    io::{Cursor, Write},
    net::{TcpListener, TcpStream},
    os::unix::net::{UnixListener, UnixStream},
    process::{Child, Command},
};
use tempfile::{NamedTempFile, TempDir};
use vsign::{
    config::provider::KeyType,
    connection::Connection,
    connection::unix::UnixConnection,
    keyring::ed25519,
    privval::{ConsensusMsg, ConsensusMsgType},
    proto,
};

/// Integration tests for the KMS command-line interface
mod cli;

/// Path to the KMS executable
const KMS_EXE_PATH: &str = "target/debug/vsignd";

/// Path to the example validator signing key
const SIGNING_ED25519_KEY_PATH: &str = "tests/support/signing_ed25519.key";
const SIGNING_SECP256K1_KEY_PATH: &str = "tests/support/signing_secp256k1.key";
const SECRET_CONNECTION_KEY_PATH: &str = "tests/support/secret_connection.key";

/// A private copy (mode 0600) of a key in `tests/support`: vsign refuses key files that other
/// users can read, and git does not keep file modes.
fn private_key_copy(path: &str) -> String {
    use std::{os::unix::fs::PermissionsExt, sync::OnceLock};
    static DIR: OnceLock<TempDir> = OnceLock::new();

    let dir = DIR.get_or_init(|| TempDir::new().unwrap());
    let copy = dir
        .path()
        .join(std::path::Path::new(path).file_name().unwrap());
    if !copy.exists() {
        let tmp = copy.with_extension("tmp");
        std::fs::copy(path, &tmp).unwrap();
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::rename(&tmp, &copy).unwrap();
    }
    copy.display().to_string()
}

/// Start the signing history of the test chain
fn create_state_file(path: &std::path::Path) {
    drop(vsign::chain::State::create(path, &"test_chain_id".parse().unwrap(), 0).unwrap());
}

enum KmsSocket {
    /// TCP socket type
    Tcp(TcpStream),

    /// UNIX socket type
    Unix(UnixStream),
}

#[allow(clippy::large_enum_variant)] // one per test, size is irrelevant
enum KmsConnection {
    /// Secret connection type
    Tcp(SecretConnection<TcpStream>),

    /// UNIX connection type
    Unix(UnixConnection<UnixStream>),
}

impl Connection for KmsConnection {}

impl ReadMsg<proto::privval::Message> for KmsConnection {
    fn read_msg(&mut self) -> p2p::Result<proto::privval::Message> {
        match self {
            KmsConnection::Tcp(conn) => conn.read_msg(),
            KmsConnection::Unix(conn) => conn.read_msg(),
        }
    }
}

impl WriteMsg<proto::privval::Message> for KmsConnection {
    fn write_msg(&mut self, msg: &proto::privval::Message) -> p2p::Result<()> {
        match self {
            KmsConnection::Tcp(conn) => conn.write_msg(msg),
            KmsConnection::Unix(conn) => conn.write_msg(msg),
        }
    }
}

/// Receives incoming KMS connection then sends commands
struct KmsProcess {
    /// KMS child process
    process: Child,

    /// A socket to KMS process
    socket: KmsSocket,

    /// Directory holding this process's own state file (and its lock), removed on drop
    _state_dir: TempDir,
}

impl KmsProcess {
    /// Spawn the KMS process and wait for an incoming TCP connection
    pub fn create_tcp(key_type: &KeyType) -> Self {
        // Generate a random port and a config file
        let port: u16 = rand::thread_rng().gen_range(60000..=65535);
        let state_dir = TempDir::new().unwrap();
        let config = KmsProcess::create_tcp_config(port, key_type, &state_dir);

        // Listen on a random port
        let listener = TcpListener::bind(format!("{}:{}", "127.0.0.1", port)).unwrap();

        let args = &["start", "-c", config.path().to_str().unwrap()];
        let process = Command::new(KMS_EXE_PATH).args(args).spawn().unwrap();

        let (socket, _) = listener.accept().unwrap();
        Self {
            process,
            socket: KmsSocket::Tcp(socket),
            _state_dir: state_dir,
        }
    }

    /// Spawn the KMS process and connect to the Unix listener
    pub fn create_unix(key_type: &KeyType) -> Self {
        // Create a random socket path and a config file
        let mut rng = rand::thread_rng();
        let letter: char = rng.gen_range(b'a'..=b'z') as char;
        let number: u32 = rng.gen_range(0..=999999);
        let socket_path = format!("/tmp/tmkms-{letter}{number:06}.sock");
        let state_dir = TempDir::new().unwrap();
        let config = KmsProcess::create_unix_config(&socket_path, key_type, &state_dir);

        // Start listening for connections via the Unix socket
        let listener = UnixListener::bind(socket_path).unwrap();

        // Fire up the KMS process and allow it to connect to our Unix socket
        let args = &["start", "-c", config.path().to_str().unwrap()];
        let process = Command::new(KMS_EXE_PATH).args(args).spawn().unwrap();

        let (socket, _) = listener.accept().unwrap();
        Self {
            process,
            socket: KmsSocket::Unix(socket),
            _state_dir: state_dir,
        }
    }

    /// Create a config file for a TCP KMS and return its path
    fn create_tcp_config(port: u16, key_type: &KeyType, state_dir: &TempDir) -> NamedTempFile {
        let mut config_file = NamedTempFile::new().unwrap();
        let state_file = state_dir.path().join("priv_validator_state.json");
        create_state_file(&state_file);
        let pub_key = test_ed25519_signing_keypair().verifying_key();
        let peer_id = PublicKey::from(pub_key).peer_id();

        writeln!(
            config_file,
            r#"
            [[chain]]
            id = "test_chain_id"
            key_format = {{ type = "bech32", account_key_prefix = "cosmospub", consensus_key_prefix = "cosmosvalconspub" }}
            state_file = "{}"

            [[validator]]
            addr = "tcp://{}@127.0.0.1:{}"
            chain_id = "test_chain_id"
            max_height = "500000"
            reconnect = false
            secret_key = "{}"

            [[providers.softsign]]
            chain_ids = ["test_chain_id"]
            key_format = "base64"
            path = "{}"
            key_type = "{}"
        "#,
            state_file.display(), peer_id, port, private_key_copy(SECRET_CONNECTION_KEY_PATH),
            signing_key_path(key_type), key_type
        ).unwrap();

        config_file
    }

    /// Create a config file for a UNIX KMS and return its path
    fn create_unix_config(
        socket_path: &str,
        key_type: &KeyType,
        state_dir: &TempDir,
    ) -> NamedTempFile {
        let mut config_file = NamedTempFile::new().unwrap();
        let key_path = signing_key_path(key_type);
        let state_file = state_dir.path().join("priv_validator_state.json");
        create_state_file(&state_file);
        let state_file = state_file.display();
        writeln!(
            config_file,
            r#"
            [[chain]]
            id = "test_chain_id"
            key_format = {{ type = "bech32", account_key_prefix = "cosmospub", consensus_key_prefix = "cosmosvalconspub" }}
            state_file = "{state_file}"

            [[validator]]
            addr = "unix://{socket_path}"
            chain_id = "test_chain_id"
            max_height = "500000"

            [[providers.softsign]]
            chain_ids = ["test_chain_id"]
            key_format = "base64"
            path = "{key_path}"
            key_type = "{key_type}"
        "#
        )
            .unwrap();

        config_file
    }

    /// Get a connection from the socket
    pub fn create_connection(&self) -> KmsConnection {
        match self.socket {
            KmsSocket::Tcp(ref sock) => {
                // we use the same key for both sides:
                let identity_key = IdentitySecret::from(test_ed25519_identity_keypair());

                // Here we reply to the kms with a "remote" ephemeral key, auth signature etc:
                let socket_cp = sock.try_clone().unwrap();

                KmsConnection::Tcp(SecretConnection::new(socket_cp, &identity_key).unwrap())
            }

            KmsSocket::Unix(ref sock) => {
                let socket_cp = sock.try_clone().unwrap();

                KmsConnection::Unix(UnixConnection::new(socket_cp))
            }
        }
    }
}

/// A struct to hold protocol integration tests contexts
struct ProtocolTester {
    tcp_device: KmsProcess,
    tcp_connection: KmsConnection,
    unix_device: KmsProcess,
    unix_connection: KmsConnection,
}

impl ProtocolTester {
    pub fn apply<F>(key_type: &KeyType, functor: F)
    where
        F: FnOnce(ProtocolTester),
    {
        let tcp_device = KmsProcess::create_tcp(key_type);
        let tcp_connection = tcp_device.create_connection();
        let unix_device = KmsProcess::create_unix(key_type);
        let unix_connection = unix_device.create_connection();

        functor(Self {
            tcp_device,
            tcp_connection,
            unix_device,
            unix_connection,
        });
    }
}

impl Drop for ProtocolTester {
    fn drop(&mut self) {
        self.tcp_device.process.kill().unwrap();
        self.unix_device.process.kill().unwrap();
    }
}

impl Connection for ProtocolTester {}

impl ReadMsg<proto::privval::Message> for ProtocolTester {
    fn read_msg(&mut self) -> p2p::Result<proto::privval::Message> {
        let tcp_msg = self.tcp_connection.read_msg()?;
        let unix_msg = self.unix_connection.read_msg()?;
        assert_eq!(tcp_msg, unix_msg);
        Ok(tcp_msg)
    }
}

impl WriteMsg<proto::privval::Message> for ProtocolTester {
    fn write_msg(&mut self, msg: &proto::privval::Message) -> p2p::Result<()> {
        self.tcp_connection.write_msg(msg)?;
        self.unix_connection.write_msg(msg)?;
        Ok(())
    }
}

/// Get the Ed25519 signing keypair used by the tests
fn test_ed25519_signing_keypair() -> ed25519::SigningKey {
    vsign::key_utils::load_signing_key(signing_key_path(&KeyType::Consensus)).unwrap()
}

/// Get the Ed25519 identity keypair used by the tests
fn test_ed25519_identity_keypair() -> ed25519_dalek::SigningKey {
    vsign::key_utils::load_identity_key(signing_key_path(&KeyType::Consensus)).unwrap()
}

/// Get the Secp256k1 signing keypair used by the tests
fn test_secp256k1_keypair() -> (k256::ecdsa::SigningKey, k256::ecdsa::VerifyingKey) {
    vsign::key_utils::load_base64_secp256k1_key(signing_key_path(&KeyType::Account)).unwrap()
}

fn signing_key_path(key_type: &KeyType) -> String {
    private_key_copy(match key_type {
        KeyType::Account => SIGNING_SECP256K1_KEY_PATH,
        KeyType::Consensus => SIGNING_ED25519_KEY_PATH,
    })
}

/// Extract the actual length of an amino message
pub fn extract_actual_len(buf: &[u8]) -> Result<u64, prost::DecodeError> {
    let mut buff = Cursor::new(buf);
    let actual_len = prost::encoding::decode_varint(&mut buff)?;
    if actual_len == 0 {
        return Ok(1);
    }
    Ok(actual_len + (prost::encoding::encoded_len_varint(actual_len) as u64))
}

#[test]
fn test_handle_and_sign_proposal_account() {
    handle_and_sign_proposal(KeyType::Account)
}

#[test]
fn test_handle_and_sign_proposal_consensus() {
    handle_and_sign_proposal(KeyType::Consensus)
}

fn handle_and_sign_proposal(key_type: KeyType) {
    let chain_id = "test_chain_id";

    let dt = "2018-02-11T07:09:22.765Z".parse::<DateTime<Utc>>().unwrap();
    let t = proto::google::protobuf::Timestamp {
        seconds: dt.timestamp(),
        nanos: dt.timestamp_subsec_nanos() as i32,
    };

    ProtocolTester::apply(&key_type, |mut pt| {
        let proposal = proto::types::v1beta1::Proposal {
            r#type: ConsensusMsgType::Proposal.into(),
            height: 12345,
            round: 1,
            timestamp: Some(t),
            pol_round: -1,
            block_id: Some(proto::types::v1beta1::BlockId {
                hash: vec![0xab; 32],
                part_set_header: Some(proto::types::v1beta1::PartSetHeader {
                    total: 1,
                    hash: vec![0xcd; 32],
                }),
            }),
            signature: vec![],
        };

        let signable_msg = ConsensusMsg::try_from(proposal.clone()).unwrap();

        let request = proto::privval::v1beta1::SignProposalRequest {
            proposal: Some(proposal),
            chain_id: chain_id.into(),
        };

        send_request(
            proto::privval::message::Sum::SignProposalRequest(request),
            &mut pt,
        );

        let response = match read_response(&mut pt) {
            proto::privval::message::Sum::SignedProposalResponse(resp) => resp,
            other => panic!("unexpected message type in response: {other:?}"),
        };

        let signable_bytes = signable_msg
            .canonical_bytes(chain_id.parse().unwrap())
            .unwrap();

        let prop = response
            .proposal
            .expect("proposal should be embedded but none was found");

        let r = match key_type {
            KeyType::Account => {
                let signature =
                    k256::ecdsa::Signature::try_from(prop.signature.as_slice()).unwrap();
                test_secp256k1_keypair()
                    .1
                    .verify(&signable_bytes, &signature)
            }
            KeyType::Consensus => {
                let signature = ed25519::Signature::try_from(prop.signature.as_slice()).unwrap();
                test_ed25519_signing_keypair()
                    .verifying_key()
                    .verify(&signable_bytes, &signature)
            }
        };
        assert!(r.is_ok());
    });
}

#[test]
fn test_handle_and_sign_vote_account() {
    handle_and_sign_vote(KeyType::Account)
}

#[test]
fn test_handle_and_sign_vote_consensus() {
    handle_and_sign_vote(KeyType::Consensus)
}

fn handle_and_sign_vote(key_type: KeyType) {
    let chain_id = "test_chain_id";

    let dt = "2018-02-11T07:09:22.765Z".parse::<DateTime<Utc>>().unwrap();
    let t = proto::google::protobuf::Timestamp {
        seconds: dt.timestamp(),
        nanos: dt.timestamp_subsec_nanos() as i32,
    };

    ProtocolTester::apply(&key_type, |mut pt| {
        let vote_msg = proto::types::v1beta1::Vote {
            r#type: 0x01,
            height: 12345,
            round: 2,
            timestamp: Some(t),
            block_id: Some(proto::types::v1beta1::BlockId {
                hash: b"some hash00000000000000000000000".to_vec(),
                part_set_header: Some(proto::types::v1beta1::PartSetHeader {
                    total: 1000000,
                    hash: b"parts_hash0000000000000000000000".to_vec(),
                }),
            }),
            validator_address: vec![
                0xa3, 0xb2, 0xcc, 0xdd, 0x71, 0x86, 0xf1, 0x68, 0x5f, 0x21, 0xf2, 0x48, 0x2a, 0xf4,
                0xfb, 0x34, 0x46, 0xa8, 0x4b, 0x35,
            ],
            validator_index: 56789,
            signature: vec![],
            // extension: vec![],
            // extension_signature: vec![],
        };

        let signable_msg = ConsensusMsg::try_from(vote_msg.clone()).unwrap();

        let vote = proto::privval::v1beta1::SignVoteRequest {
            vote: Some(vote_msg),
            chain_id: chain_id.into(),
            // skip_extension_signing: false,
        };

        send_request(proto::privval::message::Sum::SignVoteRequest(vote), &mut pt);

        let request = match read_response(&mut pt) {
            proto::privval::message::Sum::SignedVoteResponse(resp) => resp,
            other => panic!("unexpected message type in response: {other:?}"),
        };

        let signable_bytes = signable_msg
            .canonical_bytes(chain_id.parse().unwrap())
            .unwrap();

        let vote_msg: proto::types::v1beta1::Vote = request
            .vote
            .expect("vote should be embedded int the response but none was found");

        let sig: Vec<u8> = vote_msg.signature;
        assert_ne!(sig.len(), 0);

        let r = match key_type {
            KeyType::Account => {
                let signature = k256::ecdsa::Signature::try_from(sig.as_slice()).unwrap();
                test_secp256k1_keypair()
                    .1
                    .verify(&signable_bytes, &signature)
            }
            KeyType::Consensus => {
                let signature = ed25519::Signature::try_from(sig.as_slice()).unwrap();
                test_ed25519_signing_keypair()
                    .verifying_key()
                    .verify(&signable_bytes, &signature)
            }
        };
        assert!(r.is_ok());
    });
}

#[test]
#[should_panic]
fn test_exceed_max_height_account() {
    exceed_max_height(KeyType::Account)
}

#[test]
#[should_panic]
fn test_exceed_max_height_consensus() {
    exceed_max_height(KeyType::Consensus)
}

fn exceed_max_height(key_type: KeyType) {
    let chain_id = "test_chain_id";

    let dt = "2018-02-11T07:09:22.765Z".parse::<DateTime<Utc>>().unwrap();
    let t = proto::google::protobuf::Timestamp {
        seconds: dt.timestamp(),
        nanos: dt.timestamp_subsec_nanos() as i32,
    };

    ProtocolTester::apply(&key_type, |mut pt| {
        let vote_msg = proto::types::v1beta1::Vote {
            r#type: 0x01,
            height: 500001,
            round: 2,
            timestamp: Some(t),
            block_id: Some(proto::types::v1beta1::BlockId {
                hash: b"some hash00000000000000000000000".to_vec(),
                part_set_header: Some(proto::types::v1beta1::PartSetHeader {
                    total: 1000000,
                    hash: b"parts_hash0000000000000000000000".to_vec(),
                }),
            }),
            validator_address: vec![
                0xa3, 0xb2, 0xcc, 0xdd, 0x71, 0x86, 0xf1, 0x68, 0x5f, 0x21, 0xf2, 0x48, 0x2a, 0xf4,
                0xfb, 0x34, 0x46, 0xa8, 0x4b, 0x35,
            ],
            validator_index: 56789,
            signature: vec![],
            // extension: vec![],
            // extension_signature: vec![],
        };

        let signable_msg = ConsensusMsg::try_from(vote_msg.clone()).unwrap();

        let vote = proto::privval::v1beta1::SignVoteRequest {
            vote: Some(vote_msg),
            chain_id: chain_id.into(),
            // skip_extension_signing: false,
        };

        send_request(proto::privval::message::Sum::SignVoteRequest(vote), &mut pt);

        let response = match read_response(&mut pt) {
            proto::privval::message::Sum::SignedVoteResponse(resp) => resp,
            other => panic!("unexpected message type in response: {other:?}"),
        };

        let signable_bytes = signable_msg
            .canonical_bytes(chain_id.parse().unwrap())
            .unwrap();

        let vote_msg = response
            .vote
            .expect("vote should be embedded int the response but none was found");

        let sig: Vec<u8> = vote_msg.signature;
        assert_ne!(sig.len(), 0);

        let r = match key_type {
            KeyType::Account => {
                let signature = k256::ecdsa::Signature::try_from(sig.as_slice()).unwrap();
                test_secp256k1_keypair()
                    .1
                    .verify(&signable_bytes, &signature)
            }
            KeyType::Consensus => {
                let signature = ed25519::Signature::try_from(sig.as_slice()).unwrap();
                test_ed25519_signing_keypair()
                    .verifying_key()
                    .verify(&signable_bytes, &signature)
            }
        };
        assert!(r.is_ok());
    });
}

#[test]
fn test_handle_and_sign_get_publickey_account() {
    handle_and_sign_get_publickey(KeyType::Account)
}

#[test]
fn test_handle_and_sign_get_publickey_consensus() {
    handle_and_sign_get_publickey(KeyType::Consensus)
}

fn handle_and_sign_get_publickey(key_type: KeyType) {
    let chain_id = "test_chain_id";

    ProtocolTester::apply(&key_type, |mut pt| {
        let request = proto::privval::v1beta1::PubKeyRequest {
            chain_id: chain_id.into(),
        };

        send_request(
            proto::privval::message::Sum::PubKeyRequest(request),
            &mut pt,
        );

        let response = match read_response(&mut pt) {
            proto::privval::message::Sum::PubKeyResponse(resp) => resp,
            other => panic!("unexpected message type in response: {other:?}"),
        };

        let pub_key = response
            .pub_key
            .and_then(|pk| pk.sum)
            .expect("missing public key");

        let pk_bytes = match pub_key {
            proto::crypto::v1::public_key::Sum::Ed25519(bytes) => bytes,
            proto::crypto::v1::public_key::Sum::Secp256k1(bytes) => bytes,
            other => panic!("unexpected public key type in response: {other:?}"),
        };

        assert_ne!(pk_bytes.len(), 0);
    });
}

#[test]
fn test_handle_and_sign_ping_pong() {
    let key_type = KeyType::Consensus;

    ProtocolTester::apply(&key_type, |mut pt| {
        let request = proto::privval::v1beta1::PingRequest {};
        send_request(proto::privval::message::Sum::PingRequest(request), &mut pt);
        read_response(&mut pt);
    });
}

/// Encode request as a Protobuf message
fn send_request(request: proto::privval::message::Sum, pt: &mut ProtocolTester) {
    let request = proto::privval::Message { sum: Some(request) };
    pt.write_msg(&request).unwrap();
}

/// Read the response as a Protobuf message
fn read_response(pt: &mut ProtocolTester) -> proto::privval::message::Sum {
    pt.read_msg().unwrap().sum.expect("no sum field in message")
}

/// The whole path against a real server: `vsignd` binary, `signer adopt`, a validator connection
/// and the signer plugin. Needs the plugin mounted at `signer/`, a key `VSIGN_SIGNER_KEY` for
/// chain `VSIGN_SIGNER_CHAIN` and a freshly initialised state with a floor of at most 5.
///
/// `plugin/scripts/integration.sh` runs this when called with `VSIGN_RUST_CLIENT=1`.
#[test]
#[ignore]
fn live_signer_plugin_through_vsignd() {
    let env = |name: &str| std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"));
    let (addr, token_file) = (env("VSIGN_SIGNER_ADDR"), env("VSIGN_SIGNER_TOKEN_FILE"));
    let (key_name, chain_id) = (env("VSIGN_SIGNER_KEY"), env("VSIGN_SIGNER_CHAIN"));

    let dir = TempDir::new().unwrap();
    let socket_path = dir.path().join("validator.sock");
    let state_file = dir.path().join("priv_validator_state.json");
    let config_path = dir.path().join("vsign.toml");
    std::fs::write(
        &config_path,
        format!(
            r#"
            [[chain]]
            id = "{chain_id}"
            key_format = {{ type = "bech32", account_key_prefix = "cosmospub", consensus_key_prefix = "cosmosvalconspub" }}
            state_file = "{}"

            [[validator]]
            addr = "unix://{}"
            chain_id = "{chain_id}"

            [[providers.openbao]]
            addr = "{addr}"
            timeout_ms = 5000
            auth = {{ method = "token", token_file = "{token_file}" }}
            signing_keys = [{{ chain_id = "{chain_id}", key_name = "{key_name}" }}]
        "#,
            state_file.display(),
            socket_path.display(),
        ),
    )
    .unwrap();
    let config = config_path.to_str().unwrap();

    // Without a state file vsignd does not start at all
    let missing = Command::new(KMS_EXE_PATH)
        .args(["start", "-c", config])
        .output()
        .unwrap();
    assert!(!missing.status.success());
    let stderr = String::from_utf8_lossy(&missing.stderr);
    assert!(stderr.contains("vsignd state init"), "{stderr}");

    let created = Command::new(KMS_EXE_PATH)
        .args([
            "state",
            "init",
            "-c",
            config,
            "--chain-id",
            &chain_id,
            "--height",
            "1",
        ])
        .output()
        .unwrap();
    assert!(
        created.status.success(),
        "{}",
        String::from_utf8_lossy(&created.stderr)
    );

    // Nothing is recorded locally yet: a plain start has to refuse
    let refused = Command::new(KMS_EXE_PATH)
        .args(["start", "-c", config])
        .output()
        .unwrap();
    assert!(!refused.status.success());
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(stderr.contains("vsign signer adopt"), "{stderr}");

    let adopted = Command::new(KMS_EXE_PATH)
        .args(["signer", "adopt", "-c", config])
        .output()
        .unwrap();
    assert!(
        adopted.status.success(),
        "{}",
        String::from_utf8_lossy(&adopted.stderr)
    );
    assert!(
        std::fs::read_to_string(&state_file)
            .unwrap()
            .contains(r#""signer""#)
    );

    let listener = UnixListener::bind(&socket_path).unwrap();
    let mut process = Command::new(KMS_EXE_PATH)
        .args(["start", "-c", config])
        .spawn()
        .unwrap();
    let (socket, _) = listener.accept().unwrap();
    let mut conn = UnixConnection::new(socket);

    let mut call = |request: proto::privval::message::Sum| -> proto::privval::message::Sum {
        conn.write_msg(&proto::privval::Message { sum: Some(request) })
            .unwrap();
        ReadMsg::<proto::privval::Message>::read_msg(&mut conn)
            .unwrap()
            .sum
            .unwrap()
    };

    let public_key = match call(proto::privval::message::Sum::PubKeyRequest(
        proto::privval::v1beta1::PubKeyRequest {
            chain_id: chain_id.clone(),
        },
    )) {
        proto::privval::message::Sum::PubKeyResponse(resp) => match resp.pub_key.unwrap().sum {
            Some(proto::crypto::v1::public_key::Sum::Ed25519(bytes)) => {
                ed25519_dalek::VerifyingKey::try_from(bytes.as_slice()).unwrap()
            }
            other => panic!("unexpected public key: {other:?}"),
        },
        other => panic!("unexpected response: {other:?}"),
    };

    let vote = |hash: u8, seconds: i64| proto::types::v1beta1::Vote {
        r#type: 0x01,
        height: 5,
        round: 0,
        timestamp: Some(proto::google::protobuf::Timestamp { seconds, nanos: 0 }),
        block_id: Some(proto::types::v1beta1::BlockId {
            hash: vec![hash; 32],
            part_set_header: Some(proto::types::v1beta1::PartSetHeader {
                total: 1,
                hash: vec![0xcd; 32],
            }),
        }),
        validator_address: vec![1; 20],
        validator_index: 0,
        signature: vec![],
    };
    let mut sign_vote = |vote: proto::types::v1beta1::Vote| match call(
        proto::privval::message::Sum::SignVoteRequest(proto::privval::v1beta1::SignVoteRequest {
            vote: Some(vote),
            chain_id: chain_id.clone(),
        }),
    ) {
        proto::privval::message::Sum::SignedVoteResponse(resp) => resp,
        other => panic!("unexpected response: {other:?}"),
    };
    let verify = |vote: &proto::types::v1beta1::Vote| {
        let mut unsigned = vote.clone();
        unsigned.signature = vec![];
        let bytes = ConsensusMsg::try_from(unsigned)
            .unwrap()
            .canonical_bytes(chain_id.parse().unwrap())
            .unwrap();
        let signature = ed25519::Signature::try_from(vote.signature.as_slice()).unwrap();
        public_key.verify(&bytes, &signature).unwrap();
    };

    // A vote is signed by the plugin's key, and the plugin's state lands in the state file
    let first = sign_vote(vote(0xab, 1_800_000_000)).vote.unwrap();
    verify(&first);
    let state: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&state_file).unwrap()).unwrap();
    assert_eq!(state["signer"]["seq"], 1);
    assert_eq!(state["height"], "5");

    // Asked again with a later timestamp, the validator gets the first vote back: same
    // signature, and the timestamp that signature is for
    let again = sign_vote(vote(0xab, 1_800_000_009)).vote.unwrap();
    assert_eq!(again.signature, first.signature);
    assert_eq!(again.timestamp, first.timestamp);
    verify(&again);

    // A vote for another block at the same height/round/step is answered with an error
    let conflict = sign_vote(vote(0xee, 1_800_000_000));
    assert!(conflict.error.is_some(), "{conflict:?}");

    // ... and the session survives it: the next vote on the same connection is signed
    let mut next = vote(0xab, 1_800_000_010);
    next.r#type = 0x02;
    let precommit = sign_vote(next).vote.unwrap();
    verify(&precommit);

    process.kill().unwrap();
    process.wait().unwrap();
}

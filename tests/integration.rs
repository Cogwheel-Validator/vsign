//! KMS integration tests: the vsignd binary against a validator connection (TCP with a Secret
//! Connection, and a Unix socket), signing through a mock of the OpenBao signer plugin.

use chrono::{DateTime, Utc};
use cometbft_p2p::{self as p2p, IdentitySecret, PublicKey, ReadMsg, SecretConnection, WriteMsg};
use rand::Rng;
use signature::Verifier;
use std::{
    io::{Cursor, Write},
    net::{TcpListener, TcpStream},
    os::unix::{
        fs::PermissionsExt,
        net::{UnixListener, UnixStream},
    },
    process::{Child, Command},
};
use tempfile::{NamedTempFile, TempDir};
use vsign::{
    chain::state::SignerMark,
    connection::Connection,
    connection::unix::UnixConnection,
    keyring::signer::raw_bytes_sign_bytes,
    privval::{ConsensusMsg, ConsensusMsgType},
    proto,
};

/// Integration tests for the KMS command-line interface
mod cli;

/// Stand-in for OpenBao with the signer plugin
#[path = "support/mock_bao.rs"]
mod mock_bao;

/// Path to the KMS executable
const KMS_EXE_PATH: &str = "target/debug/vsignd";

/// The validator's consensus key, held by the mock plugin
const SIGNING_ED25519_KEY_PATH: &str = "tests/support/signing_ed25519.key";
const SECRET_CONNECTION_KEY_PATH: &str = "tests/support/secret_connection.key";

const CHAIN_ID: &str = "test_chain_id";

/// A private copy (mode 0600) of a key in `tests/support`: vsign refuses key files that other
/// users can read, and git does not keep file modes.
fn private_key_copy(path: &str) -> String {
    use std::{
        os::unix::fs::PermissionsExt,
        sync::{Mutex, OnceLock},
    };
    static DIR: OnceLock<TempDir> = OnceLock::new();
    // Tests run in parallel, and `fs::copy` carries the source's 0644 over: two tests copying
    // through the same temporary path could rename a copy that is not yet private into place
    static COPYING: Mutex<()> = Mutex::new(());

    let _copying = COPYING.lock().unwrap_or_else(|e| e.into_inner());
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

/// A vsignd process with its own mock plugin and state, connected to the test
struct KmsProcess {
    /// KMS child process
    process: Child,

    /// A socket to KMS process
    socket: KmsSocket,

    /// The config file, state file and socket, removed on drop
    _dirs: Vec<TempDir>,
}

impl KmsProcess {
    /// Spawn the KMS process and wait for an incoming TCP connection
    pub fn create_tcp(key: &mock_bao::TestKey) -> Self {
        let port: u16 = rand::thread_rng().gen_range(60000..=65535);
        let peer_id = PublicKey::from(test_ed25519_identity_keypair().verifying_key()).peer_id();
        let listener = TcpListener::bind(format!("127.0.0.1:{port}")).unwrap();

        let (dir, process) = start_kms(
            key,
            &format!(
                "addr = \"tcp://{peer_id}@127.0.0.1:{port}\"\nsecret_key = \"{}\"",
                private_key_copy(SECRET_CONNECTION_KEY_PATH)
            ),
        );
        let (socket, _) = listener.accept().unwrap();

        Self {
            process,
            socket: KmsSocket::Tcp(socket),
            _dirs: vec![dir],
        }
    }

    /// Spawn the KMS process and connect to the Unix listener
    pub fn create_unix(key: &mock_bao::TestKey) -> Self {
        let dir = TempDir::new().unwrap();
        let socket_path = dir.path().join("validator.sock");
        let listener = UnixListener::bind(&socket_path).unwrap();

        let (state_dir, process) =
            start_kms(key, &format!("addr = \"unix://{}\"", socket_path.display()));
        let (socket, _) = listener.accept().unwrap();

        Self {
            process,
            socket: KmsSocket::Unix(socket),
            _dirs: vec![dir, state_dir],
        }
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

/// Start vsignd with a fresh mock plugin, a state file in step with it, and the given
/// `[[validator]]` address lines
fn start_kms(key: &mock_bao::TestKey, validator: &str) -> (TempDir, Child) {
    let dir = TempDir::new().unwrap();
    let bao = mock_bao::MockBao::start(key.clone(), CHAIN_ID);

    // A state file that has seen the plugin's state, as `vsignd signer adopt` would leave it
    let state_file = dir.path().join("priv_validator_state.json");
    let mut state =
        vsign::chain::State::create(&state_file, &CHAIN_ID.parse().unwrap(), 0).unwrap();
    state
        .set_signer_mark(SignerMark {
            generation: mock_bao::GENERATION.to_owned(),
            seq: 0,
        })
        .unwrap();
    drop(state);

    let token = dir.path().join("token");
    std::fs::write(&token, "test-token").unwrap();
    std::fs::set_permissions(&token, PermissionsExt::from_mode(0o600)).unwrap();

    let mut config = NamedTempFile::new_in(dir.path()).unwrap();
    writeln!(
        config,
        r#"
        [[chain]]
        id = "{CHAIN_ID}"
        key_format = {{ type = "bech32", consensus_key_prefix = "cosmosvalconspub" }}
        state_file = "{}"
        sign_raw_bytes = true
        sign_extensions = true

        [[validator]]
        chain_id = "{CHAIN_ID}"
        max_height = "500000"
        reconnect = false
        {validator}

        [[providers.openbao]]
        addr = "{}"
        auth = {{ method = "token", token_file = "{}" }}
        signing_keys = [{{ chain_id = "{CHAIN_ID}", key_name = "val" }}]
        "#,
        state_file.display(),
        bao.addr,
        token.display(),
    )
    .unwrap();

    let process = Command::new(KMS_EXE_PATH)
        .args(["start", "-c", config.path().to_str().unwrap()])
        .spawn()
        .unwrap();
    // The config file stays in `dir` until the test ends
    config.keep().unwrap();

    (dir, process)
}

/// A struct to hold protocol integration tests contexts
struct ProtocolTester {
    tcp_device: KmsProcess,
    tcp_connection: KmsConnection,
    unix_device: KmsProcess,
    unix_connection: KmsConnection,
}

impl ProtocolTester {
    /// Run `functor` once for each consensus key type, against fresh vsignd processes
    pub fn apply<F>(functor: F)
    where
        F: Fn(&mock_bao::TestKey, ProtocolTester),
    {
        for key in test_keys() {
            let tcp_device = KmsProcess::create_tcp(&key);
            let tcp_connection = tcp_device.create_connection();
            let unix_device = KmsProcess::create_unix(&key);
            let unix_connection = unix_device.create_connection();

            functor(
                &key,
                Self {
                    tcp_device,
                    tcp_connection,
                    unix_device,
                    unix_connection,
                },
            );
        }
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
        // Equal but for the signatures: ML-DSA signing in the mock is randomized (hedged)
        assert_eq!(without_signatures(&tcp_msg), without_signatures(&unix_msg));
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

/// The validator's consensus key, held by the mock plugin
fn test_ed25519_signing_keypair() -> ed25519_dalek::SigningKey {
    vsign::key_utils::load_identity_key(private_key_copy(SIGNING_ED25519_KEY_PATH)).unwrap()
}

/// Identity of both ends of the Secret Connection
fn test_ed25519_identity_keypair() -> ed25519_dalek::SigningKey {
    test_ed25519_signing_keypair()
}

fn without_signatures(msg: &proto::privval::Message) -> proto::privval::Message {
    use proto::privval::message::Sum;

    let mut msg = msg.clone();
    match &mut msg.sum {
        Some(Sum::SignedVoteResponse(resp)) => {
            if let Some(vote) = &mut resp.vote {
                vote.signature.clear();
                vote.extension_signature.clear();
            }
        }
        Some(Sum::SignedProposalResponse(resp)) => {
            if let Some(proposal) = &mut resp.proposal {
                proposal.signature.clear();
            }
        }
        Some(Sum::SignedRawBytesResponse(resp)) => resp.signature.clear(),
        _ => (),
    }
    msg
}

/// The consensus keys every protocol test runs with
fn test_keys() -> [mock_bao::TestKey; 2] {
    [
        mock_bao::TestKey::Ed25519(test_ed25519_signing_keypair()),
        mock_bao::TestKey::MlDsa65([9; 32]),
    ]
}

fn verify(key: &mock_bao::TestKey, signable_bytes: &[u8], signature: &[u8]) {
    key.public_key()
        .verify(signable_bytes, signature)
        .unwrap_or_else(|e| panic!("{}: {e}", key.type_name()));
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

fn timestamp() -> proto::google::protobuf::Timestamp {
    let dt = "2018-02-11T07:09:22.765Z".parse::<DateTime<Utc>>().unwrap();
    proto::google::protobuf::Timestamp {
        seconds: dt.timestamp(),
        nanos: dt.timestamp_subsec_nanos() as i32,
    }
}

fn test_vote(height: i64) -> proto::types::v1beta1::Vote {
    proto::types::v1beta1::Vote {
        r#type: 0x01,
        height,
        round: 2,
        timestamp: Some(timestamp()),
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
    }
}

fn sign_vote(
    pt: &mut ProtocolTester,
    vote: proto::types::v1beta1::Vote,
) -> proto::privval::vote::SignedVoteResponse {
    let request = proto::privval::vote::SignVoteRequest {
        vote: Some(vote.into()),
        chain_id: CHAIN_ID.into(),
    };
    send_request(proto::privval::message::Sum::SignVoteRequest(request), pt);

    match read_response(pt) {
        proto::privval::message::Sum::SignedVoteResponse(resp) => resp,
        other => panic!("unexpected message type in response: {other:?}"),
    }
}

#[test]
fn test_handle_and_sign_proposal() {
    ProtocolTester::apply(|key, mut pt| {
        let proposal = proto::types::v1beta1::Proposal {
            r#type: ConsensusMsgType::Proposal.into(),
            height: 12345,
            round: 1,
            timestamp: Some(timestamp()),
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
            chain_id: CHAIN_ID.into(),
        };

        send_request(
            proto::privval::message::Sum::SignProposalRequest(request),
            &mut pt,
        );

        let response = match read_response(&mut pt) {
            proto::privval::message::Sum::SignedProposalResponse(resp) => resp,
            other => panic!("unexpected message type in response: {other:?}"),
        };

        let prop = response
            .proposal
            .expect("proposal should be embedded but none was found");
        verify(
            key,
            &signable_msg
                .canonical_bytes(CHAIN_ID.parse().unwrap())
                .unwrap(),
            &prop.signature,
        );
    });
}

#[test]
fn test_handle_and_sign_vote() {
    ProtocolTester::apply(|key, mut pt| {
        let vote = test_vote(12345);
        let signable_bytes = ConsensusMsg::try_from(vote.clone())
            .unwrap()
            .canonical_bytes(CHAIN_ID.parse().unwrap())
            .unwrap();

        let signed = sign_vote(&mut pt, vote)
            .vote
            .expect("vote should be embedded in the response but none was found");
        verify(key, &signable_bytes, &signed.signature);
    });
}

#[test]
fn test_vote_extension_round_trip() {
    ProtocolTester::apply(|key, mut pt| {
        // A precommit for a block, carrying an application's vote extension
        let mut vote: proto::privval::vote::Vote = test_vote(12345).into();
        vote.r#type = 0x02;
        vote.extension = b"oracle prices".to_vec();

        let mut expected = ConsensusMsg::try_from(vote.to_v1beta1()).unwrap();
        if let ConsensusMsg::Vote(v) = &mut expected {
            v.extension = vote.extension.clone();
        }
        let chain_id: vsign::chain::Id = CHAIN_ID.parse().unwrap();
        let vote_bytes = expected.canonical_bytes(chain_id.clone()).unwrap();
        let extension_bytes = expected.extension_bytes(chain_id).unwrap().unwrap();

        let request = proto::privval::vote::SignVoteRequest {
            vote: Some(vote),
            chain_id: CHAIN_ID.into(),
        };
        send_request(
            proto::privval::message::Sum::SignVoteRequest(request),
            &mut pt,
        );
        let signed = match read_response(&mut pt) {
            proto::privval::message::Sum::SignedVoteResponse(resp) => resp.vote.unwrap(),
            other => panic!("unexpected message type in response: {other:?}"),
        };

        // The extension reaches the signer and comes back with its signature
        assert_eq!(signed.extension, b"oracle prices");
        verify(key, &vote_bytes, &signed.signature);
        verify(key, &extension_bytes, &signed.extension_signature);
    });
}

#[test]
fn test_exceed_max_height() {
    ProtocolTester::apply(|_, mut pt| {
        // Refused with an error response, and the session goes on
        let refused = sign_vote(&mut pt, test_vote(500001));
        assert!(refused.vote.is_none());
        let error = refused.error.expect("an error response");
        assert!(error.description.contains("500000"), "{error:?}");

        let signed = sign_vote(&mut pt, test_vote(12345));
        assert!(signed.vote.is_some(), "{signed:?}");
    });
}

#[test]
fn test_sign_raw_bytes() {
    ProtocolTester::apply(|key, mut pt| {
        let request = proto::privval::celestia::SignRawBytesRequest {
            chain_id: CHAIN_ID.into(),
            raw_bytes: b"compact block commitment".to_vec(),
            unique_id: "compactBlock".into(),
        };
        let signable_bytes = raw_bytes_sign_bytes(&request);
        send_request(
            proto::privval::message::Sum::SignRawBytesRequest(request),
            &mut pt,
        );

        match read_response(&mut pt) {
            proto::privval::message::Sum::SignedRawBytesResponse(resp) => {
                assert!(resp.error.is_none(), "{resp:?}");
                verify(key, &signable_bytes, &resp.signature);
            }
            other => panic!("unexpected message type in response: {other:?}"),
        }
    });
}

#[test]
fn test_handle_and_sign_get_publickey() {
    ProtocolTester::apply(|key, mut pt| {
        let request = proto::privval::v1beta1::PubKeyRequest {
            chain_id: CHAIN_ID.into(),
        };

        send_request(
            proto::privval::message::Sum::PubKeyRequest(request),
            &mut pt,
        );

        let response = match read_response(&mut pt) {
            proto::privval::message::Sum::PubKeyResponse(resp) => resp,
            other => panic!("unexpected message type in response: {other:?}"),
        };

        // Field 1 for Ed25519, field 4 for ML-DSA-65
        assert_eq!(response.pub_key, Some(key.public_key().to_proto()));
    });
}

#[test]
fn test_handle_and_sign_ping_pong() {
    ProtocolTester::apply(|_, mut pt| {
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
            key_format = {{ type = "bech32", consensus_key_prefix = "cosmosvalconspub" }}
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
    assert!(stderr.contains("vsignd signer adopt"), "{stderr}");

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
            Some(proto::privval::pubkey::public_key::Sum::Ed25519(bytes)) => {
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
        proto::privval::message::Sum::SignVoteRequest(proto::privval::vote::SignVoteRequest {
            vote: Some(vote.into()),
            chain_id: chain_id.clone(),
        }),
    ) {
        proto::privval::message::Sum::SignedVoteResponse(resp) => resp,
        other => panic!("unexpected response: {other:?}"),
    };
    let verify = |vote: &proto::privval::vote::Vote| {
        let mut unsigned = vote.to_v1beta1();
        unsigned.signature = vec![];
        let bytes = ConsensusMsg::try_from(unsigned)
            .unwrap()
            .canonical_bytes(chain_id.parse().unwrap())
            .unwrap();
        let signature = ed25519_dalek::Signature::from_slice(&vote.signature).unwrap();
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

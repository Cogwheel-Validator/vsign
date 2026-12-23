//! Signing keys held in the vsign signer plugin
//!
//! The plugin holds the consensus key together with the last-signed height/round/step and
//! refuses anything that would be a double sign. vsign sends it the exact bytes to sign and
//! keeps a local mark of the plugin's state (`generation` and `seq`), so that it notices when
//! that state was re-created, went backwards, or was advanced by someone else.

use super::{BASE64, BoxError, OpenBaoClient, validate_path};
use crate::{
    chain::{self, state::SignerMark},
    config::provider::openbao::SigningKeyConfig,
    keyring::{
        ConsensusPublicKey,
        signer::{self, ConsensusSignature, ConsensusSigner, Signature},
    },
    prelude::*,
    proto::privval::celestia::SignRawBytesRequest,
};
use base64::Engine as _;
use serde_json::{Value, json};
use std::sync::{
    Arc, Mutex, PoisonError,
    atomic::{AtomicU8, Ordering},
};

/// What to do at startup when the local mark and the plugin's state don't line up
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdoptMode {
    /// Normal start: only continue from a mark that matches the plugin
    Off,

    /// `vsignd signer adopt`: take the plugin's state as the local starting point
    Adopt,

    /// `vsignd signer adopt --accept-new-generation`: also when the plugin's state was
    /// re-created or its floor moved
    AdoptNewGeneration,
}

static ADOPT_MODE: AtomicU8 = AtomicU8::new(0);

/// Set how the next configuration load treats the plugin's state
pub fn set_adopt_mode(mode: AdoptMode) {
    ADOPT_MODE.store(mode as u8, Ordering::SeqCst);
}

fn adopt_mode() -> AdoptMode {
    match ADOPT_MODE.load(Ordering::SeqCst) {
        1 => AdoptMode::Adopt,
        2 => AdoptMode::AdoptNewGeneration,
        _ => AdoptMode::Off,
    }
}

/// Decide whether to start from the plugin's state, given the local mark.
///
/// Returns a warning to log when the plugin is ahead of the local mark.
pub(super) fn reconcile(
    local: Option<&SignerMark>,
    plugin: &SignerMark,
    mode: AdoptMode,
) -> Result<Option<String>, String> {
    let Some(local) = local else {
        return match mode {
            AdoptMode::Off => Err(
                "no signer state is recorded in the local state file. Check that the plugin's \
                 state is the one you expect, then run `vsignd signer adopt`"
                    .to_owned(),
            ),
            _ => Ok(None),
        };
    };

    if local.generation != plugin.generation {
        return match mode {
            AdoptMode::AdoptNewGeneration => Ok(None),
            _ => Err(format!(
                "the plugin's signing state has generation `{}`, the local state file has `{}`: \
                 the state was re-created or its floor was moved. Find out why, then run \
                 `vsignd signer adopt --accept-new-generation`",
                plugin.generation, local.generation
            )),
        };
    }

    if plugin.seq < local.seq {
        return Err(format!(
            "the plugin's signing state went backwards (seq {} here, {} in the plugin): its \
             storage was rolled back. Don't sign: stop every vsign for this chain and have an \
             admin raise the floor with `set-floor`",
            local.seq, plugin.seq
        ));
    }

    Ok((plugin.seq > local.seq).then(|| {
        format!(
            "the plugin is ahead by {} signature(s): another instance signed, or vsign stopped \
             before recording its last one",
            plugin.seq - local.seq
        )
    }))
}

/// Local view of the plugin's state for one chain
struct Tracker {
    mark: SignerMark,

    /// Set when the plugin's answers stopped making sense. Nothing is signed after that
    /// until vsign is restarted, which runs the startup checks again.
    halted: Option<String>,
}

/// A key in the signer plugin
pub(super) struct PluginSigningKey {
    client: Arc<OpenBaoClient>,
    key_name: String,
    sign_path: String,
    sign_raw_path: String,
    public_key: ConsensusPublicKey,
    tracker: Mutex<Tracker>,
}

impl PluginSigningKey {
    /// Load the key and line the local state up with the plugin's
    pub(super) fn new(
        client: Arc<OpenBaoClient>,
        config: &SigningKeyConfig,
        registry: &chain::Registry,
    ) -> Result<(Self, ConsensusPublicKey), BoxError> {
        let key_name = validate_path(&config.key_name, "key_name", false)?;
        let mount = &client.mount;

        let resp = client.request(&format!("{mount}/keys/{key_name}"), None)?;
        let data = &resp["data"];

        // A plugin key signs for exactly one chain
        let chain_id = data["chain_id"].as_str().ok_or("key has no `chain_id`")?;
        if config.chain_id.as_str() != chain_id {
            return Err(format!(
                "the key signs for chain `{chain_id}`, but it is configured for `{}`",
                config.chain_id
            )
            .into());
        }

        let key_type = data["type"].as_str().unwrap_or_default();
        let public_key_bytes = BASE64
            .decode(
                data["public_key"]
                    .as_str()
                    .ok_or("key has no `public_key`")?,
            )
            .map_err(|e| format!("invalid base64 public key: {e}"))?;
        let public_key = ConsensusPublicKey::from_type_and_bytes(key_type, &public_key_bytes)?;
        let public_key_b64 = BASE64.encode(public_key.as_bytes());

        if let Some(expected) = &config.expected_public_key
            && expected.trim() != public_key_b64
        {
            return Err(format!(
                "the plugin holds public key {public_key_b64} under this name, but \
                 `expected_public_key` is {}",
                expected.trim()
            )
            .into());
        }

        let resp = client.request(&format!("{mount}/state/{chain_id}"), None)?;
        let state = &resp["data"];
        let plugin_mark = parse_mark(state)?;

        let chain = registry
            .get_chain(&config.chain_id)
            .ok_or_else(|| format!("chain `{chain_id}` is not configured"))?;
        let mut chain_state = chain.state.lock().unwrap_or_else(PoisonError::into_inner);

        let mode = adopt_mode();
        if let Some(warning) = reconcile(chain_state.signer_mark(), &plugin_mark, mode)? {
            warn!("[{}] {}", chain_id, warning);
        }
        chain_state.set_signer_mark(plugin_mark.clone())?;

        info!(
            "signer plugin key `{}` for {}: {} public key {}, plugin state at height {} round \
             {} step {} (seq {}, generation {}){}",
            key_name,
            chain_id,
            public_key.type_name(),
            public_key_b64,
            state["height"],
            state["round"],
            state["step"].as_str().unwrap_or("?"),
            plugin_mark.seq,
            plugin_mark.generation,
            if mode == AdoptMode::Off {
                ""
            } else {
                ": adopted"
            },
        );

        if state["paused"].as_bool() == Some(true) {
            warn!("[{}] signing is paused in the signer plugin", chain_id);
        }

        Ok((
            Self {
                sign_path: format!("{mount}/sign/{key_name}"),
                sign_raw_path: format!("{mount}/sign-raw/{key_name}"),
                client,
                key_name,
                public_key: public_key.clone(),
                tracker: Mutex::new(Tracker {
                    mark: plugin_mark,
                    halted: None,
                }),
            },
            public_key,
        ))
    }

    fn sign(&self, msg: &[u8], extension: Option<&[u8]>) -> Result<ConsensusSignature, BoxError> {
        // Held across the request: signatures for one chain go to the plugin one at a time,
        // so `seq` is expected to go up by exactly one each time.
        let mut tracker = self.tracker.lock().unwrap_or_else(PoisonError::into_inner);

        if let Some(reason) = &tracker.halted {
            return Err(format!("signing is halted until vsign is restarted: {reason}").into());
        }

        let mut body = json!({
            "sign_bytes": BASE64.encode(msg),
            // The plugin refuses if its state was re-created since we last looked
            "generation": tracker.mark.generation,
        });
        if let Some(extension) = extension {
            body["extension_sign_bytes"] = BASE64.encode(extension).into();
        }

        // An error here (a refusal, a timeout) is safe to retry: for the same bytes the
        // plugin returns what it signed, and it signs nothing that conflicts with it.
        let resp = self.client.request(&self.sign_path, Some(&body))?;
        let data = &resp["data"];

        let signed_bytes = decode(data, "sign_bytes")?;
        let signature = self.verified_signature(data, "signature", &signed_bytes)?;
        let extension_signature = extension
            .map(|extension| self.verified_signature(data, "extension_signature", extension))
            .transpose()?;

        let mark = parse_mark(data)?;
        let reused = data["reused"].as_bool().unwrap_or(false);
        let last_seq = tracker.mark.seq;

        if mark.generation != tracker.mark.generation {
            return Err(halt(
                &mut tracker,
                "the plugin answered with another generation".to_owned(),
            ));
        }

        // A new signature is `last_seq + 1`. A repeat is at least what we knew.
        if mark.seq < last_seq || (!reused && mark.seq == last_seq) {
            return Err(halt(
                &mut tracker,
                format!(
                    "the plugin's signing state went backwards (seq {last_seq} here, {} in the \
                     plugin): its storage was rolled back",
                    mark.seq
                ),
            ));
        }

        let expected = if reused { last_seq } else { last_seq + 1 };
        if mark.seq > expected {
            error!(
                "signer plugin key `{}`: {} signature(s) were made by someone else since our \
                 last one (seq {} -> {}). Another vsign is running with this key, or its \
                 credential is in use elsewhere",
                self.key_name,
                mark.seq - expected,
                last_seq,
                mark.seq
            );
        }

        tracker.mark = mark.clone();

        Ok(ConsensusSignature {
            signature,
            signed_bytes: (signed_bytes != msg).then_some(signed_bytes),
            extension_signature,
            signer_mark: Some(mark),
        })
    }

    /// Decode a signature from the response, and check it against the key we registered
    fn verified_signature(
        &self,
        data: &Value,
        field: &str,
        msg: &[u8],
    ) -> Result<Signature, BoxError> {
        let signature = decode(data, field)?;

        self.public_key.verify(msg, &signature).map_err(|e| {
            format!("the plugin returned a `{field}` which doesn't verify with the public key: {e}")
        })?;

        Ok(Signature(signature))
    }
}

impl PluginSigningKey {
    /// Ask the plugin to sign a raw-bytes request. It builds the domain-separated envelope
    /// itself; the signature is checked against the same envelope built here.
    fn sign_raw(&self, req: &SignRawBytesRequest) -> Result<Signature, BoxError> {
        let body = json!({
            "chain_id": req.chain_id,
            "unique_id": req.unique_id,
            "raw_bytes": BASE64.encode(&req.raw_bytes),
        });

        let resp = self.client.request(&self.sign_raw_path, Some(&body))?;
        self.verified_signature(
            &resp["data"],
            "signature",
            &signer::raw_bytes_sign_bytes(req),
        )
    }
}

impl ConsensusSigner for PluginSigningKey {
    fn sign_consensus(
        &self,
        msg: &[u8],
        extension: Option<&[u8]>,
    ) -> Result<ConsensusSignature, signature::Error> {
        self.sign(msg, extension)
            .map_err(signature::Error::from_source)
    }

    fn sign_raw_bytes(&self, req: &SignRawBytesRequest) -> Result<Signature, signature::Error> {
        self.sign_raw(req).map_err(signature::Error::from_source)
    }
}

fn halt(tracker: &mut Tracker, reason: String) -> BoxError {
    error!("signer plugin: {}. Signing is halted", reason);
    tracker.halted = Some(reason.clone());
    reason.into()
}

fn parse_mark(data: &Value) -> Result<SignerMark, BoxError> {
    Ok(SignerMark {
        generation: data["generation"]
            .as_str()
            .filter(|generation| !generation.is_empty())
            .ok_or("plugin response has no `generation`")?
            .to_owned(),
        seq: data["seq"].as_u64().ok_or("plugin response has no `seq`")?,
    })
}

fn decode(data: &Value, field: &str) -> Result<Vec<u8>, BoxError> {
    BASE64
        .decode(
            data[field]
                .as_str()
                .ok_or_else(|| format!("plugin response has no `{field}`"))?,
        )
        .map_err(|e| format!("invalid base64 in `{field}`: {e}").into())
}

// Copyright AGNTCY Contributors (https://github.com/agntcy)
// SPDX-License-Identifier: Apache-2.0

//! SHADI DID identity primitives.
//!
//! Ed25519 agent identities expressed as `did:key`, with the key material and
//! encodings SLIM's JWT identity layer needs:
//! - PKCS#8 PEM private key (signer / `Encoding` key),
//! - JWK / JWKS public keys (verifier / `Decoding` key set = the DID allow-list).
//!
//! Only `did:key` with Ed25519 is supported (per the DID design note).

use std::fmt;

use base64::Engine as _;
use ed25519_dalek::pkcs8::{DecodePrivateKey, EncodePrivateKey};
use ed25519_dalek::{SigningKey, VerifyingKey};
use pkcs8::LineEnding;

pub mod auth;
pub mod binding;
pub mod channel_request;
pub mod config;
pub mod did_document;
pub mod did_proof;
pub mod freshness;
pub mod grant;
#[cfg(feature = "openpgp")]
pub mod openpgp;
pub mod provider;
pub mod ssh;
pub mod trust_anchor;
pub mod verifier;
pub mod vp_layer;

pub use auth::{
    agent_identity_from_env, build_did_auth, build_did_auth_for_peer, create_app,
    did_auth_from_env, parse_slim_admission, require_did_auth_for_peer, require_did_auth_from_env,
    slim_admission_from_env, DidTokens, SlimAdmission, SlimAuth, SlimMembers,
};
pub use binding::{
    issue_binding, looks_like_binding, split_binding, verify_binding, VerifiedBinding,
};
pub use did_proof::{
    looks_like_did_proof, sign_message_from_env, unwrap_signed_message, wrap_signed_message,
    VerifiedPayload, DID_PROOF_HEADER_MAX_BYTES, DID_PROOF_PAYLOAD_MAX_BYTES,
};
pub use freshness::{
    seal_and_sign, verify_and_open, verify_and_open_deferred, Opened, ReplayCache, Sealed,
};
pub use grant::{issue_grant, verify_grant, ChannelGrant, GrantAction, GrantRole};
pub use provider::DidKeyProvider;
pub use trust_anchor::{DeclaredKeysAnchor, KeyListFetcher, PublishedKeysAnchor, TrustAnchor};
pub use verifier::{DidKeyVerifier, DID_JWT_AUDIENCE};
pub use vp_layer::{looks_like_vp, split_vp, wrap_vp, VP_MAX_BYTES};

/// Multicodec prefix for an Ed25519 public key (`0xed` varint-encoded).
const ED25519_MULTICODEC: [u8; 2] = [0xed, 0x01];

#[derive(Debug)]
pub enum IdentityError {
    KeyGen(String),
    Pkcs8(String),
    InvalidDid(String),
    Config(String),
    Proof(String),
    /// SLIM refused an operation (e.g. [`create_app`]); displays as SLIM's own message.
    Slim(slim_bindings::SlimError),
}

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IdentityError::KeyGen(e) => write!(f, "key generation failed: {e}"),
            IdentityError::Pkcs8(e) => write!(f, "PKCS#8 error: {e}"),
            IdentityError::InvalidDid(e) => write!(f, "invalid did:key: {e}"),
            IdentityError::Config(e) => write!(f, "auth configuration error: {e}"),
            IdentityError::Proof(e) => write!(f, "DID proof error: {e}"),
            IdentityError::Slim(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for IdentityError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            IdentityError::Slim(e) => Some(e),
            _ => None,
        }
    }
}

impl From<slim_bindings::SlimError> for IdentityError {
    fn from(e: slim_bindings::SlimError) -> Self {
        IdentityError::Slim(e)
    }
}

/// An Ed25519 agent identity: the signing key plus its `did:key`.
pub struct AgentIdentity {
    signing_key: SigningKey,
}

impl AgentIdentity {
    /// Generate a fresh Ed25519 identity.
    pub fn generate() -> Result<Self, IdentityError> {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).map_err(|e| IdentityError::KeyGen(e.to_string()))?;
        let id = Self {
            signing_key: SigningKey::from_bytes(&seed),
        };
        seed.iter_mut().for_each(|b| *b = 0);
        Ok(id)
    }

    /// Load an identity from a PKCS#8 PEM private key (as stored in the secret store).
    pub fn from_pkcs8_pem(pem: &str) -> Result<Self, IdentityError> {
        let signing_key =
            SigningKey::from_pkcs8_pem(pem).map_err(|e| IdentityError::Pkcs8(e.to_string()))?;
        Ok(Self { signing_key })
    }

    /// Build from a 32-byte Ed25519 signing key — the bridge to SHADI's existing
    /// HKDF agent derivation (`derive_agent_keypair` returns these bytes), so a
    /// derived agent and its `did:key` are identical here and there.
    pub fn from_signing_key_bytes(bytes: &[u8; 32]) -> Self {
        Self {
            signing_key: SigningKey::from_bytes(bytes),
        }
    }

    /// Derive an agent identity from a human root secret and an agent name, via
    /// HKDF-SHA256 (salt `"shadi-agent-derive"`, info = agent name). One human key
    /// yields many agent DIDs (one per name); which human an agent belongs to is
    /// recorded by the caller's binding store. This is SHADI's canonical agent
    /// derivation — `shadictl`'s `derive_agent_keypair` delegates here.
    pub fn derive(human_secret: &[u8], agent_name: &str) -> Result<Self, IdentityError> {
        if agent_name.trim().is_empty() {
            return Err(IdentityError::KeyGen(
                "agent name cannot be empty".to_string(),
            ));
        }
        let hk = hkdf::Hkdf::<sha2::Sha256>::new(Some(b"shadi-agent-derive"), human_secret);
        let mut seed = [0u8; 32];
        hk.expand(agent_name.as_bytes(), &mut seed)
            .map_err(|_| IdentityError::KeyGen("failed to derive agent key".to_string()))?;
        let id = Self::from_signing_key_bytes(&seed);
        seed.iter_mut().for_each(|b| *b = 0);
        Ok(id)
    }

    /// The 32-byte Ed25519 signing (private) key.
    pub fn signing_key_bytes(&self) -> [u8; 32] {
        self.signing_key.to_bytes()
    }

    /// The 32-byte Ed25519 verifying (public) key.
    pub fn verifying_key_bytes(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    /// Same as [`Self::from_signing_key_bytes`] from a slice (must be 32 bytes).
    pub fn from_signing_key_slice(bytes: &[u8]) -> Result<Self, IdentityError> {
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| IdentityError::KeyGen("Ed25519 signing key must be 32 bytes".to_string()))?;
        Ok(Self::from_signing_key_bytes(&arr))
    }

    /// Serialize the private key as PKCS#8 PEM (for storage in the secret store).
    pub fn to_pkcs8_pem(&self) -> Result<String, IdentityError> {
        self.signing_key
            .to_pkcs8_pem(LineEnding::LF)
            .map(|pem| pem.to_string())
            .map_err(|e| IdentityError::Pkcs8(e.to_string()))
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    /// Detached Ed25519 signature over `message` (64 bytes). Used by the
    /// application-layer DID proof — never log the key or the signature
    /// together with the seed.
    pub fn sign_bytes(&self, message: &[u8]) -> [u8; 64] {
        use ed25519_dalek::Signer;
        self.signing_key.sign(message).to_bytes()
    }

    /// This identity's `did:key`.
    pub fn did(&self) -> String {
        encode_did_key(&self.verifying_key())
    }

    /// This identity's public key as a JWK (`kid` = its did:key).
    pub fn public_jwk(&self) -> serde_json::Value {
        verifying_key_to_jwk(&self.verifying_key(), &self.did())
    }

    /// SLIM identity **provider** config that proves this agent's DID by signing a
    /// DID-JWT with its Ed25519 key. `audience` scopes to a channel when `Some`.
    pub fn provider_config(
        &self,
        audience: Option<&str>,
    ) -> Result<slim_bindings::IdentityProviderConfig, IdentityError> {
        Ok(config::did_provider_config(
            &self.to_pkcs8_pem()?,
            &self.did(),
            audience,
        ))
    }
}

/// SLIM identity **verifier** config whose trusted-key set is the given member
/// DIDs — the cryptographic allow-list. `audience` scopes to a channel when `Some`.
pub fn verifier_config_from_dids<'a, I>(
    dids: I,
    audience: Option<&str>,
) -> Result<slim_bindings::IdentityVerifierConfig, IdentityError>
where
    I: IntoIterator<Item = &'a str>,
{
    Ok(config::did_verifier_config(&jwks_from_dids(dids)?, audience))
}

/// Encode an Ed25519 public key as a `did:key` (`did:key:z<base58btc(0xed01 || pubkey)>`).
pub fn encode_did_key(vk: &VerifyingKey) -> String {
    let mut bytes = Vec::with_capacity(2 + 32);
    bytes.extend_from_slice(&ED25519_MULTICODEC);
    bytes.extend_from_slice(vk.as_bytes());
    format!("did:key:z{}", bs58::encode(bytes).into_string())
}

/// Parse an Ed25519 `did:key` back into its public key.
pub fn parse_did_key(did: &str) -> Result<VerifyingKey, IdentityError> {
    let mb = did
        .strip_prefix("did:key:z")
        .ok_or_else(|| IdentityError::InvalidDid(format!("not a did:key: {did}")))?;
    let decoded = bs58::decode(mb)
        .into_vec()
        .map_err(|e| IdentityError::InvalidDid(format!("base58: {e}")))?;
    if decoded.len() != 2 + 32 || decoded[0..2] != ED25519_MULTICODEC {
        return Err(IdentityError::InvalidDid(
            "not an Ed25519 did:key (bad multicodec or length)".to_string(),
        ));
    }
    let key_bytes: [u8; 32] = decoded[2..]
        .try_into()
        .map_err(|_| IdentityError::InvalidDid("bad key length".to_string()))?;
    VerifyingKey::from_bytes(&key_bytes)
        .map_err(|e| IdentityError::InvalidDid(format!("bad Ed25519 key: {e}")))
}

fn verifying_key_to_jwk(vk: &VerifyingKey, kid: &str) -> serde_json::Value {
    let x = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(vk.as_bytes());
    serde_json::json!({
        "kty": "OKP",
        "crv": "Ed25519",
        "alg": "EdDSA",
        "use": "sig",
        "kid": kid,
        "x": x,
    })
}

/// Build a JWKS (`{"keys":[...]}`) from a set of `did:key` DIDs — the verifier's
/// trusted-key set, i.e. the cryptographic allow-list. A JWT signed by a DID not
/// in this set has no matching key and fails verification.
pub fn jwks_from_dids<'a, I>(dids: I) -> Result<String, IdentityError>
where
    I: IntoIterator<Item = &'a str>,
{
    let mut keys = Vec::new();
    for did in dids {
        let vk = parse_did_key(did)?;
        keys.push(verifying_key_to_jwk(&vk, did));
    }
    Ok(serde_json::json!({ "keys": keys }).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn did_key_round_trips_through_parse() {
        let id = AgentIdentity::generate().unwrap();
        let did = id.did();
        assert!(did.starts_with("did:key:z"));
        let parsed = parse_did_key(&did).unwrap();
        assert_eq!(parsed.as_bytes(), id.verifying_key().as_bytes());
    }

    #[test]
    fn derive_is_deterministic_and_name_scoped() {
        let human = b"human-root-secret";
        let a1 = AgentIdentity::derive(human, "agent-a").unwrap();
        let a2 = AgentIdentity::derive(human, "agent-a").unwrap();
        let b = AgentIdentity::derive(human, "agent-b").unwrap();
        assert_eq!(a1.did(), a2.did()); // deterministic
        assert_ne!(a1.did(), b.did()); // scoped by name
        assert_ne!(
            AgentIdentity::derive(b"other-human", "agent-a")
                .unwrap()
                .did(),
            a1.did()
        ); // scoped by human key
        assert!(AgentIdentity::derive(human, "  ").is_err());
    }

    #[test]
    fn from_signing_key_bytes_is_deterministic() {
        // Same derived key bytes -> same did:key (bridge to HKDF agent derivation).
        let seed = [7u8; 32];
        let a = AgentIdentity::from_signing_key_bytes(&seed);
        let b = AgentIdentity::from_signing_key_bytes(&seed);
        assert_eq!(a.did(), b.did());
        assert!(a.did().starts_with("did:key:z6Mk"));
        // Slice form must agree with the array form.
        let c = AgentIdentity::from_signing_key_slice(&seed).unwrap();
        assert_eq!(c.did(), a.did());
        assert!(AgentIdentity::from_signing_key_slice(&[0u8; 16]).is_err());
    }

    #[test]
    fn pkcs8_pem_round_trips() {
        let id = AgentIdentity::generate().unwrap();
        let pem = id.to_pkcs8_pem().unwrap();
        assert!(pem.contains("BEGIN PRIVATE KEY"));
        let loaded = AgentIdentity::from_pkcs8_pem(&pem).unwrap();
        assert_eq!(loaded.did(), id.did());
    }

    #[test]
    fn parse_did_key_rejects_non_did_key() {
        assert!(parse_did_key("did:web:example.com").is_err());
        assert!(parse_did_key("did:key:zNOTvalidbase58!!").is_err());
        assert!(parse_did_key("garbage").is_err());
    }

    #[test]
    fn parse_did_key_rejects_valid_base58_wrong_multicodec() {
        // Valid base58 multibase, but not the Ed25519 multicodec/length.
        let bad = format!("did:key:z{}", bs58::encode([0x12u8, 0x00, 1, 2, 3]).into_string());
        assert!(parse_did_key(&bad).is_err());
    }

    #[test]
    fn identity_error_display_covers_variants() {
        assert!(IdentityError::KeyGen("x".into())
            .to_string()
            .contains("key generation"));
        assert!(IdentityError::Pkcs8("x".into())
            .to_string()
            .contains("PKCS#8"));
        assert!(            IdentityError::InvalidDid("x".into())
            .to_string()
            .contains("invalid did:key"));
        assert!(IdentityError::Proof("x".into())
            .to_string()
            .contains("DID proof"));
    }

    #[test]
    fn verifier_config_from_dids_builds_jwt_verifier() {
        let a = AgentIdentity::generate().unwrap();
        let cfg = verifier_config_from_dids([a.did().as_str()], None).unwrap();
        assert!(matches!(
            cfg,
            slim_bindings::IdentityVerifierConfig::Jwt { .. }
        ));
        assert!(verifier_config_from_dids(["did:web:nope"], None).is_err());
    }

    #[test]
    fn provider_config_with_audience_scopes_channel() {
        let a = AgentIdentity::generate().unwrap();
        let cfg = a.provider_config(Some("org/ns/chan")).unwrap();
        match cfg {
            slim_bindings::IdentityProviderConfig::Jwt { config } => {
                assert_eq!(config.audience, Some(vec!["org/ns/chan".to_string()]));
            }
            _ => unreachable!(),
        }
    }

    #[test]
    fn public_jwk_is_okp_ed25519() {
        let id = AgentIdentity::generate().unwrap();
        let jwk = id.public_jwk();
        assert_eq!(jwk["kty"], "OKP");
        assert_eq!(jwk["crv"], "Ed25519");
        assert_eq!(jwk["alg"], "EdDSA");
        assert_eq!(jwk["kid"], id.did());
        assert!(jwk["x"].as_str().unwrap().len() >= 43); // 32 bytes base64url-nopad
    }

    #[test]
    fn jwks_from_dids_collects_member_keys() {
        let a = AgentIdentity::generate().unwrap();
        let b = AgentIdentity::generate().unwrap();
        let jwks: serde_json::Value =
            serde_json::from_str(&jwks_from_dids([a.did().as_str(), b.did().as_str()]).unwrap())
                .unwrap();
        let keys = jwks["keys"].as_array().unwrap();
        assert_eq!(keys.len(), 2);
        assert_eq!(keys[0]["kid"], a.did());
        assert_eq!(keys[1]["kid"], b.did());
    }

    #[test]
    fn jwks_from_dids_rejects_bad_did() {
        assert!(jwks_from_dids(["did:web:nope"]).is_err());
    }
}

use crate::crypto::{is_legacy_ed25519_pubkey, IdentitySigningKey};
use crate::v1::{NodeGrant, UserCert};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use p384::elliptic_curve::zeroize::Zeroize;
use prost::Message;
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const BUNDLE_PREFIX: &str = "sc1_";
pub const BUNDLE_PREFIX_V2: &str = "sc2_";
pub const USER_CERT_PREFIX: &str = "sc_cert_";

#[derive(Debug, Error)]
pub enum BundleError {
    #[error("enrollment bundle must start with '{BUNDLE_PREFIX_V2}' or '{BUNDLE_PREFIX}'")]
    InvalidPrefix,
    #[error("user certificate token must start with '{USER_CERT_PREFIX}'")]
    InvalidUserCertPrefix,
    #[error("base64 decode error: {0}")]
    Base64(#[from] base64::DecodeError),
    #[error("json serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("protobuf decode error: {0}")]
    Protobuf(#[from] prost::DecodeError),
    #[error("invalid node private key seed (expected 32-byte v1 or 49-byte v2 seed)")]
    InvalidPrivateKeySeed,
}

/// Encodes a signed `UserCert` into a compact `sc_cert_<base64url>` token string.
pub fn encode_user_cert_token(cert: &UserCert) -> String {
    let mut bytes = Vec::new();
    cert.encode(&mut bytes)
        .expect("prost encode cannot fail on Vec");
    format!("{USER_CERT_PREFIX}{}", URL_SAFE_NO_PAD.encode(bytes))
}

/// Decodes an `sc_cert_<base64url>` token string into a `UserCert`.
pub fn decode_user_cert_token(token: &str) -> Result<UserCert, BundleError> {
    let candidate = token
        .split_whitespace()
        .find(|w| w.starts_with(USER_CERT_PREFIX))
        .unwrap_or_else(|| token.trim());
    let cleaned: String = candidate.chars().filter(|c| !c.is_whitespace()).collect();
    let b64_part = cleaned
        .strip_prefix(USER_CERT_PREFIX)
        .ok_or(BundleError::InvalidUserCertPrefix)?;
    let raw = URL_SAFE_NO_PAD.decode(b64_part.trim_end_matches('='))?;
    let cert = UserCert::decode(raw.as_slice())?;
    Ok(cert)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrollmentBundleWire {
    pub servers: Vec<String>,
    /// Base64 URL-safe encoded 32-byte v1 or 49-byte v2 signing key seed for this node.
    pub node_privkey_seed_b64: String,
    /// Base64 URL-safe encoded protobuf `NodeGrant`.
    pub grant_proto_b64: String,
    /// Base64 URL-safe encoded 32-byte symmetric key for encrypting exported SSH public keys (CLIENT & RELAY).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identities_key_b64: Option<String>,
    /// Base64 URL-safe encoded 32-byte seed for the user's Hybrid KEM decryption key (CLIENT only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_enc_seed_b64: Option<String>,
}

#[derive(Debug, Clone)]
pub struct EnrollmentBundle {
    pub servers: Vec<String>,
    pub node_signing_key: IdentitySigningKey,
    pub grant: NodeGrant,
    pub identities_key_b64: Option<String>,
    pub user_enc_seed_b64: Option<String>,
}

impl EnrollmentBundle {
    pub fn new(servers: Vec<String>, node_signing_key: IdentitySigningKey, grant: NodeGrant) -> Self {
        Self {
            servers,
            node_signing_key,
            grant,
            identities_key_b64: None,
            user_enc_seed_b64: None,
        }
    }

    pub fn new_with_e2ee(
        servers: Vec<String>,
        node_signing_key: IdentitySigningKey,
        grant: NodeGrant,
        identities_key_b64: Option<String>,
        user_enc_seed_b64: Option<String>,
    ) -> Self {
        Self {
            servers,
            node_signing_key,
            grant,
            identities_key_b64,
            user_enc_seed_b64,
        }
    }

    /// Encodes the enrollment bundle into a `sc2_<base64>` (v2/v3 hybrid) or `sc1_<base64>` (legacy v1) token string.
    pub fn encode(&self) -> Result<String, BundleError> {
        let mut grant_bytes = Vec::new();
        self.grant
            .encode(&mut grant_bytes)
            .expect("prost encode cannot fail on Vec");
        let seed = self.node_signing_key.seed_bytes();
        let wire = EnrollmentBundleWire {
            servers: self.servers.clone(),
            node_privkey_seed_b64: URL_SAFE_NO_PAD.encode(&*seed),
            grant_proto_b64: URL_SAFE_NO_PAD.encode(grant_bytes),
            identities_key_b64: self.identities_key_b64.clone(),
            user_enc_seed_b64: self.user_enc_seed_b64.clone(),
        };
        let json_bytes = serde_json::to_vec(&wire)?;
        let is_v2 = !self.node_signing_key.is_legacy_ed25519()
            || !is_legacy_ed25519_pubkey(&self.grant.user_pubkey)
            || !is_legacy_ed25519_pubkey(&self.grant.node_pubkey)
            || !self.grant.user_enc_pubkey.is_empty()
            || self
                .grant
                .user_cert
                .as_ref()
                .is_some_and(|c| !is_legacy_ed25519_pubkey(&c.operator_pubkey));
        let prefix = if is_v2 { BUNDLE_PREFIX_V2 } else { BUNDLE_PREFIX };
        Ok(format!("{prefix}{}", URL_SAFE_NO_PAD.encode(json_bytes)))
    }

    /// Decodes a compact `sc2_<base64>` or `sc1_<base64>` token string (with optional `.rk_<base64_seed>` suffix)
    /// back into an `EnrollmentBundle`.
    pub fn decode(token: &str) -> Result<Self, BundleError> {
        let candidate = token
            .split_whitespace()
            .find(|w| w.starts_with(BUNDLE_PREFIX_V2) || w.starts_with(BUNDLE_PREFIX))
            .unwrap_or_else(|| token.trim());
        let cleaned: String = candidate.chars().filter(|c| !c.is_whitespace()).collect();
        let base_token = cleaned
            .split_once(".rk_")
            .map(|(b, _)| b)
            .unwrap_or(cleaned.as_str());
        let b64_part = base_token
            .strip_prefix(BUNDLE_PREFIX_V2)
            .or_else(|| base_token.strip_prefix(BUNDLE_PREFIX))
            .ok_or(BundleError::InvalidPrefix)?;
        let json_bytes = URL_SAFE_NO_PAD.decode(b64_part.trim_end_matches('='))?;
        let wire: EnrollmentBundleWire = serde_json::from_slice(&json_bytes)?;

        let mut seed_vec = URL_SAFE_NO_PAD.decode(wire.node_privkey_seed_b64.trim_end_matches('='))?;
        let node_signing_key_res = IdentitySigningKey::from_seed_bytes(&seed_vec);
        seed_vec.zeroize();
        let node_signing_key = node_signing_key_res.map_err(|_| BundleError::InvalidPrivateKeySeed)?;

        let grant_bytes = URL_SAFE_NO_PAD.decode(wire.grant_proto_b64.trim_end_matches('='))?;
        let grant = NodeGrant::decode(grant_bytes.as_slice())?;

        Ok(Self {
            servers: wire.servers,
            node_signing_key,
            grant,
            identities_key_b64: wire.identities_key_b64,
            user_enc_seed_b64: wire.user_enc_seed_b64,
        })
    }
}

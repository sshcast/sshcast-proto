use crate::e2ee::{
    validate_encrypted_envelope, validate_hybrid_kem_pubkey, KEY_TAG_LEN,
};
use crate::v1::{
    NodeAuth, NodeGrant, NodeRole, RelayZellijStatus, SignRequest, SignResponse, UserCert,
    ZellijTunnelFrame,
};
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use ml_dsa::{EncodedVerifyingKey, MlDsa65};
use p384::elliptic_curve::zeroize::{Zeroize, Zeroizing};
#[cfg(not(target_arch = "wasm32"))]
use rand::RngCore;
use sha2::{Digest, Sha256, Sha512};
use thiserror::Error;

pub const ALG_HYBRID_P384_MLDSA65: u8 = 0x02;
pub const V2_MASTER_SEED_LEN: usize = 48;
pub const V2_SEED_LEN: usize = 1 + V2_MASTER_SEED_LEN; // 49
pub const V2_P384_PUBKEY_LEN: usize = 97;
pub const V2_MLDSA65_PUBKEY_LEN: usize = 1952;
pub const V2_PUBKEY_LEN: usize = 1 + V2_P384_PUBKEY_LEN + V2_MLDSA65_PUBKEY_LEN; // 2050
pub const V2_P384_SIG_LEN: usize = 96;
pub const V2_MLDSA65_SIG_LEN: usize = 3309;
pub const V2_SIG_LEN: usize = 1 + V2_P384_SIG_LEN + V2_MLDSA65_SIG_LEN; // 3406

pub const USER_PUBKEY_PREFIX_V1: &str = "sc_pub_";
pub const USER_PUBKEY_PREFIX_V2: &str = "sc_pub2_";
pub const OPERATOR_PUBKEY_PREFIX_V1: &str = "sc_op_pub_";
pub const OPERATOR_PUBKEY_PREFIX_V2: &str = "sc_op_pub2_";

pub const DOMAIN_USER_CERT: &[u8] = b"sshcast-user-cert-v1\x00";
pub const DOMAIN_NODE_GRANT: &[u8] = b"sshcast-node-grant-v1\x00";
pub const DOMAIN_NODE_AUTH: &[u8] = b"sshcast-rpc-auth-v1\x00";
pub const DOMAIN_SIGN_REQUEST: &[u8] = b"sshcast-sign-request-v1\x00";
pub const DOMAIN_ZELLIJ_FRAME: &[u8] = b"sshcast-zellij-frame-v1\x00";

pub const DOMAIN_USER_CERT_V2: &[u8] = b"sshcast-user-cert-v2\x00";
pub const DOMAIN_NODE_GRANT_V2: &[u8] = b"sshcast-node-grant-v2\x00";
pub const DOMAIN_NODE_AUTH_V2: &[u8] = b"sshcast-rpc-auth-v2\x00";
pub const DOMAIN_SIGN_REQUEST_V2: &[u8] = b"sshcast-sign-request-v2\x00";
pub const DOMAIN_ZELLIJ_FRAME_V2: &[u8] = b"sshcast-zellij-frame-v2\x00";

pub const DOMAIN_NODE_GRANT_V3: &[u8] = b"sshcast-node-grant-v3\x00";
pub const DOMAIN_SIGN_REQUEST_V3: &[u8] = b"sshcast-sign-req-v3\x00";
pub const DOMAIN_SIGN_RESPONSE_V3: &[u8] = b"sshcast-sign-resp-v3\x00";
pub const DOMAIN_ZELLIJ_STATUS_V3: &[u8] = b"sshcast-zellij-status-v3\x00";
pub const DOMAIN_DELETE_ACCOUNT_V1: &[u8] = b"sshcast-delete-account-v1\x00";

pub const DEFAULT_MAX_CLOCK_SKEW_MS: u64 = 5 * 60 * 1000;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CryptoError {
    #[error("missing node grant")]
    MissingGrant,
    #[error("missing user certificate")]
    MissingUserCert,
    #[error("invalid public key (expected 32-byte Ed25519 or 2050-byte v2 hybrid key)")]
    InvalidPublicKey,
    #[error("invalid private key seed (expected 32-byte Ed25519 or 49-byte v2 hybrid seed)")]
    InvalidPrivateSeed,
    #[error("invalid signature (expected 64-byte Ed25519 or 3406-byte v2 hybrid signature)")]
    InvalidSignature,
    #[error("user_id or node_id is empty")]
    EmptyIdentity,
    #[error("node role is unspecified")]
    UnspecifiedRole,
    #[error("node grant has expired")]
    GrantExpired,
    #[error("user certificate has expired")]
    UserCertExpired,
    #[error("invalid operator signature on user certificate")]
    InvalidUserCertSignature,
    #[error("user certificate user_pubkey does not match node grant user_pubkey")]
    UserCertPubkeyMismatch,
    #[error("invalid user signature on node grant")]
    InvalidGrantSignature,
    #[error("invalid node signature on RPC auth")]
    InvalidNodeAuthSignature,
    #[error("RPC auth timestamp outside allowed clock skew window")]
    AuthTimestampSkew,
    #[error("node role mismatch: got {got}, expected {expected}")]
    RoleMismatch { got: i32, expected: i32 },
    #[error("process_context.hostname ({hostname:?}) does not match relay grant node_id ({node_id:?})")]
    HostnameMismatch { hostname: String, node_id: String },
    #[error("invalid relay signature on sign request")]
    InvalidRelaySignature,
    #[error("invalid client signature on sign response")]
    InvalidClientSignature,
    #[error("invalid user E2EE KEM public key in node grant")]
    InvalidUserEncPubkey,
    #[error("invalid encrypted E2EE payload")]
    InvalidEncryptedPayload,
    #[error("plaintext fields are prohibited in v3 E2EE messages")]
    PlaintextFieldProhibited,
    #[error("invalid key routing tag (expected 32 bytes)")]
    InvalidKeyTag,
}

/// Protocol signing key supporting both legacy v1 Ed25519 (32-byte seed) and
/// v2 Hybrid ECDSA P-384 + ML-DSA-65 (49-byte tagged master seed).
#[derive(Clone)]
pub enum IdentitySigningKey {
    Ed25519(SigningKey),
    HybridP384MlDsa65 {
        seed: Zeroizing<[u8; V2_SEED_LEN]>,
        p384: p384::ecdsa::SigningKey,
        mldsa65: Box<ml_dsa::SigningKey<MlDsa65>>,
    },
}

impl std::fmt::Debug for IdentitySigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ed25519(_) => f.debug_tuple("IdentitySigningKey::Ed25519").field(&"<redacted>").finish(),
            Self::HybridP384MlDsa65 { .. } => f
                .debug_tuple("IdentitySigningKey::HybridP384MlDsa65")
                .field(&"<redacted>")
                .finish(),
        }
    }
}

impl IdentitySigningKey {
    /// Generates a fresh v2 hybrid P-384 + ML-DSA-65 signing key.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn generate() -> Self {
        let mut master_seed = Zeroizing::new([0u8; V2_MASTER_SEED_LEN]);
        rand::rngs::OsRng.fill_bytes(&mut *master_seed);
        Self::from_v2_master_seed(&master_seed)
    }

    /// Generates a legacy v1 Ed25519 signing key.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn generate_ed25519() -> Self {
        Self::Ed25519(SigningKey::generate(&mut rand::rngs::OsRng))
    }

    pub fn from_ed25519(sk: SigningKey) -> Self {
        Self::Ed25519(sk)
    }

    pub fn from_ed25519_seed(seed: &[u8; 32]) -> Self {
        Self::Ed25519(SigningKey::from_bytes(seed))
    }

    /// Deterministically expands a 48-byte master seed into P-384 + ML-DSA-65 keys
    /// using the exact same domain separation as Go `pkg/auth`.
    pub fn from_v2_master_seed(master_seed: &[u8; V2_MASTER_SEED_LEN]) -> Self {
        let mut seed_tagged = Zeroizing::new([0u8; V2_SEED_LEN]);
        seed_tagged[0] = ALG_HYBRID_P384_MLDSA65;
        seed_tagged[1..].copy_from_slice(master_seed);

        let mut p384_key = None;
        for ctr in 0u32.. {
            let mut h = Sha512::new();
            h.update(b"sshcast-hybrid-p384-sk-v2\x00");
            h.update(master_seed);
            h.update(ctr.to_be_bytes());
            let digest: Zeroizing<[u8; 64]> = Zeroizing::new(h.finalize().into());
            if let Ok(sk) = p384::ecdsa::SigningKey::from_slice(&digest[..48]) {
                p384_key = Some(sk);
                break;
            }
        }
        let p384 = p384_key.expect("P-384 rejection loop always succeeds");

        let mut h_ml = Sha512::new();
        h_ml.update(b"sshcast-hybrid-mldsa65-sk-v2\x00");
        h_ml.update(master_seed);
        let digest_ml: Zeroizing<[u8; 64]> = Zeroizing::new(h_ml.finalize().into());
        let mut ml_seed = ml_dsa::Seed::default();
        ml_seed.copy_from_slice(&digest_ml[..32]);
        let mldsa65 = Box::new(ml_dsa::SigningKey::<MlDsa65>::from_seed(&ml_seed));
        ml_seed.as_mut_slice().zeroize();

        Self::HybridP384MlDsa65 {
            seed: seed_tagged,
            p384,
            mldsa65,
        }
    }

    /// Parses either a 32-byte v1 Ed25519 seed or a 49-byte v2 `[0x02 || master_seed48]`.
    pub fn from_seed_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() == 32 {
            let mut arr = Zeroizing::new([0u8; 32]);
            arr.copy_from_slice(bytes);
            return Ok(Self::Ed25519(SigningKey::from_bytes(&arr)));
        }
        if bytes.len() == V2_SEED_LEN && bytes[0] == ALG_HYBRID_P384_MLDSA65 {
            let mut arr = Zeroizing::new([0u8; V2_MASTER_SEED_LEN]);
            arr.copy_from_slice(&bytes[1..]);
            return Ok(Self::from_v2_master_seed(&arr));
        }
        Err(CryptoError::InvalidPrivateSeed)
    }

    pub fn is_legacy_ed25519(&self) -> bool {
        matches!(self, Self::Ed25519(_))
    }

    pub fn seed_bytes(&self) -> Zeroizing<Vec<u8>> {
        match self {
            Self::Ed25519(sk) => Zeroizing::new(sk.to_bytes().to_vec()),
            Self::HybridP384MlDsa65 { seed, .. } => Zeroizing::new(seed.to_vec()),
        }
    }

    pub fn public_key_bytes(&self) -> Vec<u8> {
        match self {
            Self::Ed25519(sk) => sk.verifying_key().to_bytes().to_vec(),
            Self::HybridP384MlDsa65 { p384, mldsa65, .. } => {
                let p384_point = p384.verifying_key().to_sec1_point(false);
                let p384_bytes = p384_point.as_bytes();
                let mldsa_vk: &ml_dsa::VerifyingKey<MlDsa65> = (**mldsa65).as_ref();
                let mldsa_bytes = mldsa_vk.encode();
                let mut out = Vec::with_capacity(V2_PUBKEY_LEN);
                out.push(ALG_HYBRID_P384_MLDSA65);
                out.extend_from_slice(p384_bytes);
                out.extend_from_slice(mldsa_bytes.as_slice());
                out
            }
        }
    }

    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        match self {
            Self::Ed25519(sk) => Signer::sign(sk, msg).to_bytes().to_vec(),
            Self::HybridP384MlDsa65 { p384, mldsa65, .. } => {
                use p384::ecdsa::signature::Signer as _;
                let p384_sig: p384::ecdsa::Signature = p384.sign(msg);
                let p384_rs = p384_sig.to_bytes();
                let mldsa_sig = mldsa65
                    .expanded_key()
                    .sign_deterministic(msg, &[])
                    .expect("empty ML-DSA context cannot fail");
                let mldsa_enc = mldsa_sig.encode();

                let mut out = Vec::with_capacity(V2_SIG_LEN);
                out.push(ALG_HYBRID_P384_MLDSA65);
                out.extend_from_slice(p384_rs.as_slice());
                out.extend_from_slice(mldsa_enc.as_slice());
                out
            }
        }
    }
}

/// Returns `true` iff `pk` is a 32-byte legacy Ed25519 public key.
pub fn is_legacy_ed25519_pubkey(pk: &[u8]) -> bool {
    pk.len() == 32
}

/// Validates that `pk` is either a valid 32-byte Ed25519 key or a valid 2050-byte v2 hybrid key.
pub fn validate_public_key_bytes(pk: &[u8]) -> Result<(), CryptoError> {
    if pk.len() == 32 {
        let arr: [u8; 32] = pk.try_into().map_err(|_| CryptoError::InvalidPublicKey)?;
        VerifyingKey::from_bytes(&arr).map_err(|_| CryptoError::InvalidPublicKey)?;
        return Ok(());
    }
    if pk.len() == V2_PUBKEY_LEN && pk[0] == ALG_HYBRID_P384_MLDSA65 {
        let p384_slice = &pk[1..1 + V2_P384_PUBKEY_LEN];
        if p384_slice[0] != 0x04 {
            return Err(CryptoError::InvalidPublicKey);
        }
        p384::ecdsa::VerifyingKey::from_sec1_bytes(p384_slice)
            .map_err(|_| CryptoError::InvalidPublicKey)?;
        let ml_enc = EncodedVerifyingKey::<MlDsa65>::try_from(&pk[1 + V2_P384_PUBKEY_LEN..])
            .map_err(|_| CryptoError::InvalidPublicKey)?;
        let _ = ml_dsa::VerifyingKey::<MlDsa65>::decode(&ml_enc);
        return Ok(());
    }
    Err(CryptoError::InvalidPublicKey)
}

/// Verifies `sig` over `msg` against `pk` (supports both v1 Ed25519 and v2 P-384 + ML-DSA-65).
pub fn verify_signature_bytes(pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), CryptoError> {
    verify_signature_bytes_with_err(pk, msg, sig, CryptoError::InvalidSignature)
}

fn verify_signature_bytes_with_err(
    pk: &[u8],
    msg: &[u8],
    sig: &[u8],
    mismatch_err: CryptoError,
) -> Result<(), CryptoError> {
    if pk.len() == 32 {
        let arr: [u8; 32] = pk.try_into().map_err(|_| CryptoError::InvalidPublicKey)?;
        let vk = VerifyingKey::from_bytes(&arr).map_err(|_| CryptoError::InvalidPublicKey)?;
        let ed_sig = Signature::from_slice(sig).map_err(|_| CryptoError::InvalidSignature)?;
        return vk.verify(msg, &ed_sig).map_err(|_| mismatch_err);
    }
    if pk.len() == V2_PUBKEY_LEN && pk[0] == ALG_HYBRID_P384_MLDSA65 {
        let p384_slice = &pk[1..1 + V2_P384_PUBKEY_LEN];
        if p384_slice[0] != 0x04 {
            return Err(CryptoError::InvalidPublicKey);
        }
        let p384_vk = p384::ecdsa::VerifyingKey::from_sec1_bytes(p384_slice)
            .map_err(|_| CryptoError::InvalidPublicKey)?;
        let ml_enc = EncodedVerifyingKey::<MlDsa65>::try_from(&pk[1 + V2_P384_PUBKEY_LEN..])
            .map_err(|_| CryptoError::InvalidPublicKey)?;
        let ml_vk = ml_dsa::VerifyingKey::<MlDsa65>::decode(&ml_enc);

        if sig.len() != V2_SIG_LEN || sig[0] != ALG_HYBRID_P384_MLDSA65 {
            return Err(CryptoError::InvalidSignature);
        }
        let p384_sig = p384::ecdsa::Signature::from_slice(&sig[1..1 + V2_P384_SIG_LEN])
            .map_err(|_| CryptoError::InvalidSignature)?;
        let ml_sig = ml_dsa::Signature::<MlDsa65>::try_from(&sig[1 + V2_P384_SIG_LEN..])
            .map_err(|_| CryptoError::InvalidSignature)?;

        use p384::ecdsa::signature::Verifier as _;
        if p384_vk.verify(msg, &p384_sig).is_err() {
            return Err(mismatch_err);
        }
        if !ml_vk.verify_with_context(msg, &[], &ml_sig) {
            return Err(mismatch_err);
        }
        return Ok(());
    }
    Err(CryptoError::InvalidPublicKey)
}

/// Formats a user public key as `sc_pub_<hex>` (v1) or `sc_pub2_<b64url>` (v2).
pub fn format_user_pubkey_token(pk: &[u8]) -> Result<String, CryptoError> {
    validate_public_key_bytes(pk)?;
    if is_legacy_ed25519_pubkey(pk) {
        Ok(format!("{USER_PUBKEY_PREFIX_V1}{}", hex::encode(pk)))
    } else {
        Ok(format!("{USER_PUBKEY_PREFIX_V2}{}", URL_SAFE_NO_PAD.encode(pk)))
    }
}

/// Formats an operator public key as `sc_op_pub_<hex>` (v1) or `sc_op_pub2_<b64url>` (v2).
pub fn format_operator_pubkey_token(pk: &[u8]) -> Result<String, CryptoError> {
    validate_public_key_bytes(pk)?;
    if is_legacy_ed25519_pubkey(pk) {
        Ok(format!("{OPERATOR_PUBKEY_PREFIX_V1}{}", hex::encode(pk)))
    } else {
        Ok(format!("{OPERATOR_PUBKEY_PREFIX_V2}{}", URL_SAFE_NO_PAD.encode(pk)))
    }
}

/// Parses a `sc_pub_`, `sc_pub2_`, `sc_op_pub_`, `sc_op_pub2_`, or raw hex/base64 public key string.
pub fn parse_pubkey_token(raw: &str) -> Result<Vec<u8>, CryptoError> {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed
        .strip_prefix(USER_PUBKEY_PREFIX_V2)
        .or_else(|| trimmed.strip_prefix(OPERATOR_PUBKEY_PREFIX_V2))
    {
        let decoded = URL_SAFE_NO_PAD
            .decode(rest.trim().trim_end_matches('='))
            .map_err(|_| CryptoError::InvalidPublicKey)?;
        if is_legacy_ed25519_pubkey(&decoded) {
            return Err(CryptoError::InvalidPublicKey);
        }
        validate_public_key_bytes(&decoded)?;
        return Ok(decoded);
    }
    if let Some(rest) = trimmed
        .strip_prefix(USER_PUBKEY_PREFIX_V1)
        .or_else(|| trimmed.strip_prefix(OPERATOR_PUBKEY_PREFIX_V1))
    {
        let rest = rest.trim();
        if let Ok(b) = hex::decode(rest) {
            if b.len() == 32 {
                validate_public_key_bytes(&b)?;
                return Ok(b);
            }
        }
        for engine in [&URL_SAFE_NO_PAD, &URL_SAFE, &STANDARD_NO_PAD, &STANDARD] {
            if let Ok(b) = engine.decode(rest) {
                if b.len() == 32 {
                    validate_public_key_bytes(&b)?;
                    return Ok(b);
                }
            }
        }
        return Err(CryptoError::InvalidPublicKey);
    }
    if let Ok(b) = hex::decode(trimmed) {
        if validate_public_key_bytes(&b).is_ok() {
            return Ok(b);
        }
    }
    for engine in [&URL_SAFE_NO_PAD, &URL_SAFE, &STANDARD_NO_PAD, &STANDARD] {
        if let Ok(b) = engine.decode(trimmed) {
            if validate_public_key_bytes(&b).is_ok() {
                return Ok(b);
            }
        }
    }
    Err(CryptoError::InvalidPublicKey)
}

/// Derives a deterministic `user_id` string (`sc_u_<hex16>`).
/// Legacy 32-byte Ed25519 keys keep raw prefix slicing (`pubkey[:16]`) for backwards parity;
/// v2 keys hash `SHA-256("sshcast-user-id-v2\0" || pubkey)[:16]` so version/curve prefixes do not cost entropy.
pub fn derive_user_id(user_pubkey: &[u8]) -> String {
    if user_pubkey.len() == 32 {
        return format!("sc_u_{}", hex::encode(&user_pubkey[..16]));
    }
    let mut h = Sha256::new();
    h.update(b"sshcast-user-id-v2\x00");
    h.update(user_pubkey);
    let digest = h.finalize();
    format!("sc_u_{}", hex::encode(&digest[..16]))
}

fn append_u8(buf: &mut Vec<u8>, v: u8) {
    buf.push(v);
}

fn append_u32(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_be_bytes());
}

fn append_u64(buf: &mut Vec<u8>, v: u64) {
    buf.extend_from_slice(&v.to_be_bytes());
}

fn append_bytes(buf: &mut Vec<u8>, data: &[u8]) {
    append_u32(buf, data.len() as u32);
    buf.extend_from_slice(data);
}

fn append_str(buf: &mut Vec<u8>, s: &str) {
    append_bytes(buf, s.as_bytes());
}

/// Returns the deterministic canonical byte representation of a `UserCert`.
pub fn canonical_user_cert_bytes(c: &UserCert) -> Vec<u8> {
    let domain = if is_legacy_ed25519_pubkey(&c.operator_pubkey) {
        DOMAIN_USER_CERT
    } else {
        DOMAIN_USER_CERT_V2
    };
    let mut buf = Vec::with_capacity(256 + c.user_pubkey.len() + c.operator_pubkey.len());
    buf.extend_from_slice(domain);
    append_str(&mut buf, &c.user_id);
    append_bytes(&mut buf, &c.user_pubkey);
    append_bytes(&mut buf, &c.operator_pubkey);
    append_u64(&mut buf, c.issued_at_unix_sec);
    append_u64(&mut buf, c.expires_at_unix_sec);
    buf
}

/// Signs `cert` in-place using the swarm operator's `IdentitySigningKey`.
pub fn sign_user_cert(cert: &mut UserCert, operator_signing_key: &IdentitySigningKey) {
    cert.operator_pubkey = operator_signing_key.public_key_bytes();
    if cert.user_id.is_empty() && !cert.user_pubkey.is_empty() {
        cert.user_id = derive_user_id(&cert.user_pubkey);
    }
    let msg = canonical_user_cert_bytes(cert);
    cert.operator_signature = operator_signing_key.sign(&msg);
}

/// Verifies a `UserCert`'s structure, optional expected `user_pubkey`, expiration, and operator signature.
pub fn verify_user_cert(
    cert: &UserCert,
    expected_user_pubkey: &[u8],
    now_unix_sec: u64,
) -> Result<(), CryptoError> {
    validate_public_key_bytes(&cert.user_pubkey)?;
    validate_public_key_bytes(&cert.operator_pubkey)?;

    if cert.user_id.is_empty() {
        return Err(CryptoError::EmptyIdentity);
    }
    if !expected_user_pubkey.is_empty() && cert.user_pubkey.as_slice() != expected_user_pubkey {
        return Err(CryptoError::UserCertPubkeyMismatch);
    }
    if cert.expires_at_unix_sec > 0 && now_unix_sec > cert.expires_at_unix_sec {
        return Err(CryptoError::UserCertExpired);
    }

    let msg = canonical_user_cert_bytes(cert);
    verify_signature_bytes_with_err(
        &cert.operator_pubkey,
        &msg,
        &cert.operator_signature,
        CryptoError::InvalidUserCertSignature,
    )
}

/// Returns the deterministic canonical byte representation of a `NodeGrant`.
/// When `user_enc_pubkey` is present, uses `DOMAIN_NODE_GRANT_V3` and binds `user_enc_pubkey` into the signature.
pub fn canonical_node_grant_bytes(g: &NodeGrant) -> Vec<u8> {
    let domain = if !g.user_enc_pubkey.is_empty() {
        DOMAIN_NODE_GRANT_V3
    } else if is_legacy_ed25519_pubkey(&g.user_pubkey) {
        DOMAIN_NODE_GRANT
    } else {
        DOMAIN_NODE_GRANT_V2
    };
    let mut buf = Vec::with_capacity(
        256 + g.user_pubkey.len() + g.node_pubkey.len() + g.user_enc_pubkey.len(),
    );
    buf.extend_from_slice(domain);
    append_str(&mut buf, &g.user_id);
    append_bytes(&mut buf, &g.user_pubkey);
    append_str(&mut buf, &g.node_id);
    append_u32(&mut buf, g.role as u32);
    append_bytes(&mut buf, &g.node_pubkey);
    append_u64(&mut buf, g.issued_at_unix_sec);
    append_u64(&mut buf, g.expires_at_unix_sec);
    if !g.user_enc_pubkey.is_empty() {
        append_bytes(&mut buf, &g.user_enc_pubkey);
    }
    buf
}

/// Returns the deterministic canonical byte representation of a `NodeAuth`.
pub fn canonical_node_auth_bytes(a: &NodeAuth) -> Vec<u8> {
    let node_pk = a
        .grant
        .as_ref()
        .map(|g| g.node_pubkey.as_slice())
        .unwrap_or(&[]);
    let domain = if is_legacy_ed25519_pubkey(node_pk) {
        DOMAIN_NODE_AUTH
    } else {
        DOMAIN_NODE_AUTH_V2
    };
    let mut buf = Vec::with_capacity(160);
    buf.extend_from_slice(domain);
    let grant_sig = a
        .grant
        .as_ref()
        .map(|g| g.user_signature.as_slice())
        .unwrap_or(&[]);
    append_bytes(&mut buf, grant_sig);
    append_u64(&mut buf, a.timestamp_unix_ms);
    append_bytes(&mut buf, &a.nonce);
    buf
}

/// Returns the deterministic canonical byte representation of a `SignRequest`.
/// When `encrypted_payload` is present (v3 E2EE), signs only outer metadata + ciphertext envelope.
pub fn canonical_sign_request_bytes(r: &SignRequest) -> Vec<u8> {
    let relay_grant_sig = r
        .relay_grant
        .as_ref()
        .map(|g| g.user_signature.as_slice())
        .unwrap_or(&[]);

    if let Some(enc) = &r.encrypted_payload {
        let mut buf = Vec::with_capacity(
            256 + r.key_tag.len() + enc.kem_encapsulation.len() + enc.nonce.len() + enc.ciphertext.len(),
        );
        buf.extend_from_slice(DOMAIN_SIGN_REQUEST_V3);
        append_str(&mut buf, &r.request_id);
        append_u64(&mut buf, r.timestamp_unix_ms);
        append_bytes(&mut buf, &r.key_tag);
        append_u32(&mut buf, enc.version);
        append_bytes(&mut buf, &enc.kem_encapsulation);
        append_bytes(&mut buf, &enc.nonce);
        append_bytes(&mut buf, &enc.ciphertext);
        append_bytes(&mut buf, relay_grant_sig);
        return buf;
    }

    let relay_pk = r
        .relay_grant
        .as_ref()
        .map(|g| g.node_pubkey.as_slice())
        .unwrap_or(&[]);
    let domain = if is_legacy_ed25519_pubkey(relay_pk) {
        DOMAIN_SIGN_REQUEST
    } else {
        DOMAIN_SIGN_REQUEST_V2
    };
    let mut buf = Vec::with_capacity(512);
    buf.extend_from_slice(domain);
    append_str(&mut buf, &r.request_id);
    append_u64(&mut buf, r.timestamp_unix_ms);
    append_bytes(&mut buf, &r.key_blob);
    append_bytes(&mut buf, &r.data);
    append_u32(&mut buf, r.flags);

    if let Some(pc) = &r.process_context {
        append_str(&mut buf, &pc.hostname);
        append_u32(&mut buf, pc.uid);
        append_u32(&mut buf, pc.pid);
        append_str(&mut buf, &pc.comm);
        append_str(&mut buf, &pc.cmdline);
        append_str(&mut buf, &pc.cwd);
        append_u32(&mut buf, pc.ancestors.len() as u32);
        for anc in &pc.ancestors {
            append_u32(&mut buf, anc.pid);
            append_str(&mut buf, &anc.comm);
            append_str(&mut buf, &anc.cmdline);
        }
    } else {
        append_str(&mut buf, "");
        append_u32(&mut buf, 0);
        append_u32(&mut buf, 0);
        append_str(&mut buf, "");
        append_str(&mut buf, "");
        append_str(&mut buf, "");
        append_u32(&mut buf, 0);
    }

    if let Some(sc) = &r.ssh_auth_context {
        append_u8(&mut buf, u8::from(sc.is_userauth_request));
        append_str(&mut buf, &sc.target_username);
        append_str(&mut buf, &sc.service_name);
        append_str(&mut buf, &sc.pubkey_algorithm);
        append_bytes(&mut buf, &sc.session_id);
    } else {
        append_u8(&mut buf, 0);
        append_str(&mut buf, "");
        append_str(&mut buf, "");
        append_str(&mut buf, "");
        append_bytes(&mut buf, &[]);
    }

    append_bytes(&mut buf, relay_grant_sig);
    buf
}

/// Returns the deterministic canonical byte representation of a v3 E2EE `SignResponse`.
pub fn canonical_sign_response_bytes(r: &SignResponse) -> Vec<u8> {
    let mut buf = Vec::with_capacity(256);
    buf.extend_from_slice(DOMAIN_SIGN_RESPONSE_V3);
    append_str(&mut buf, &r.request_id);
    if let Some(enc) = &r.encrypted_payload {
        append_u32(&mut buf, enc.version);
        append_bytes(&mut buf, &enc.kem_encapsulation);
        append_bytes(&mut buf, &enc.nonce);
        append_bytes(&mut buf, &enc.ciphertext);
    } else {
        append_u32(&mut buf, 0);
        append_bytes(&mut buf, &[]);
        append_bytes(&mut buf, &[]);
        append_bytes(&mut buf, &[]);
    }
    let client_grant_sig = r
        .client_grant
        .as_ref()
        .map(|g| g.user_signature.as_slice())
        .unwrap_or(&[]);
    append_bytes(&mut buf, client_grant_sig);
    buf
}

/// Returns the deterministic canonical byte representation of a v3 E2EE `RelayZellijStatus`.
pub fn canonical_relay_zellij_status_bytes(s: &RelayZellijStatus) -> Vec<u8> {
    let mut buf = Vec::with_capacity(256);
    buf.extend_from_slice(DOMAIN_ZELLIJ_STATUS_V3);
    append_str(&mut buf, &s.node_id);
    append_u64(&mut buf, s.updated_at_unix_ms);
    if let Some(enc) = &s.encrypted_status {
        append_u32(&mut buf, enc.version);
        append_bytes(&mut buf, &enc.kem_encapsulation);
        append_bytes(&mut buf, &enc.nonce);
        append_bytes(&mut buf, &enc.ciphertext);
    } else {
        append_u32(&mut buf, 0);
        append_bytes(&mut buf, &[]);
        append_bytes(&mut buf, &[]);
        append_bytes(&mut buf, &[]);
    }
    let relay_grant_sig = s
        .relay_grant
        .as_ref()
        .map(|g| g.user_signature.as_slice())
        .unwrap_or(&[]);
    append_bytes(&mut buf, relay_grant_sig);
    buf
}

/// Returns the canonical byte transcript signed by the User Root key for `POST /api/v1/account/delete`.
pub fn canonical_delete_account_bytes(
    user_pubkey: &[u8],
    timestamp_unix_ms: u64,
    nonce: &[u8],
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(DOMAIN_DELETE_ACCOUNT_V1.len() + user_pubkey.len() + nonce.len() + 24);
    buf.extend_from_slice(DOMAIN_DELETE_ACCOUNT_V1);
    append_bytes(&mut buf, user_pubkey);
    append_u64(&mut buf, timestamp_unix_ms);
    append_bytes(&mut buf, nonce);
    buf
}

/// Signs `grant` in-place using the user's root `IdentitySigningKey`.
pub fn sign_node_grant(grant: &mut NodeGrant, user_signing_key: &IdentitySigningKey) {
    let pubkey_bytes = user_signing_key.public_key_bytes();
    grant.user_pubkey = pubkey_bytes.clone();
    if grant.user_id.is_empty() {
        grant.user_id = derive_user_id(&pubkey_bytes);
    }
    let msg = canonical_node_grant_bytes(grant);
    grant.user_signature = user_signing_key.sign(&msg);
}

/// Verifies a `NodeGrant`'s structure, optional `user_enc_pubkey`, expiration, and user signature (plus embedded `UserCert` if present).
pub fn verify_node_grant(grant: &NodeGrant, now_unix_sec: u64) -> Result<(), CryptoError> {
    validate_public_key_bytes(&grant.user_pubkey)?;
    validate_public_key_bytes(&grant.node_pubkey)?;
    if !grant.user_enc_pubkey.is_empty() {
        validate_hybrid_kem_pubkey(&grant.user_enc_pubkey)
            .map_err(|_| CryptoError::InvalidUserEncPubkey)?;
    }

    if grant.user_id.is_empty() || grant.node_id.is_empty() {
        return Err(CryptoError::EmptyIdentity);
    }
    if grant.role == NodeRole::Unspecified as i32 {
        return Err(CryptoError::UnspecifiedRole);
    }
    if grant.expires_at_unix_sec > 0 && now_unix_sec > grant.expires_at_unix_sec {
        return Err(CryptoError::GrantExpired);
    }

    let msg = canonical_node_grant_bytes(grant);
    verify_signature_bytes_with_err(
        &grant.user_pubkey,
        &msg,
        &grant.user_signature,
        CryptoError::InvalidGrantSignature,
    )?;
    if let Some(cert) = &grant.user_cert {
        verify_user_cert(cert, &grant.user_pubkey, now_unix_sec)?;
    }
    Ok(())
}

/// Signs a `NodeAuth` in-place using the node's `IdentitySigningKey`.
pub fn sign_node_auth(
    auth: &mut NodeAuth,
    node_signing_key: &IdentitySigningKey,
) -> Result<(), CryptoError> {
    if auth.grant.is_none() {
        return Err(CryptoError::MissingGrant);
    }
    let msg = canonical_node_auth_bytes(auth);
    auth.node_signature = node_signing_key.sign(&msg);
    Ok(())
}

/// Creates and signs a fresh `NodeAuth` token with an explicit nonce.
pub fn create_node_auth_with_nonce(
    grant: NodeGrant,
    node_signing_key: &IdentitySigningKey,
    timestamp_unix_ms: u64,
    nonce: Vec<u8>,
) -> Result<NodeAuth, CryptoError> {
    let mut auth = NodeAuth {
        grant: Some(grant),
        timestamp_unix_ms,
        nonce,
        node_signature: Vec::new(),
    };
    sign_node_auth(&mut auth, node_signing_key)?;
    Ok(auth)
}

/// Creates and signs a fresh `NodeAuth` token with a random 16-byte nonce.
#[cfg(not(target_arch = "wasm32"))]
pub fn create_node_auth(
    grant: NodeGrant,
    node_signing_key: &IdentitySigningKey,
    timestamp_unix_ms: u64,
) -> Result<NodeAuth, CryptoError> {
    let mut nonce = vec![0u8; 16];
    rand::thread_rng().fill_bytes(&mut nonce);
    create_node_auth_with_nonce(grant, node_signing_key, timestamp_unix_ms, nonce)
}

/// Verifies a `NodeAuth` token including its embedded `NodeGrant`, role, timestamp skew, and signature.
pub fn verify_node_auth(
    auth: &NodeAuth,
    expected_role: Option<NodeRole>,
    now_unix_ms: u64,
    max_skew_ms: u64,
) -> Result<(), CryptoError> {
    let grant = auth.grant.as_ref().ok_or(CryptoError::MissingGrant)?;
    verify_node_grant(grant, now_unix_ms / 1000)?;

    if let Some(role) = expected_role {
        if role != NodeRole::Unspecified && grant.role != role as i32 {
            return Err(CryptoError::RoleMismatch {
                got: grant.role,
                expected: role as i32,
            });
        }
    }

    validate_public_key_bytes(&grant.node_pubkey)?;

    if max_skew_ms > 0 && now_unix_ms > 0 && max_skew_ms != u64::MAX {
        let diff = now_unix_ms.abs_diff(auth.timestamp_unix_ms);
        if diff > max_skew_ms {
            return Err(CryptoError::AuthTimestampSkew);
        }
    }

    let msg = canonical_node_auth_bytes(auth);
    verify_signature_bytes_with_err(
        &grant.node_pubkey,
        &msg,
        &auth.node_signature,
        CryptoError::InvalidNodeAuthSignature,
    )
}

/// Signs a `SignRequest` in-place using the relay's `IdentitySigningKey`.
pub fn sign_sign_request(
    req: &mut SignRequest,
    relay_signing_key: &IdentitySigningKey,
) -> Result<(), CryptoError> {
    if req.relay_grant.is_none() {
        return Err(CryptoError::MissingGrant);
    }
    let msg = canonical_sign_request_bytes(req);
    req.relay_signature = relay_signing_key.sign(&msg);
    Ok(())
}

/// Verifies a `SignRequest` end-to-end against its `relay_grant`.
/// For v3 E2EE requests (`encrypted_payload` present), verifies the envelope structure and rejects any populated plaintext fields.
pub fn verify_sign_request(req: &SignRequest, now_unix_sec: u64) -> Result<(), CryptoError> {
    let grant = req.relay_grant.as_ref().ok_or(CryptoError::MissingGrant)?;
    verify_node_grant(grant, now_unix_sec)?;

    if grant.role != NodeRole::Relay as i32 {
        return Err(CryptoError::RoleMismatch {
            got: grant.role,
            expected: NodeRole::Relay as i32,
        });
    }

    if let Some(enc) = &req.encrypted_payload {
        if !req.key_blob.is_empty()
            || !req.data.is_empty()
            || req.flags != 0
            || req.process_context.is_some()
            || req.ssh_auth_context.is_some()
        {
            return Err(CryptoError::PlaintextFieldProhibited);
        }
        if req.key_tag.len() != KEY_TAG_LEN {
            return Err(CryptoError::InvalidKeyTag);
        }
        validate_encrypted_envelope(enc, true).map_err(|_| CryptoError::InvalidEncryptedPayload)?;
    } else if let Some(pc) = &req.process_context {
        if pc.hostname != grant.node_id {
            return Err(CryptoError::HostnameMismatch {
                hostname: pc.hostname.clone(),
                node_id: grant.node_id.clone(),
            });
        }
    }

    validate_public_key_bytes(&grant.node_pubkey)?;

    let msg = canonical_sign_request_bytes(req);
    verify_signature_bytes_with_err(
        &grant.node_pubkey,
        &msg,
        &req.relay_signature,
        CryptoError::InvalidRelaySignature,
    )
}

/// Verifies a v3 E2EE `SignRequest`, requiring `encrypted_payload` and `user_enc_pubkey`.
pub fn verify_sign_request_e2ee(req: &SignRequest, now_unix_sec: u64) -> Result<(), CryptoError> {
    if req.encrypted_payload.is_none() {
        return Err(CryptoError::InvalidEncryptedPayload);
    }
    let grant = req.relay_grant.as_ref().ok_or(CryptoError::MissingGrant)?;
    if grant.user_enc_pubkey.is_empty() {
        return Err(CryptoError::InvalidUserEncPubkey);
    }
    verify_sign_request(req, now_unix_sec)
}

/// Signs a v3 E2EE `SignResponse` in-place using the workstation's `IdentitySigningKey`.
pub fn sign_sign_response(
    resp: &mut SignResponse,
    client_signing_key: &IdentitySigningKey,
) -> Result<(), CryptoError> {
    if resp.client_grant.is_none() {
        return Err(CryptoError::MissingGrant);
    }
    if resp.encrypted_payload.is_none() {
        return Err(CryptoError::InvalidEncryptedPayload);
    }
    let msg = canonical_sign_response_bytes(resp);
    resp.client_signature = client_signing_key.sign(&msg);
    Ok(())
}

/// Verifies a v3 E2EE `SignResponse` against its `client_grant` and rejects plaintext fields.
pub fn verify_sign_response(resp: &SignResponse, now_unix_sec: u64) -> Result<(), CryptoError> {
    let grant = resp.client_grant.as_ref().ok_or(CryptoError::MissingGrant)?;
    verify_node_grant(grant, now_unix_sec)?;
    if grant.role != NodeRole::Client as i32 {
        return Err(CryptoError::RoleMismatch {
            got: grant.role,
            expected: NodeRole::Client as i32,
        });
    }
    if grant.user_enc_pubkey.is_empty() {
        return Err(CryptoError::InvalidUserEncPubkey);
    }
    if resp.approved || !resp.signature_blob.is_empty() || !resp.error_message.is_empty() {
        return Err(CryptoError::PlaintextFieldProhibited);
    }
    let enc = resp
        .encrypted_payload
        .as_ref()
        .ok_or(CryptoError::InvalidEncryptedPayload)?;
    validate_encrypted_envelope(enc, true).map_err(|_| CryptoError::InvalidEncryptedPayload)?;
    let msg = canonical_sign_response_bytes(resp);
    verify_signature_bytes_with_err(
        &grant.node_pubkey,
        &msg,
        &resp.client_signature,
        CryptoError::InvalidClientSignature,
    )
}

/// Signs a v3 E2EE `RelayZellijStatus` in-place using the relay's `IdentitySigningKey`.
pub fn sign_relay_zellij_status(
    status: &mut RelayZellijStatus,
    relay_signing_key: &IdentitySigningKey,
) -> Result<(), CryptoError> {
    if status.relay_grant.is_none() {
        return Err(CryptoError::MissingGrant);
    }
    if status.encrypted_status.is_none() {
        return Err(CryptoError::InvalidEncryptedPayload);
    }
    let msg = canonical_relay_zellij_status_bytes(status);
    status.relay_signature = relay_signing_key.sign(&msg);
    Ok(())
}

/// Verifies a v3 E2EE `RelayZellijStatus` against its `relay_grant` and rejects plaintext session lists.
pub fn verify_relay_zellij_status(
    status: &RelayZellijStatus,
    now_unix_sec: u64,
) -> Result<(), CryptoError> {
    let grant = status.relay_grant.as_ref().ok_or(CryptoError::MissingGrant)?;
    verify_node_grant(grant, now_unix_sec)?;
    if grant.role != NodeRole::Relay as i32 {
        return Err(CryptoError::RoleMismatch {
            got: grant.role,
            expected: NodeRole::Relay as i32,
        });
    }
    if grant.node_id != status.node_id {
        return Err(CryptoError::HostnameMismatch {
            hostname: status.node_id.clone(),
            node_id: grant.node_id.clone(),
        });
    }
    if !status.sessions.is_empty() || status.zellij_enabled {
        return Err(CryptoError::PlaintextFieldProhibited);
    }
    let enc = status
        .encrypted_status
        .as_ref()
        .ok_or(CryptoError::InvalidEncryptedPayload)?;
    validate_encrypted_envelope(enc, true).map_err(|_| CryptoError::InvalidEncryptedPayload)?;
    let msg = canonical_relay_zellij_status_bytes(status);
    verify_signature_bytes_with_err(
        &grant.node_pubkey,
        &msg,
        &status.relay_signature,
        CryptoError::InvalidRelaySignature,
    )
}

/// Builds the canonical byte string signed by `ZellijTunnelFrame.sender_signature`.
pub fn canonical_zellij_frame_bytes(frame: &ZellijTunnelFrame) -> Vec<u8> {
    let node_pk = frame
        .sender_grant
        .as_ref()
        .map(|g| g.node_pubkey.as_slice())
        .unwrap_or(&[]);
    let domain = if is_legacy_ed25519_pubkey(node_pk) {
        DOMAIN_ZELLIJ_FRAME
    } else {
        DOMAIN_ZELLIJ_FRAME_V2
    };
    let mut buf = Vec::with_capacity(256 + frame.payload.len());
    buf.extend_from_slice(domain);
    if let Some(g) = &frame.sender_grant {
        append_bytes(&mut buf, &g.user_signature);
    } else {
        append_bytes(&mut buf, &[]);
    }
    append_str(&mut buf, &frame.tunnel_id);
    append_str(&mut buf, &frame.relay_node_id);
    append_str(&mut buf, &frame.client_node_id);
    append_u32(&mut buf, frame.frame_type as u32);
    append_bytes(&mut buf, &frame.payload);
    buf
}

/// Signs a `ZellijTunnelFrame` in-place using the sender node's `IdentitySigningKey`.
pub fn sign_zellij_tunnel_frame(
    frame: &mut ZellijTunnelFrame,
    node_signing_key: &IdentitySigningKey,
) -> Result<(), CryptoError> {
    if frame.sender_grant.is_none() {
        return Err(CryptoError::MissingGrant);
    }
    let msg = canonical_zellij_frame_bytes(frame);
    frame.sender_signature = node_signing_key.sign(&msg);
    Ok(())
}

/// Verifies a `ZellijTunnelFrame` end-to-end against its `sender_grant` and checks that
/// the sender's `user_pubkey` matches `expected_user_pubkey` and its role matches `expected_role`.
pub fn verify_zellij_tunnel_frame(
    frame: &ZellijTunnelFrame,
    expected_role: NodeRole,
    expected_user_pubkey: &[u8],
    now_unix_sec: u64,
) -> Result<(), CryptoError> {
    let grant = frame.sender_grant.as_ref().ok_or(CryptoError::MissingGrant)?;
    verify_node_grant(grant, now_unix_sec)?;

    if grant.role != expected_role as i32 {
        return Err(CryptoError::RoleMismatch {
            got: grant.role,
            expected: expected_role as i32,
        });
    }

    if !expected_user_pubkey.is_empty() && grant.user_pubkey.as_slice() != expected_user_pubkey {
        return Err(CryptoError::InvalidGrantSignature);
    }

    let expected_node_id = match expected_role {
        NodeRole::Relay => &frame.relay_node_id,
        NodeRole::Client => &frame.client_node_id,
        NodeRole::Unspecified => &grant.node_id,
    };
    if &grant.node_id != expected_node_id {
        return Err(CryptoError::HostnameMismatch {
            hostname: expected_node_id.clone(),
            node_id: grant.node_id.clone(),
        });
    }

    validate_public_key_bytes(&grant.node_pubkey)?;

    let msg = canonical_zellij_frame_bytes(frame);
    verify_signature_bytes_with_err(
        &grant.node_pubkey,
        &msg,
        &frame.sender_signature,
        CryptoError::InvalidRelaySignature,
    )
}

use crate::e2ee::{
    chacha20_poly1305_open_in_place, chacha20_poly1305_seal_in_place, hkdf_sha256_expand_32,
    hkdf_sha256_extract, zellij_frame_aad, E2eeError, HybridKemKeypair, AEAD_NONCE_LEN,
    AEAD_TAG_LEN, HYBRID_KEM_SHARED_SECRET_LEN,
};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use p384::elliptic_curve::zeroize::Zeroizing;
#[cfg(not(target_arch = "wasm32"))]
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

pub const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;
pub const STUN_BINDING_REQUEST: u16 = 0x0001;
pub const STUN_BINDING_RESPONSE: u16 = 0x0101;
pub const STUN_ATTR_MAPPED_ADDRESS: u16 = 0x0001;
pub const STUN_ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;

pub const ZELLIJ_DIR_C2R: u8 = 0x01;
pub const ZELLIJ_DIR_R2C: u8 = 0x02;

pub const MAX_P2P_AEAD_FRAME_LEN: usize = 65536;

pub const DEFAULT_STUN_SERVERS: &[&str] = &[
    "stun.cloudflare.com:3478",
    "stun.l.google.com:19302",
];

/// Carried in signed `ZELLIJ_FRAME_TYPE_OPEN` payload (client -> relay).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ZellijOpenInit {
    /// Client's ephemeral 1282-byte Hybrid ECDH P-384 + ML-KEM-768 public key.
    pub client_eph_kem_pubkey_b64: String,
    /// Client's 32-byte random tunnel salt.
    pub client_salt_b64: String,
}

impl ZellijOpenInit {
    pub fn to_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).unwrap_or_default()
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        serde_json::from_slice(bytes).ok()
    }
}

/// Carried in signed `ZELLIJ_FRAME_TYPE_OPEN_ACK` payload (relay -> client).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ZellijOpenAck {
    /// Relay's 1186-byte Hybrid KEM encapsulation to `client_eph_kem_pubkey_b64`.
    pub relay_kem_encapsulation_b64: String,
    /// Relay's 32-byte random tunnel salt.
    pub relay_salt_b64: String,
}

impl ZellijOpenAck {
    pub fn to_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).unwrap_or_default()
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        serde_json::from_slice(bytes).ok()
    }
}

/// Derives directional `ChaCha20-Poly1305` keys `(c2r_key, r2c_key)` for a relayed Zellij tunnel.
#[allow(clippy::too_many_arguments)]
pub fn derive_zellij_tunnel_keys(
    tunnel_id: &str,
    client_node_id: &str,
    relay_node_id: &str,
    shared_secret: &[u8; HYBRID_KEM_SHARED_SECRET_LEN],
    open_sig: &[u8],
    ack_sig: &[u8],
    client_salt: &[u8],
    relay_salt: &[u8],
) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    let mut salt = Vec::with_capacity(client_salt.len() + relay_salt.len() + 32);
    salt.extend_from_slice(b"sshcast-zellij-tunnel-v3");
    salt.extend_from_slice(client_salt);
    salt.extend_from_slice(relay_salt);

    let prk = hkdf_sha256_extract(&salt, shared_secret);
    let c2r = hkdf_sha256_expand_32(
        &prk,
        &[
            b"c2r-key",
            tunnel_id.as_bytes(),
            client_node_id.as_bytes(),
            relay_node_id.as_bytes(),
            open_sig,
            ack_sig,
        ],
    );
    let r2c = hkdf_sha256_expand_32(
        &prk,
        &[
            b"r2c-key",
            tunnel_id.as_bytes(),
            client_node_id.as_bytes(),
            relay_node_id.as_bytes(),
            open_sig,
            ack_sig,
        ],
    );
    (c2r, r2c)
}

#[inline]
pub fn zellij_seq_nonce(dir_byte: u8, seq: u64) -> [u8; AEAD_NONCE_LEN] {
    let mut nonce = [0u8; AEAD_NONCE_LEN];
    nonce[0] = dir_byte;
    nonce[4..12].copy_from_slice(&seq.to_le_bytes());
    nonce
}

pub fn seal_zellij_tunnel_frame(
    key: &[u8; 32],
    tunnel_id: &str,
    frame_type: i32,
    dir_byte: u8,
    seq: u64,
    plaintext: &[u8],
) -> Vec<u8> {
    let nonce = zellij_seq_nonce(dir_byte, seq);
    let aad = zellij_frame_aad(tunnel_id, frame_type, dir_byte, seq);
    let mut buf = plaintext.to_vec();
    chacha20_poly1305_seal_in_place(key, &nonce, &aad, &mut buf);
    buf
}

pub fn open_zellij_tunnel_frame(
    key: &[u8; 32],
    tunnel_id: &str,
    frame_type: i32,
    dir_byte: u8,
    seq: u64,
    ciphertext: &[u8],
) -> Result<Vec<u8>, E2eeError> {
    let nonce = zellij_seq_nonce(dir_byte, seq);
    let aad = zellij_frame_aad(tunnel_id, frame_type, dir_byte, seq);
    let mut buf = ciphertext.to_vec();
    let pt_len = chacha20_poly1305_open_in_place(key, &nonce, &aad, &mut buf)?.len();
    buf.truncate(pt_len);
    Ok(buf)
}

/// Carried inside signed `ZellijTunnelFrame.payload` for `P2P_OFFER` (client -> relay).
/// Uses an ephemeral Hybrid P-384 + ML-KEM-768 public key; no plaintext secrets cross the coordinator.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct P2pEndpointHandshake {
    pub tcp_candidates: Vec<String>,
    pub udp_candidates: Vec<String>,
    pub eph_kem_pubkey_b64: String,
}

impl P2pEndpointHandshake {
    pub fn new(
        tcp_candidates: Vec<String>,
        udp_candidates: Vec<String>,
        eph_kem_pubkey: &[u8],
    ) -> Self {
        Self {
            tcp_candidates,
            udp_candidates,
            eph_kem_pubkey_b64: URL_SAFE_NO_PAD.encode(eph_kem_pubkey),
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).unwrap_or_default()
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        serde_json::from_slice(bytes).ok()
    }
}

/// Inner candidate list encrypted inside `P2pAnswerHandshake`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct P2pCandidatesPayload {
    pub tcp_candidates: Vec<String>,
    pub udp_candidates: Vec<String>,
}

/// Carried inside signed `ZellijTunnelFrame.payload` for `P2P_ANSWER` (relay -> client).
/// Relay encapsulates to the client's `eph_kem_pubkey_b64` and encrypts its own network candidates.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct P2pAnswerHandshake {
    pub kem_encapsulation_b64: String,
    pub nonce_b64: String,
    pub encrypted_candidates_b64: String,
}

impl P2pAnswerHandshake {
    pub fn to_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).unwrap_or_default()
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        serde_json::from_slice(bytes).ok()
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn seal_from_offer(
        tunnel_id: &str,
        offer: &P2pEndpointHandshake,
        offer_sig: &[u8],
        relay_candidates: &P2pCandidatesPayload,
    ) -> Result<(Self, Zeroizing<[u8; 32]>), E2eeError> {
        let eph_pub = URL_SAFE_NO_PAD
            .decode(offer.eph_kem_pubkey_b64.trim_end_matches('='))
            .map_err(|_| E2eeError::InvalidKemPublicKey)?;
        let (encap, shared_secret) = crate::e2ee::hybrid_kem_encapsulate(&eph_pub)?;
        let master_key = derive_p2p_master_key(tunnel_id, &shared_secret, offer_sig, &encap);
        let cand_key = derive_p2p_candidates_key(&master_key);
        let mut nonce = [0u8; AEAD_NONCE_LEN];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let aad = p2p_candidates_aad(tunnel_id, &encap);
        let mut buf = serde_json::to_vec(relay_candidates).unwrap_or_default();
        chacha20_poly1305_seal_in_place(&cand_key, &nonce, &aad, &mut buf);
        Ok((
            Self {
                kem_encapsulation_b64: URL_SAFE_NO_PAD.encode(&encap),
                nonce_b64: URL_SAFE_NO_PAD.encode(nonce),
                encrypted_candidates_b64: URL_SAFE_NO_PAD.encode(&buf),
            },
            master_key,
        ))
    }

    pub fn open_with_offer_key(
        &self,
        tunnel_id: &str,
        offer_keypair: &HybridKemKeypair,
        offer_sig: &[u8],
    ) -> Result<(P2pCandidatesPayload, Zeroizing<[u8; 32]>), E2eeError> {
        let encap = URL_SAFE_NO_PAD
            .decode(self.kem_encapsulation_b64.trim_end_matches('='))
            .map_err(|_| E2eeError::InvalidKemEncapsulation)?;
        let nonce_vec = URL_SAFE_NO_PAD
            .decode(self.nonce_b64.trim_end_matches('='))
            .map_err(|_| E2eeError::InvalidNonceLength)?;
        let nonce: [u8; AEAD_NONCE_LEN] = nonce_vec
            .as_slice()
            .try_into()
            .map_err(|_| E2eeError::InvalidNonceLength)?;
        let mut ct = URL_SAFE_NO_PAD
            .decode(self.encrypted_candidates_b64.trim_end_matches('='))
            .map_err(|_| E2eeError::CiphertextTooShort)?;

        let shared_secret = offer_keypair.decapsulate(&encap)?;
        let master_key = derive_p2p_master_key(tunnel_id, &shared_secret, offer_sig, &encap);
        let cand_key = derive_p2p_candidates_key(&master_key);
        let aad = p2p_candidates_aad(tunnel_id, &encap);
        let pt = chacha20_poly1305_open_in_place(&cand_key, &nonce, &aad, &mut ct)?;
        let payload: P2pCandidatesPayload =
            serde_json::from_slice(pt).map_err(|_| E2eeError::AuthenticationFailed)?;
        Ok((payload, master_key))
    }
}

pub fn derive_p2p_master_key(
    tunnel_id: &str,
    shared_secret: &[u8; HYBRID_KEM_SHARED_SECRET_LEN],
    offer_sig: &[u8],
    kem_encapsulation: &[u8],
) -> Zeroizing<[u8; 32]> {
    let prk = hkdf_sha256_extract(b"sshcast-zellij-p2p-v3", shared_secret);
    hkdf_sha256_expand_32(
        &prk,
        &[b"p2p-master", tunnel_id.as_bytes(), offer_sig, kem_encapsulation],
    )
}

fn derive_p2p_candidates_key(master_key: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let prk = hkdf_sha256_extract(b"sshcast-zellij-p2p-cand-v3", master_key);
    hkdf_sha256_expand_32(&prk, &[b"candidates"])
}

fn p2p_candidates_aad(tunnel_id: &str, encap: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(32 + tunnel_id.len() + encap.len());
    aad.extend_from_slice(b"sshcast-p2p-candidates-v3\x00");
    aad.extend_from_slice(&(tunnel_id.len() as u32).to_be_bytes());
    aad.extend_from_slice(tunnel_id.as_bytes());
    aad.extend_from_slice(encap);
    aad
}

/// Derives unique per-TCP-connection mutual auth tokens and directional AEAD keys:
/// `(c2r_auth, r2c_auth, c2r_aead_key, r2c_aead_key)`.
/// Mixing fresh 32-byte connection salts from both peers guarantees no key/nonce reuse across connections.
pub fn derive_p2p_connection_keys(
    p2p_master_key: &[u8; 32],
    client_conn_salt: &[u8; 32],
    relay_conn_salt: &[u8; 32],
) -> (
    Zeroizing<[u8; 32]>,
    Zeroizing<[u8; 32]>,
    Zeroizing<[u8; 32]>,
    Zeroizing<[u8; 32]>,
) {
    let mut salt = [0u8; 64];
    salt[..32].copy_from_slice(client_conn_salt);
    salt[32..].copy_from_slice(relay_conn_salt);
    let prk = hkdf_sha256_extract(&salt, p2p_master_key);
    (
        hkdf_sha256_expand_32(&prk, &[b"c2r-auth"]),
        hkdf_sha256_expand_32(&prk, &[b"r2c-auth"]),
        hkdf_sha256_expand_32(&prk, &[b"c2r-aead"]),
        hkdf_sha256_expand_32(&prk, &[b"r2c-aead"]),
    )
}

/// Stateful per-direction framed `ChaCha20-Poly1305` AEAD codec for direct P2P TCP streams.
/// Wire format: `[u32 BE len][ciphertext || 16-byte tag]` with strictly monotonic `u64` sequence nonce.
pub struct P2pAeadStreamState {
    key: Zeroizing<[u8; 32]>,
    dir_byte: u8,
    seq: u64,
}

impl P2pAeadStreamState {
    pub fn new(key: [u8; 32], dir_byte: u8) -> Self {
        Self {
            key: Zeroizing::new(key),
            dir_byte,
            seq: 0,
        }
    }

    pub fn seal_frame(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, E2eeError> {
        if plaintext.len() > MAX_P2P_AEAD_FRAME_LEN {
            return Err(E2eeError::CiphertextTooShort);
        }
        let seq = self.seq;
        self.seq = self.seq.checked_add(1).ok_or(E2eeError::AuthenticationFailed)?;
        let nonce = zellij_seq_nonce(self.dir_byte, seq);
        let mut aad = [0u8; 9];
        aad[0] = self.dir_byte;
        aad[1..9].copy_from_slice(&seq.to_le_bytes());

        let mut ct = plaintext.to_vec();
        chacha20_poly1305_seal_in_place(&self.key, &nonce, &aad, &mut ct);
        let mut framed = Vec::with_capacity(4 + ct.len());
        framed.extend_from_slice(&(ct.len() as u32).to_be_bytes());
        framed.extend_from_slice(&ct);
        Ok(framed)
    }

    pub fn open_frame(&mut self, ct_with_tag: &[u8]) -> Result<Vec<u8>, E2eeError> {
        if ct_with_tag.len() < AEAD_TAG_LEN
            || ct_with_tag.len() > MAX_P2P_AEAD_FRAME_LEN + AEAD_TAG_LEN
        {
            return Err(E2eeError::CiphertextTooShort);
        }
        let seq = self.seq;
        self.seq = self.seq.checked_add(1).ok_or(E2eeError::AuthenticationFailed)?;
        let nonce = zellij_seq_nonce(self.dir_byte, seq);
        let mut aad = [0u8; 9];
        aad[0] = self.dir_byte;
        aad[1..9].copy_from_slice(&seq.to_le_bytes());

        let mut buf = ct_with_tag.to_vec();
        let pt_len = chacha20_poly1305_open_in_place(&self.key, &nonce, &aad, &mut buf)?.len();
        buf.truncate(pt_len);
        Ok(buf)
    }
}

/// Builds a 20-byte RFC 5389 STUN Binding Request packet and returns `(packet, transaction_id)`.
#[cfg(not(target_arch = "wasm32"))]
pub fn build_stun_binding_request() -> ([u8; 20], [u8; 12]) {
    let mut tx_id = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut tx_id);

    let mut pkt = [0u8; 20];
    pkt[0..2].copy_from_slice(&STUN_BINDING_REQUEST.to_be_bytes());
    pkt[2..4].copy_from_slice(&0u16.to_be_bytes());
    pkt[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    pkt[8..20].copy_from_slice(&tx_id);
    (pkt, tx_id)
}

/// Parses an RFC 5389 STUN Binding Response packet and extracts the reflexive `SocketAddr`.
pub fn parse_stun_binding_response(pkt: &[u8], expected_tx_id: &[u8; 12]) -> Option<SocketAddr> {
    if pkt.len() < 20 {
        return None;
    }
    let msg_type = u16::from_be_bytes([pkt[0], pkt[1]]);
    let msg_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    let cookie = u32::from_be_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]);
    if msg_type != STUN_BINDING_RESPONSE || cookie != STUN_MAGIC_COOKIE {
        return None;
    }
    if &pkt[8..20] != expected_tx_id {
        return None;
    }
    if pkt.len() < 20 + msg_len {
        return None;
    }

    let mut attrs = &pkt[20..20 + msg_len];
    let mut mapped_fallback: Option<SocketAddr> = None;

    while attrs.len() >= 4 {
        let attr_type = u16::from_be_bytes([attrs[0], attrs[1]]);
        let attr_len = u16::from_be_bytes([attrs[2], attrs[3]]) as usize;
        attrs = &attrs[4..];
        if attrs.len() < attr_len {
            break;
        }
        let val = &attrs[..attr_len];
        let padded_len = (attr_len + 3) & !3;
        attrs = &attrs[padded_len.min(attrs.len())..];

        if attr_type == STUN_ATTR_XOR_MAPPED_ADDRESS {
            if let Some(addr) = parse_stun_address_attr(val, true, expected_tx_id) {
                return Some(addr);
            }
        } else if attr_type == STUN_ATTR_MAPPED_ADDRESS && mapped_fallback.is_none() {
            mapped_fallback = parse_stun_address_attr(val, false, expected_tx_id);
        }
    }

    mapped_fallback
}

fn parse_stun_address_attr(
    val: &[u8],
    xor: bool,
    tx_id: &[u8; 12],
) -> Option<SocketAddr> {
    if val.len() < 4 {
        return None;
    }
    let family = val[1];
    let raw_port = u16::from_be_bytes([val[2], val[3]]);
    let port = if xor {
        raw_port ^ ((STUN_MAGIC_COOKIE >> 16) as u16)
    } else {
        raw_port
    };

    match family {
        0x01 => {
            if val.len() < 8 {
                return None;
            }
            let raw_ip = u32::from_be_bytes([val[4], val[5], val[6], val[7]]);
            let ip_u32 = if xor {
                raw_ip ^ STUN_MAGIC_COOKIE
            } else {
                raw_ip
            };
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip_u32)), port))
        }
        0x02 => {
            if val.len() < 20 {
                return None;
            }
            let mut ip_bytes = [0u8; 16];
            ip_bytes.copy_from_slice(&val[4..20]);
            if xor {
                let cookie_bytes = STUN_MAGIC_COOKIE.to_be_bytes();
                for i in 0..4 {
                    ip_bytes[i] ^= cookie_bytes[i];
                }
                for i in 0..12 {
                    ip_bytes[4 + i] ^= tx_id[i];
                }
            }
            Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(ip_bytes)), port))
        }
        _ => None,
    }
}

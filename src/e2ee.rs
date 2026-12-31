use crate::v1::EncryptedEnvelope;
use ml_kem::array::Array;
use ml_kem::kem::{Decapsulate, KeyExport};
use ml_kem::{
    B32 as MlKemB32, Ciphertext as MlKemCiphertext, DecapsulationKey, EncapsulationKey,
    Key as MlKemKey, MlKem768, Seed as MlKemSeed,
};
use p384::elliptic_curve::sec1::ToSec1Point;
use p384::elliptic_curve::zeroize::{Zeroize, Zeroizing};
#[cfg(not(target_arch = "wasm32"))]
use rand::RngCore;
use sha2::{Digest, Sha256, Sha512};
use subtle::ConstantTimeEq;
use thiserror::Error;

pub const E2EE_VERSION_V3: u32 = 3;
pub const KEM_ALG_HYBRID_P384_MLKEM768: u8 = 0x02;
pub const HYBRID_KEM_P384_PUB_LEN: usize = 97;
pub const HYBRID_KEM_MLKEM768_EK_LEN: usize = 1184;
pub const HYBRID_KEM_MLKEM768_CT_LEN: usize = 1088;
pub const HYBRID_KEM_PUBKEY_LEN: usize = 1 + HYBRID_KEM_P384_PUB_LEN + HYBRID_KEM_MLKEM768_EK_LEN; // 1282
pub const HYBRID_KEM_ENCAP_LEN: usize = 1 + HYBRID_KEM_P384_PUB_LEN + HYBRID_KEM_MLKEM768_CT_LEN; // 1186
pub const HYBRID_KEM_SHARED_SECRET_LEN: usize = 32 + 48; // 80
pub const AEAD_NONCE_LEN: usize = 12;
pub const AEAD_TAG_LEN: usize = 16;
pub const KEY_TAG_LEN: usize = 32;
pub const SYMMETRIC_KEY_LEN: usize = 32;

const DOMAIN_USER_ENC_SALT: &[u8] = b"sshcast-user-enc-v3";
const DOMAIN_IDENTITIES_AAD: &[u8] = b"sshcast-identities-v3\x00";
const DOMAIN_SIGN_REQ_AAD: &[u8] = b"sshcast-sign-req-v3\x00";
const DOMAIN_SIGN_RESP_AAD: &[u8] = b"sshcast-sign-resp-v3\x00";
const DOMAIN_ZELLIJ_STATUS_AAD: &[u8] = b"sshcast-zellij-status-v3\x00";
const DOMAIN_ZELLIJ_FRAME_AAD: &[u8] = b"sshcast-zellij-frame-v3\x00";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum E2eeError {
    #[error("invalid hybrid KEM public key (expected {HYBRID_KEM_PUBKEY_LEN} bytes with tag 0x02)")]
    InvalidKemPublicKey,
    #[error("invalid hybrid KEM encapsulation (expected {HYBRID_KEM_ENCAP_LEN} bytes with tag 0x02)")]
    InvalidKemEncapsulation,
    #[error("invalid encrypted envelope version {0} (expected {E2EE_VERSION_V3})")]
    InvalidEnvelopeVersion(u32),
    #[error("invalid AEAD nonce length (expected {AEAD_NONCE_LEN} bytes)")]
    InvalidNonceLength,
    #[error("AEAD ciphertext shorter than authentication tag")]
    CiphertextTooShort,
    #[error("AEAD authentication tag verification failed")]
    AuthenticationFailed,
    #[error("unexpected KEM encapsulation on symmetric envelope")]
    UnexpectedKemEncapsulation,
    #[error("invalid HKDF output length")]
    InvalidHkdfLength,
}

#[inline]
fn append_u8(buf: &mut Vec<u8>, v: u8) {
    buf.push(v);
}

#[inline]
fn append_u32(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_be_bytes());
}

#[inline]
fn append_u64(buf: &mut Vec<u8>, v: u64) {
    buf.extend_from_slice(&v.to_be_bytes());
}

#[inline]
fn append_bytes(buf: &mut Vec<u8>, data: &[u8]) {
    append_u32(buf, data.len() as u32);
    buf.extend_from_slice(data);
}

#[inline]
fn append_str(buf: &mut Vec<u8>, s: &str) {
    append_bytes(buf, s.as_bytes());
}

pub fn hmac_sha256_slices(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut k_block = Zeroizing::new([0u8; 64]);
    if key.len() > 64 {
        let hashed: [u8; 32] = Sha256::digest(key).into();
        k_block[..32].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = Zeroizing::new([0x36u8; 64]);
    let mut opad = Zeroizing::new([0x5cu8; 64]);
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(&*ipad);
    for part in parts {
        inner.update(part);
    }
    let inner_digest = Zeroizing::new(<[u8; 32]>::from(inner.finalize()));

    let mut outer = Sha256::new();
    outer.update(&*opad);
    outer.update(&*inner_digest);
    outer.finalize().into()
}

pub fn hkdf_sha256_extract(salt: &[u8], ikm: &[u8]) -> Zeroizing<[u8; 32]> {
    let zero_salt = [0u8; 32];
    let effective_salt = if salt.is_empty() { &zero_salt[..] } else { salt };
    Zeroizing::new(hmac_sha256_slices(effective_salt, &[ikm]))
}

pub fn hkdf_sha256_expand_32(prk: &[u8; 32], info_parts: &[&[u8]]) -> Zeroizing<[u8; 32]> {
    let mut parts: Vec<&[u8]> = Vec::with_capacity(info_parts.len() + 1);
    parts.extend_from_slice(info_parts);
    parts.push(&[1u8]);
    Zeroizing::new(hmac_sha256_slices(prk, &parts))
}

pub fn hkdf_sha256_expand(
    prk: &[u8; 32],
    info_parts: &[&[u8]],
    out: &mut [u8],
) -> Result<(), E2eeError> {
    if out.len() > 255 * 32 {
        return Err(E2eeError::InvalidHkdfLength);
    }
    let mut prev = Zeroizing::new([0u8; 32]);
    let mut counter = 1u8;
    for chunk in out.chunks_mut(32) {
        let ctr = [counter];
        let mut parts: Vec<&[u8]> = Vec::with_capacity(info_parts.len() + 2);
        if counter > 1 {
            parts.push(&*prev);
        }
        parts.extend_from_slice(info_parts);
        parts.push(&ctr);
        *prev = hmac_sha256_slices(prk, &parts);
        chunk.copy_from_slice(&prev[..chunk.len()]);
        counter = counter.wrapping_add(1);
    }
    Ok(())
}

#[inline]
fn chacha_qr(x: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    x[a] = x[a].wrapping_add(x[b]);
    x[d] = (x[d] ^ x[a]).rotate_left(16);
    x[c] = x[c].wrapping_add(x[d]);
    x[b] = (x[b] ^ x[c]).rotate_left(12);
    x[a] = x[a].wrapping_add(x[b]);
    x[d] = (x[d] ^ x[a]).rotate_left(8);
    x[c] = x[c].wrapping_add(x[d]);
    x[b] = (x[b] ^ x[c]).rotate_left(7);
}

fn chacha20_ietf_block(key: &[u8; 32], counter: u32, nonce: &[u8; AEAD_NONCE_LEN]) -> [u8; 64] {
    let mut state = [0u32; 16];
    state[0] = 0x6170_7865;
    state[1] = 0x3320_646e;
    state[2] = 0x7962_2d32;
    state[3] = 0x6b20_6574;
    for i in 0..8 {
        state[4 + i] = u32::from_le_bytes(key[i * 4..i * 4 + 4].try_into().unwrap());
    }
    state[12] = counter;
    for i in 0..3 {
        state[13 + i] = u32::from_le_bytes(nonce[i * 4..i * 4 + 4].try_into().unwrap());
    }

    let mut x = state;
    for _ in 0..10 {
        chacha_qr(&mut x, 0, 4, 8, 12);
        chacha_qr(&mut x, 1, 5, 9, 13);
        chacha_qr(&mut x, 2, 6, 10, 14);
        chacha_qr(&mut x, 3, 7, 11, 15);
        chacha_qr(&mut x, 0, 5, 10, 15);
        chacha_qr(&mut x, 1, 6, 11, 12);
        chacha_qr(&mut x, 2, 7, 8, 13);
        chacha_qr(&mut x, 3, 4, 9, 14);
    }

    let mut out = [0u8; 64];
    for i in 0..16 {
        let word = x[i].wrapping_add(state[i]).to_le_bytes();
        out[i * 4..i * 4 + 4].copy_from_slice(&word);
    }
    state.zeroize();
    x.zeroize();
    out
}

fn chacha20_ietf_xor_in_place(
    key: &[u8; 32],
    nonce: &[u8; AEAD_NONCE_LEN],
    initial_counter: u32,
    data: &mut [u8],
) {
    let mut counter = initial_counter;
    for chunk in data.chunks_mut(64) {
        let mut ks = chacha20_ietf_block(key, counter, nonce);
        counter = counter.wrapping_add(1);
        for (b, k) in chunk.iter_mut().zip(ks.iter()) {
            *b ^= *k;
        }
        ks.zeroize();
    }
}

struct Poly1305State {
    r: [u32; 5],
    h: [u32; 5],
    pad: [u32; 4],
    buf: [u8; 16],
    buf_len: usize,
}

impl Drop for Poly1305State {
    fn drop(&mut self) {
        self.r.zeroize();
        self.h.zeroize();
        self.pad.zeroize();
        self.buf.zeroize();
    }
}

impl Poly1305State {
    fn new(otk: &[u8; 32]) -> Self {
        let mut rb = [0u8; 16];
        rb.copy_from_slice(&otk[..16]);
        rb[3] &= 15;
        rb[7] &= 15;
        rb[11] &= 15;
        rb[15] &= 15;
        rb[4] &= 252;
        rb[8] &= 252;
        rb[12] &= 252;

        let r0 = u32::from_le_bytes([rb[0], rb[1], rb[2], rb[3]]) & 0x03ff_ffff;
        let r1 = (u32::from_le_bytes([rb[3], rb[4], rb[5], rb[6]]) >> 2) & 0x03ff_ffff;
        let r2 = (u32::from_le_bytes([rb[6], rb[7], rb[8], rb[9]]) >> 4) & 0x03ff_ffff;
        let r3 = (u32::from_le_bytes([rb[9], rb[10], rb[11], rb[12]]) >> 6) & 0x03ff_ffff;
        let r4 = u32::from_le_bytes([rb[12], rb[13], rb[14], rb[15]]) >> 8;
        rb.zeroize();

        let pad = [
            u32::from_le_bytes(otk[16..20].try_into().unwrap()),
            u32::from_le_bytes(otk[20..24].try_into().unwrap()),
            u32::from_le_bytes(otk[24..28].try_into().unwrap()),
            u32::from_le_bytes(otk[28..32].try_into().unwrap()),
        ];

        Self {
            r: [r0, r1, r2, r3, r4],
            h: [0u32; 5],
            pad,
            buf: [0u8; 16],
            buf_len: 0,
        }
    }

    fn process_block(&mut self, block: &[u8; 16], hibit: u32) {
        let t0 = u32::from_le_bytes([block[0], block[1], block[2], block[3]]) & 0x03ff_ffff;
        let t1 = (u32::from_le_bytes([block[3], block[4], block[5], block[6]]) >> 2) & 0x03ff_ffff;
        let t2 = (u32::from_le_bytes([block[6], block[7], block[8], block[9]]) >> 4) & 0x03ff_ffff;
        let t3 = (u32::from_le_bytes([block[9], block[10], block[11], block[12]]) >> 6) & 0x03ff_ffff;
        let t4 = (u32::from_le_bytes([block[12], block[13], block[14], block[15]]) >> 8) | hibit;

        let h0 = u64::from(self.h[0] + t0);
        let h1 = u64::from(self.h[1] + t1);
        let h2 = u64::from(self.h[2] + t2);
        let h3 = u64::from(self.h[3] + t3);
        let h4 = u64::from(self.h[4] + t4);

        let r0 = u64::from(self.r[0]);
        let r1 = u64::from(self.r[1]);
        let r2 = u64::from(self.r[2]);
        let r3 = u64::from(self.r[3]);
        let r4 = u64::from(self.r[4]);

        let s1 = r1 * 5;
        let s2 = r2 * 5;
        let s3 = r3 * 5;
        let s4 = r4 * 5;

        let d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1;
        let mut d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2;
        let mut d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3;
        let mut d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4;
        let mut d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0;

        let mut c = (d0 >> 26) as u32;
        let mut nh0 = (d0 as u32) & 0x03ff_ffff;
        d1 += u64::from(c);
        c = (d1 >> 26) as u32;
        let mut nh1 = (d1 as u32) & 0x03ff_ffff;
        d2 += u64::from(c);
        c = (d2 >> 26) as u32;
        let nh2 = (d2 as u32) & 0x03ff_ffff;
        d3 += u64::from(c);
        c = (d3 >> 26) as u32;
        let nh3 = (d3 as u32) & 0x03ff_ffff;
        d4 += u64::from(c);
        c = (d4 >> 26) as u32;
        let nh4 = (d4 as u32) & 0x03ff_ffff;

        nh0 += c * 5;
        c = nh0 >> 26;
        nh0 &= 0x03ff_ffff;
        nh1 += c;

        self.h = [nh0, nh1, nh2, nh3, nh4];
    }

    fn update(&mut self, mut data: &[u8]) {
        if self.buf_len > 0 {
            let take = (16 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 16 {
                let block = self.buf;
                self.process_block(&block, 1 << 24);
                self.buf_len = 0;
            }
        }

        while data.len() >= 16 {
            let block: [u8; 16] = data[..16].try_into().unwrap();
            self.process_block(&block, 1 << 24);
            data = &data[16..];
        }

        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn update_pad16(&mut self, len: usize) {
        let rem = len % 16;
        if rem != 0 {
            let zeros = [0u8; 16];
            self.update(&zeros[..16 - rem]);
        }
    }

    fn finish(mut self) -> [u8; AEAD_TAG_LEN] {
        if self.buf_len > 0 {
            let mut block = [0u8; 16];
            block[..self.buf_len].copy_from_slice(&self.buf[..self.buf_len]);
            block[self.buf_len] = 1;
            self.process_block(&block, 0);
            self.buf_len = 0;
        }

        let mut h = self.h;
        let mut c = h[1] >> 26;
        h[1] &= 0x03ff_ffff;
        h[2] += c;
        c = h[2] >> 26;
        h[2] &= 0x03ff_ffff;
        h[3] += c;
        c = h[3] >> 26;
        h[3] &= 0x03ff_ffff;
        h[4] += c;
        c = h[4] >> 26;
        h[4] &= 0x03ff_ffff;
        h[0] += c * 5;
        c = h[0] >> 26;
        h[0] &= 0x03ff_ffff;
        h[1] += c;

        c = h[1] >> 26;
        h[1] &= 0x03ff_ffff;
        h[2] += c;
        c = h[2] >> 26;
        h[2] &= 0x03ff_ffff;
        h[3] += c;
        c = h[3] >> 26;
        h[3] &= 0x03ff_ffff;
        h[4] += c;

        let mut g = [0u32; 5];
        g[0] = h[0].wrapping_add(5);
        c = g[0] >> 26;
        g[0] &= 0x03ff_ffff;
        g[1] = h[1].wrapping_add(c);
        c = g[1] >> 26;
        g[1] &= 0x03ff_ffff;
        g[2] = h[2].wrapping_add(c);
        c = g[2] >> 26;
        g[2] &= 0x03ff_ffff;
        g[3] = h[3].wrapping_add(c);
        c = g[3] >> 26;
        g[3] &= 0x03ff_ffff;
        g[4] = h[4].wrapping_add(c).wrapping_sub(1 << 26);

        let mask = (g[4] >> 31).wrapping_sub(1);
        for i in 0..5 {
            h[i] = (h[i] & !mask) | (g[i] & mask);
        }

        let w0 = h[0] | (h[1] << 26);
        let w1 = (h[1] >> 6) | (h[2] << 20);
        let w2 = (h[2] >> 12) | (h[3] << 14);
        let w3 = (h[3] >> 18) | (h[4] << 8);

        let mut f = u64::from(w0) + u64::from(self.pad[0]);
        let out0 = f as u32;
        f = u64::from(w1) + u64::from(self.pad[1]) + (f >> 32);
        let out1 = f as u32;
        f = u64::from(w2) + u64::from(self.pad[2]) + (f >> 32);
        let out2 = f as u32;
        f = u64::from(w3) + u64::from(self.pad[3]) + (f >> 32);
        let out3 = f as u32;

        let mut tag = [0u8; AEAD_TAG_LEN];
        tag[0..4].copy_from_slice(&out0.to_le_bytes());
        tag[4..8].copy_from_slice(&out1.to_le_bytes());
        tag[8..12].copy_from_slice(&out2.to_le_bytes());
        tag[12..16].copy_from_slice(&out3.to_le_bytes());
        tag
    }
}

fn compute_chacha20_poly1305_tag(
    key: &[u8; 32],
    nonce: &[u8; AEAD_NONCE_LEN],
    aad: &[u8],
    ciphertext: &[u8],
) -> [u8; AEAD_TAG_LEN] {
    let mut block0 = chacha20_ietf_block(key, 0, nonce);
    let mut otk = Zeroizing::new([0u8; 32]);
    otk.copy_from_slice(&block0[..32]);
    block0.zeroize();

    let mut poly = Poly1305State::new(&otk);
    poly.update(aad);
    poly.update_pad16(aad.len());
    poly.update(ciphertext);
    poly.update_pad16(ciphertext.len());
    poly.update(&(aad.len() as u64).to_le_bytes());
    poly.update(&(ciphertext.len() as u64).to_le_bytes());
    poly.finish()
}

pub fn chacha20_poly1305_seal_in_place(
    key: &[u8; 32],
    nonce: &[u8; AEAD_NONCE_LEN],
    aad: &[u8],
    buf: &mut Vec<u8>,
) {
    chacha20_ietf_xor_in_place(key, nonce, 1, buf.as_mut_slice());
    let tag = compute_chacha20_poly1305_tag(key, nonce, aad, buf.as_slice());
    buf.extend_from_slice(&tag);
}

pub fn chacha20_poly1305_open_in_place<'a>(
    key: &[u8; 32],
    nonce: &[u8; AEAD_NONCE_LEN],
    aad: &[u8],
    buf: &'a mut [u8],
) -> Result<&'a mut [u8], E2eeError> {
    if buf.len() < AEAD_TAG_LEN {
        return Err(E2eeError::CiphertextTooShort);
    }
    let ct_len = buf.len() - AEAD_TAG_LEN;
    let (ct, tag) = buf.split_at_mut(ct_len);
    let expected_tag = compute_chacha20_poly1305_tag(key, nonce, aad, ct);
    if !bool::from(expected_tag.ct_eq(tag)) {
        return Err(E2eeError::AuthenticationFailed);
    }
    chacha20_ietf_xor_in_place(key, nonce, 1, ct);
    Ok(ct)
}

fn derive_p384_secret(domain: &[u8], seed: &[u8]) -> p384::SecretKey {
    for ctr in 0u32..u32::MAX {
        let mut h = Sha512::new();
        h.update(domain);
        h.update(ctr.to_be_bytes());
        h.update(seed);
        let digest: Zeroizing<[u8; 64]> = Zeroizing::new(h.finalize().into());
        if let Ok(sk) = p384::SecretKey::from_slice(&digest[..48]) {
            return sk;
        }
    }
    unreachable!("failed to sample valid P-384 secret scalar")
}

/// Validates that `pk` is a well-formed 1282-byte v3 Hybrid ECDH P-384 + ML-KEM-768 public key.
pub fn validate_hybrid_kem_pubkey(pk: &[u8]) -> Result<(), E2eeError> {
    if pk.len() != HYBRID_KEM_PUBKEY_LEN || pk[0] != KEM_ALG_HYBRID_P384_MLKEM768 {
        return Err(E2eeError::InvalidKemPublicKey);
    }
    let p384_slice = &pk[1..1 + HYBRID_KEM_P384_PUB_LEN];
    if p384_slice[0] != 0x04 {
        return Err(E2eeError::InvalidKemPublicKey);
    }
    p384::PublicKey::from_sec1_bytes(p384_slice).map_err(|_| E2eeError::InvalidKemPublicKey)?;
    let ek_key = MlKemKey::<EncapsulationKey<MlKem768>>::try_from(
        &pk[1 + HYBRID_KEM_P384_PUB_LEN..],
    )
    .map_err(|_| E2eeError::InvalidKemPublicKey)?;
    EncapsulationKey::<MlKem768>::new(&ek_key).map_err(|_| E2eeError::InvalidKemPublicKey)?;
    Ok(())
}

/// Validates that `env` is a well-formed v3 `EncryptedEnvelope`.
pub fn validate_encrypted_envelope(
    env: &EncryptedEnvelope,
    require_kem: bool,
) -> Result<(), E2eeError> {
    if env.version != E2EE_VERSION_V3 {
        return Err(E2eeError::InvalidEnvelopeVersion(env.version));
    }
    if env.nonce.len() != AEAD_NONCE_LEN {
        return Err(E2eeError::InvalidNonceLength);
    }
    if env.ciphertext.len() < AEAD_TAG_LEN {
        return Err(E2eeError::CiphertextTooShort);
    }
    if require_kem {
        if env.kem_encapsulation.len() != HYBRID_KEM_ENCAP_LEN
            || env.kem_encapsulation[0] != KEM_ALG_HYBRID_P384_MLKEM768
        {
            return Err(E2eeError::InvalidKemEncapsulation);
        }
    } else if !env.kem_encapsulation.is_empty() {
        return Err(E2eeError::UnexpectedKemEncapsulation);
    }
    Ok(())
}

#[derive(Clone)]
pub struct HybridKemKeypair {
    seed: Zeroizing<[u8; 32]>,
    p384_sk: p384::SecretKey,
    mlkem_dk: Box<DecapsulationKey<MlKem768>>,
    pub_blob: Vec<u8>,
}

impl std::fmt::Debug for HybridKemKeypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HybridKemKeypair")
            .field("pub_len", &self.pub_blob.len())
            .finish()
    }
}

impl HybridKemKeypair {
    pub fn from_seed_32(seed: &[u8; 32]) -> Self {
        let prk = hkdf_sha256_extract(b"sshcast-hybrid-kem-v3", seed);
        let p384_seed = hkdf_sha256_expand_32(&prk, &[b"p384-scalar"]);
        let p384_sk = derive_p384_secret(b"sshcast-hybrid-kem-v3-p384\x00", &*p384_seed);

        let mut mlkem_seed_bytes = Zeroizing::new([0u8; 64]);
        hkdf_sha256_expand(&prk, &[b"mlkem768-seed"], &mut *mlkem_seed_bytes)
            .expect("64 bytes fits HKDF");
        let mlkem_seed = Zeroizing::new(MlKemSeed::from(*mlkem_seed_bytes));
        let mlkem_dk = Box::new(DecapsulationKey::<MlKem768>::from_seed(*mlkem_seed));

        let p384_point = p384_sk.public_key().to_sec1_point(false);
        let ek_bytes = mlkem_dk.encapsulation_key().to_bytes();
        let mut pub_blob = Vec::with_capacity(HYBRID_KEM_PUBKEY_LEN);
        pub_blob.push(KEM_ALG_HYBRID_P384_MLKEM768);
        pub_blob.extend_from_slice(p384_point.as_bytes());
        pub_blob.extend_from_slice(ek_bytes.as_slice());

        Self {
            seed: Zeroizing::new(*seed),
            p384_sk,
            mlkem_dk,
            pub_blob,
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn generate() -> Self {
        let mut seed = Zeroizing::new([0u8; 32]);
        rand::rngs::OsRng.fill_bytes(&mut *seed);
        Self::from_seed_32(&seed)
    }

    pub fn seed_bytes(&self) -> &[u8; 32] {
        &self.seed
    }

    pub fn public_key_bytes(&self) -> Vec<u8> {
        self.pub_blob.clone()
    }

    pub fn public_key_slice(&self) -> &[u8] {
        &self.pub_blob
    }

    pub fn decapsulate(&self, encap: &[u8]) -> Result<Zeroizing<[u8; HYBRID_KEM_SHARED_SECRET_LEN]>, E2eeError> {
        if encap.len() != HYBRID_KEM_ENCAP_LEN || encap[0] != KEM_ALG_HYBRID_P384_MLKEM768 {
            return Err(E2eeError::InvalidKemEncapsulation);
        }
        let p384_slice = &encap[1..1 + HYBRID_KEM_P384_PUB_LEN];
        if p384_slice[0] != 0x04 {
            return Err(E2eeError::InvalidKemEncapsulation);
        }
        let peer_p384_pub =
            p384::PublicKey::from_sec1_bytes(p384_slice).map_err(|_| E2eeError::InvalidKemEncapsulation)?;
        let ct = MlKemCiphertext::<MlKem768>::try_from(&encap[1 + HYBRID_KEM_P384_PUB_LEN..])
            .map_err(|_| E2eeError::InvalidKemEncapsulation)?;

        let ss_mlkem = Zeroizing::new(self.mlkem_dk.decapsulate(&ct));
        let shared_ecdh =
            p384::ecdh::diffie_hellman(self.p384_sk.to_nonzero_scalar(), peer_p384_pub.as_affine());

        let mut ikm = Zeroizing::new([0u8; HYBRID_KEM_SHARED_SECRET_LEN]);
        ikm[..32].copy_from_slice(ss_mlkem.as_slice());
        ikm[32..].copy_from_slice(shared_ecdh.raw_secret_bytes().as_slice());
        Ok(ikm)
    }

    pub fn open_hybrid_envelope(
        &self,
        env: &EncryptedEnvelope,
        aad: &[u8],
    ) -> Result<Vec<u8>, E2eeError> {
        validate_encrypted_envelope(env, true)?;
        let ikm = self.decapsulate(&env.kem_encapsulation)?;
        let key = derive_envelope_aead_key(&ikm, &env.kem_encapsulation, aad);
        let nonce: [u8; AEAD_NONCE_LEN] = env
            .nonce
            .as_slice()
            .try_into()
            .map_err(|_| E2eeError::InvalidNonceLength)?;
        let mut buf = env.ciphertext.clone();
        let pt_len = chacha20_poly1305_open_in_place(&key, &nonce, aad, &mut buf)?.len();
        buf.truncate(pt_len);
        Ok(buf)
    }
}

pub fn hybrid_kem_encapsulate_with_entropy(
    recipient_pub: &[u8],
    eph_p384_seed: &[u8; 48],
    mlkem_m: &[u8; 32],
) -> Result<(Vec<u8>, Zeroizing<[u8; HYBRID_KEM_SHARED_SECRET_LEN]>), E2eeError> {
    if recipient_pub.len() != HYBRID_KEM_PUBKEY_LEN
        || recipient_pub[0] != KEM_ALG_HYBRID_P384_MLKEM768
    {
        return Err(E2eeError::InvalidKemPublicKey);
    }
    let p384_slice = &recipient_pub[1..1 + HYBRID_KEM_P384_PUB_LEN];
    if p384_slice[0] != 0x04 {
        return Err(E2eeError::InvalidKemPublicKey);
    }
    let peer_p384_pub =
        p384::PublicKey::from_sec1_bytes(p384_slice).map_err(|_| E2eeError::InvalidKemPublicKey)?;
    let ek_key = MlKemKey::<EncapsulationKey<MlKem768>>::try_from(
        &recipient_pub[1 + HYBRID_KEM_P384_PUB_LEN..],
    )
    .map_err(|_| E2eeError::InvalidKemPublicKey)?;
    let mlkem_ek = EncapsulationKey::<MlKem768>::new(&ek_key)
        .map_err(|_| E2eeError::InvalidKemPublicKey)?;

    let eph_p384_sk = derive_p384_secret(b"sshcast-hybrid-kem-v3-eph-p384\x00", eph_p384_seed);
    let m = Zeroizing::new(MlKemB32::from(Array::from(*mlkem_m)));
    let (ct, ss_mlkem) = mlkem_ek.encapsulate_deterministic(&m);
    let ss_mlkem = Zeroizing::new(ss_mlkem);
    let shared_ecdh =
        p384::ecdh::diffie_hellman(eph_p384_sk.to_nonzero_scalar(), peer_p384_pub.as_affine());

    let eph_point = eph_p384_sk.public_key().to_sec1_point(false);
    let mut encap = Vec::with_capacity(HYBRID_KEM_ENCAP_LEN);
    encap.push(KEM_ALG_HYBRID_P384_MLKEM768);
    encap.extend_from_slice(eph_point.as_bytes());
    encap.extend_from_slice(ct.as_slice());

    let mut ikm = Zeroizing::new([0u8; HYBRID_KEM_SHARED_SECRET_LEN]);
    ikm[..32].copy_from_slice(ss_mlkem.as_slice());
    ikm[32..].copy_from_slice(shared_ecdh.raw_secret_bytes().as_slice());
    Ok((encap, ikm))
}

#[cfg(not(target_arch = "wasm32"))]
pub fn hybrid_kem_encapsulate(
    recipient_pub: &[u8],
) -> Result<(Vec<u8>, Zeroizing<[u8; HYBRID_KEM_SHARED_SECRET_LEN]>), E2eeError> {
    let mut eph_p384_seed = Zeroizing::new([0u8; 48]);
    let mut mlkem_m = Zeroizing::new([0u8; 32]);
    rand::rngs::OsRng.fill_bytes(&mut *eph_p384_seed);
    rand::rngs::OsRng.fill_bytes(&mut *mlkem_m);
    hybrid_kem_encapsulate_with_entropy(recipient_pub, &eph_p384_seed, &mlkem_m)
}

fn derive_envelope_aead_key(
    ikm: &[u8; HYBRID_KEM_SHARED_SECRET_LEN],
    encap: &[u8],
    aad: &[u8],
) -> Zeroizing<[u8; 32]> {
    let prk = hkdf_sha256_extract(b"sshcast-envelope-v3", ikm);
    hkdf_sha256_expand_32(&prk, &[b"aead-key", encap, aad])
}

pub fn seal_hybrid_envelope_with_entropy(
    recipient_pub: &[u8],
    aad: &[u8],
    plaintext: &[u8],
    eph_p384_seed: &[u8; 48],
    mlkem_m: &[u8; 32],
    nonce: &[u8; AEAD_NONCE_LEN],
) -> Result<EncryptedEnvelope, E2eeError> {
    let (encap, ikm) = hybrid_kem_encapsulate_with_entropy(recipient_pub, eph_p384_seed, mlkem_m)?;
    let key = derive_envelope_aead_key(&ikm, &encap, aad);
    let mut buf = plaintext.to_vec();
    chacha20_poly1305_seal_in_place(&key, nonce, aad, &mut buf);
    Ok(EncryptedEnvelope {
        version: E2EE_VERSION_V3,
        kem_encapsulation: encap,
        nonce: nonce.to_vec(),
        ciphertext: buf,
    })
}

#[cfg(not(target_arch = "wasm32"))]
pub fn seal_hybrid_envelope(
    recipient_pub: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<EncryptedEnvelope, E2eeError> {
    let mut eph_p384_seed = Zeroizing::new([0u8; 48]);
    let mut mlkem_m = Zeroizing::new([0u8; 32]);
    let mut nonce = [0u8; AEAD_NONCE_LEN];
    rand::rngs::OsRng.fill_bytes(&mut *eph_p384_seed);
    rand::rngs::OsRng.fill_bytes(&mut *mlkem_m);
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    seal_hybrid_envelope_with_entropy(recipient_pub, aad, plaintext, &eph_p384_seed, &mlkem_m, &nonce)
}

pub fn seal_symmetric_envelope_with_nonce(
    key: &[u8; SYMMETRIC_KEY_LEN],
    aad: &[u8],
    plaintext: &[u8],
    nonce: &[u8; AEAD_NONCE_LEN],
) -> EncryptedEnvelope {
    let mut buf = plaintext.to_vec();
    chacha20_poly1305_seal_in_place(key, nonce, aad, &mut buf);
    EncryptedEnvelope {
        version: E2EE_VERSION_V3,
        kem_encapsulation: Vec::new(),
        nonce: nonce.to_vec(),
        ciphertext: buf,
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub fn seal_symmetric_envelope(
    key: &[u8; SYMMETRIC_KEY_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> EncryptedEnvelope {
    let mut nonce = [0u8; AEAD_NONCE_LEN];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    seal_symmetric_envelope_with_nonce(key, aad, plaintext, &nonce)
}

pub fn open_symmetric_envelope(
    key: &[u8; SYMMETRIC_KEY_LEN],
    env: &EncryptedEnvelope,
    aad: &[u8],
) -> Result<Vec<u8>, E2eeError> {
    validate_encrypted_envelope(env, false)?;
    let nonce: [u8; AEAD_NONCE_LEN] = env
        .nonce
        .as_slice()
        .try_into()
        .map_err(|_| E2eeError::InvalidNonceLength)?;
    let mut buf = env.ciphertext.clone();
    let pt_len = chacha20_poly1305_open_in_place(key, &nonce, aad, &mut buf)?.len();
    buf.truncate(pt_len);
    Ok(buf)
}

#[derive(Clone)]
pub struct UserE2eeKeys {
    pub user_enc_seed: Zeroizing<[u8; 32]>,
    pub user_enc_keypair: HybridKemKeypair,
    pub identities_key: Zeroizing<[u8; SYMMETRIC_KEY_LEN]>,
}

impl std::fmt::Debug for UserE2eeKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UserE2eeKeys")
            .field("user_enc_pub_len", &self.user_enc_keypair.pub_blob.len())
            .finish()
    }
}

/// Deterministically derives the User E2EE Hybrid KEM keypair and symmetric `identities_key`
/// from the user root signing key seed (`32`-byte v1 or `49`-byte v2).
pub fn derive_user_e2ee_keys(user_privkey_seed: &[u8]) -> UserE2eeKeys {
    let prk = hkdf_sha256_extract(DOMAIN_USER_ENC_SALT, user_privkey_seed);
    let user_enc_seed = hkdf_sha256_expand_32(&prk, &[b"user-enc-seed"]);
    let identities_key = hkdf_sha256_expand_32(&prk, &[b"identities-aead-key"]);
    let user_enc_keypair = HybridKemKeypair::from_seed_32(&user_enc_seed);
    UserE2eeKeys {
        user_enc_seed,
        user_enc_keypair,
        identities_key,
    }
}

/// Derives a blinded 32-byte HMAC-SHA256 routing tag for an SSH public key blob.
pub fn derive_key_routing_tag(
    identities_key: &[u8; SYMMETRIC_KEY_LEN],
    key_blob: &[u8],
) -> [u8; KEY_TAG_LEN] {
    let prk = hkdf_sha256_extract(DOMAIN_USER_ENC_SALT, identities_key);
    let routing_key = hkdf_sha256_expand_32(&prk, &[b"key-routing-tag"]);
    hmac_sha256_slices(&*routing_key, &[key_blob])
}

pub fn identities_aad(user_pubkey: &[u8], node_id: &str) -> Vec<u8> {
    let mut buf = Vec::with_capacity(DOMAIN_IDENTITIES_AAD.len() + user_pubkey.len() + node_id.len() + 8);
    buf.extend_from_slice(DOMAIN_IDENTITIES_AAD);
    append_bytes(&mut buf, user_pubkey);
    append_str(&mut buf, node_id);
    buf
}

pub fn sign_request_aad(
    request_id: &str,
    timestamp_unix_ms: u64,
    relay_node_id: &str,
    user_pubkey: &[u8],
    key_tag: &[u8],
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(
        DOMAIN_SIGN_REQ_AAD.len() + request_id.len() + relay_node_id.len() + user_pubkey.len() + key_tag.len() + 32,
    );
    buf.extend_from_slice(DOMAIN_SIGN_REQ_AAD);
    append_str(&mut buf, request_id);
    append_u64(&mut buf, timestamp_unix_ms);
    append_str(&mut buf, relay_node_id);
    append_bytes(&mut buf, user_pubkey);
    append_bytes(&mut buf, key_tag);
    buf
}

pub fn sign_response_aad(
    request_id: &str,
    relay_node_id: &str,
    client_node_id: &str,
    user_pubkey: &[u8],
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(
        DOMAIN_SIGN_RESP_AAD.len() + request_id.len() + relay_node_id.len() + client_node_id.len() + user_pubkey.len() + 24,
    );
    buf.extend_from_slice(DOMAIN_SIGN_RESP_AAD);
    append_str(&mut buf, request_id);
    append_str(&mut buf, relay_node_id);
    append_str(&mut buf, client_node_id);
    append_bytes(&mut buf, user_pubkey);
    buf
}

pub fn zellij_status_aad(node_id: &str, user_pubkey: &[u8], updated_at_unix_ms: u64) -> Vec<u8> {
    let mut buf = Vec::with_capacity(DOMAIN_ZELLIJ_STATUS_AAD.len() + node_id.len() + user_pubkey.len() + 24);
    buf.extend_from_slice(DOMAIN_ZELLIJ_STATUS_AAD);
    append_str(&mut buf, node_id);
    append_bytes(&mut buf, user_pubkey);
    append_u64(&mut buf, updated_at_unix_ms);
    buf
}

pub fn zellij_frame_aad(tunnel_id: &str, frame_type: i32, dir_byte: u8, seq: u64) -> Vec<u8> {
    let mut buf = Vec::with_capacity(DOMAIN_ZELLIJ_FRAME_AAD.len() + tunnel_id.len() + 20);
    buf.extend_from_slice(DOMAIN_ZELLIJ_FRAME_AAD);
    append_str(&mut buf, tunnel_id);
    append_u32(&mut buf, frame_type as u32);
    append_u8(&mut buf, dir_byte);
    append_u64(&mut buf, seq);
    buf
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hkdf_rfc5869_tc1() {
        let ikm = [0x0bu8; 22];
        let salt = hex::decode("000102030405060708090a0b0c").unwrap();
        let info = hex::decode("f0f1f2f3f4f5f6f7f8f9").unwrap();
        let prk = hkdf_sha256_extract(&salt, &ikm);
        assert_eq!(
            hex::encode(&*prk),
            "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
        );
        let mut okm = [0u8; 42];
        hkdf_sha256_expand(&prk, &[&info], &mut okm).unwrap();
        assert_eq!(
            hex::encode(okm),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
    }

    #[test]
    fn test_chacha20_poly1305_rfc8439_vector() {
        let key: [u8; 32] = hex::decode(
            "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
        )
        .unwrap()
        .try_into()
        .unwrap();
        let nonce: [u8; 12] = hex::decode("070000004041424344454647")
            .unwrap()
            .try_into()
            .unwrap();
        let aad = hex::decode("50515253c0c1c2c3c4c5c6c7").unwrap();
        let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let expected_ct = hex::decode(
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6\
             3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36\
             92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc\
             3ff4def08e4b7a9de576d26586cec64b6116",
        )
        .unwrap();
        let expected_tag = hex::decode("1ae10b594f09e26a7e902ecbd0600691").unwrap();

        let mut buf = plaintext.to_vec();
        chacha20_poly1305_seal_in_place(&key, &nonce, &aad, &mut buf);
        assert_eq!(&buf[..expected_ct.len()], expected_ct.as_slice());
        assert_eq!(&buf[expected_ct.len()..], expected_tag.as_slice());

        let opened = chacha20_poly1305_open_in_place(&key, &nonce, &aad, &mut buf).unwrap();
        assert_eq!(opened, plaintext.as_slice());

        // Tamper test
        buf[0] ^= 0x01;
        assert_eq!(
            chacha20_poly1305_open_in_place(&key, &nonce, &aad, &mut buf),
            Err(E2eeError::AuthenticationFailed)
        );
    }

    #[test]
    fn test_hybrid_kem_and_user_e2ee_envelopes() {
        let user_keys = derive_user_e2ee_keys(&[0x42; 49]);
        let pk = user_keys.user_enc_keypair.public_key_bytes();
        assert_eq!(pk.len(), HYBRID_KEM_PUBKEY_LEN);
        assert!(validate_hybrid_kem_pubkey(&pk).is_ok());

        let tag1 = derive_key_routing_tag(&user_keys.identities_key, b"ssh-ed25519-key-a");
        let tag2 = derive_key_routing_tag(&user_keys.identities_key, b"ssh-ed25519-key-b");
        assert_ne!(tag1, tag2);

        let aad = sign_request_aad("req-1", 1_750_000_000_000, "relay-1", b"user-pk", &tag1);
        let env = seal_hybrid_envelope_with_entropy(
            &pk,
            &aad,
            b"secret /proc cmdline & cwd",
            &[0x11; 48],
            &[0x22; 32],
            &[0x33; 12],
        )
        .unwrap();
        assert_eq!(env.version, E2EE_VERSION_V3);
        assert_eq!(env.kem_encapsulation.len(), HYBRID_KEM_ENCAP_LEN);

        let pt = user_keys.user_enc_keypair.open_hybrid_envelope(&env, &aad).unwrap();
        assert_eq!(pt, b"secret /proc cmdline & cwd");

        // Wrong AAD fails authentication
        assert_eq!(
            user_keys.user_enc_keypair.open_hybrid_envelope(&env, b"wrong-aad"),
            Err(E2eeError::AuthenticationFailed)
        );

        // Symmetric envelope roundtrip
        let id_aad = identities_aad(b"user-pk", "laptop");
        let sym_env = seal_symmetric_envelope_with_nonce(
            &user_keys.identities_key,
            &id_aad,
            b"pubkey-list",
            &[0x44; 12],
        );
        let sym_pt = open_symmetric_envelope(&user_keys.identities_key, &sym_env, &id_aad).unwrap();
        assert_eq!(sym_pt, b"pubkey-list");
        assert!(open_symmetric_envelope(&user_keys.identities_key, &sym_env, b"bad").is_err());
    }
}

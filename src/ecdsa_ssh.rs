use crate::rsa_ssh::read_asn1_tag_and_value;
use crate::ssh::{
    decode_ssh_mpint_fixed, read_bytes, read_string, write_ssh_bytes, write_ssh_mpint,
    write_ssh_string, SshKeyError,
};
use p384::ecdsa::signature::{Signer as _, Verifier as _};
use p384::elliptic_curve::zeroize::Zeroizing;
#[cfg(not(target_arch = "wasm32"))]
use rand::rngs::OsRng;
#[cfg(not(target_arch = "wasm32"))]
use rand::RngCore;
use sha2::{Digest, Sha512};

// SEC1 / PKCS#8 namedCurve OIDs (DER value bytes)
const OID_SECP256R1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]; // 1.2.840.10045.3.1.7
const OID_SECP384R1: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22]; // 1.3.132.0.34
const OID_SECP521R1: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x23]; // 1.3.132.0.35

#[derive(Clone)]
pub(crate) enum EcdsaPrivateKey {
    P384(p384::ecdsa::SigningKey),
    P521(p521::ecdsa::SigningKey),
}

impl EcdsaPrivateKey {
    pub fn key_type(&self) -> &'static str {
        match self {
            Self::P384(_) => "ecdsa-sha2-nistp384",
            Self::P521(_) => "ecdsa-sha2-nistp521",
        }
    }

    pub fn curve_name(&self) -> &'static str {
        match self {
            Self::P384(_) => "nistp384",
            Self::P521(_) => "nistp521",
        }
    }

    /// Deterministically derives a P-384 signing key from >= 48 bytes of caller entropy
    /// via rejection sampling (zero modulo bias, WASM-safe).
    pub fn from_p384_seed(seed: &[u8]) -> Result<Self, SshKeyError> {
        if seed.len() < 48 {
            return Err(SshKeyError::InvalidFormat(format!(
                "ECDSA P-384 seed too short ({} bytes, expected >= 48)",
                seed.len()
            )));
        }
        for ctr in 0u32.. {
            let mut hasher = Sha512::new();
            hasher.update(b"sshcast-ecdsa-keygen-v1\0nistp384\0");
            hasher.update(seed);
            hasher.update(ctr.to_be_bytes());
            let digest: Zeroizing<[u8; 64]> = Zeroizing::new(hasher.finalize().into());
            if let Ok(sk) = p384::ecdsa::SigningKey::from_slice(&digest[..48]) {
                return Ok(Self::P384(sk));
            }
        }
        unreachable!("exhausted u32 counter during P-384 key derivation")
    }

    /// Deterministically derives a P-521 signing key from >= 66 bytes of caller entropy
    /// via rejection sampling (zero modulo bias, WASM-safe).
    pub fn from_p521_seed(seed: &[u8]) -> Result<Self, SshKeyError> {
        if seed.len() < 66 {
            return Err(SshKeyError::InvalidFormat(format!(
                "ECDSA P-521 seed too short ({} bytes, expected >= 66)",
                seed.len()
            )));
        }
        let mut scalar_buf = Zeroizing::new([0u8; 66]);
        for ctr in 0u32.. {
            let mut h0 = Sha512::new();
            h0.update(b"sshcast-ecdsa-keygen-v1\0nistp521\0");
            h0.update(seed);
            h0.update(ctr.to_be_bytes());
            h0.update([0u8]);
            let d0: Zeroizing<[u8; 64]> = Zeroizing::new(h0.finalize().into());

            let mut h1 = Sha512::new();
            h1.update(b"sshcast-ecdsa-keygen-v1\0nistp521\0");
            h1.update(seed);
            h1.update(ctr.to_be_bytes());
            h1.update([1u8]);
            let d1: Zeroizing<[u8; 64]> = Zeroizing::new(h1.finalize().into());

            scalar_buf[..64].copy_from_slice(&*d0);
            scalar_buf[64..66].copy_from_slice(&d1[..2]);
            // P-521 order is 521 bits (top byte has at most bit 0 set).
            scalar_buf[0] &= 0x01;

            if let Ok(sk) = p521::ecdsa::SigningKey::from_slice(&*scalar_buf) {
                return Ok(Self::P521(sk));
            }
        }
        unreachable!("exhausted u32 counter during P-521 key derivation")
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn generate_p384() -> Self {
        let mut seed = Zeroizing::new([0u8; 64]);
        OsRng.fill_bytes(&mut *seed);
        Self::from_p384_seed(&*seed).expect("P-384 keygen from 64 random bytes cannot fail")
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn generate_p521() -> Self {
        let mut seed = Zeroizing::new([0u8; 80]);
        OsRng.fill_bytes(&mut *seed);
        Self::from_p521_seed(&*seed).expect("P-521 keygen from 80 random bytes cannot fail")
    }

    fn public_sec1_uncompressed(&self) -> Vec<u8> {
        match self {
            Self::P384(sk) => sk.verifying_key().to_sec1_point(false).as_bytes().to_vec(),
            Self::P521(sk) => sk.verifying_key().to_sec1_point(false).as_bytes().to_vec(),
        }
    }

    /// Encodes the RFC 5656 SSH public key blob: `string key_type || string curve_name || string Q`.
    pub fn public_key_blob(&self) -> Vec<u8> {
        let q = self.public_sec1_uncompressed();
        let mut blob = Vec::with_capacity(4 + 19 + 4 + 8 + 4 + q.len());
        write_ssh_string(&mut blob, self.key_type());
        write_ssh_string(&mut blob, self.curve_name());
        write_ssh_bytes(&mut blob, &q);
        blob
    }

    /// Appends OpenSSH `openssh-key-v1\0` private key fields (`key_type` already precedes or is written here).
    pub fn write_openssh_private_fields(&self, buf: &mut Vec<u8>, comment: &str) {
        write_ssh_string(buf, self.key_type());
        write_ssh_string(buf, self.curve_name());
        let q = self.public_sec1_uncompressed();
        write_ssh_bytes(buf, &q);
        match self {
            Self::P384(sk) => {
                let d = Zeroizing::new(sk.to_bytes());
                write_ssh_mpint(buf, d.as_slice());
            }
            Self::P521(sk) => {
                let d = Zeroizing::new(sk.to_bytes());
                write_ssh_mpint(buf, d.as_slice());
            }
        }
        write_ssh_string(buf, comment);
    }

    /// Signs `data` according to RFC 5656 Section 3.1.2 (`string alg || string (mpint r || mpint s)`).
    pub fn sign_ssh_data(&self, data: &[u8]) -> Result<Vec<u8>, SshKeyError> {
        let mut inner = Vec::new();
        match self {
            Self::P384(sk) => {
                let sig: p384::ecdsa::Signature = sk.sign(data);
                let (r, s) = sig.split_bytes();
                write_ssh_mpint(&mut inner, r.as_slice());
                write_ssh_mpint(&mut inner, s.as_slice());
            }
            Self::P521(sk) => {
                let sig: p521::ecdsa::Signature = sk.sign(data);
                let (r, s) = sig.split_bytes();
                write_ssh_mpint(&mut inner, r.as_slice());
                write_ssh_mpint(&mut inner, s.as_slice());
            }
        }
        let mut sig_blob = Vec::with_capacity(4 + 19 + 4 + inner.len());
        write_ssh_string(&mut sig_blob, self.key_type());
        write_ssh_bytes(&mut sig_blob, &inner);
        Ok(sig_blob)
    }

    /// Verifies an RFC 5656 signature (`algo` + inner `mpint r || mpint s`) against `data`.
    pub fn verify_ssh_signature(
        &self,
        data: &[u8],
        algo: &str,
        raw_sig: &[u8],
    ) -> Result<(), SshKeyError> {
        if algo != self.key_type() {
            return Err(SshKeyError::SignatureVerificationFailed(format!(
                "unexpected ECDSA signature algorithm '{algo}' (expected '{}')",
                self.key_type()
            )));
        }
        let mut cur = raw_sig;
        let r_raw = read_bytes(&mut cur).ok_or_else(|| {
            SshKeyError::SignatureVerificationFailed("truncated ECDSA signature r".to_string())
        })?;
        let s_raw = read_bytes(&mut cur).ok_or_else(|| {
            SshKeyError::SignatureVerificationFailed("truncated ECDSA signature s".to_string())
        })?;
        if !cur.is_empty() {
            return Err(SshKeyError::SignatureVerificationFailed(
                "trailing bytes in ECDSA signature blob".to_string(),
            ));
        }

        match self {
            Self::P384(sk) => {
                let r = decode_ssh_mpint_fixed::<48>(r_raw).map_err(|e| {
                    SshKeyError::SignatureVerificationFailed(format!("invalid P-384 r: {e}"))
                })?;
                let s = decode_ssh_mpint_fixed::<48>(s_raw).map_err(|e| {
                    SshKeyError::SignatureVerificationFailed(format!("invalid P-384 s: {e}"))
                })?;
                let mut rs = [0u8; 96];
                rs[..48].copy_from_slice(&r);
                rs[48..].copy_from_slice(&s);
                let sig = p384::ecdsa::Signature::from_slice(&rs).map_err(|e| {
                    SshKeyError::SignatureVerificationFailed(format!("invalid P-384 sig: {e}"))
                })?;
                sk.verifying_key()
                    .verify(data, &sig)
                    .map_err(|e| SshKeyError::SignatureVerificationFailed(e.to_string()))
            }
            Self::P521(sk) => {
                let r = decode_ssh_mpint_fixed::<66>(r_raw).map_err(|e| {
                    SshKeyError::SignatureVerificationFailed(format!("invalid P-521 r: {e}"))
                })?;
                let s = decode_ssh_mpint_fixed::<66>(s_raw).map_err(|e| {
                    SshKeyError::SignatureVerificationFailed(format!("invalid P-521 s: {e}"))
                })?;
                let mut rs = [0u8; 132];
                rs[..66].copy_from_slice(&r);
                rs[66..].copy_from_slice(&s);
                let sig = p521::ecdsa::Signature::from_slice(&rs).map_err(|e| {
                    SshKeyError::SignatureVerificationFailed(format!("invalid P-521 sig: {e}"))
                })?;
                sk.verifying_key()
                    .verify(data, &sig)
                    .map_err(|e| SshKeyError::SignatureVerificationFailed(e.to_string()))
            }
        }
    }
}

pub(crate) fn parse_openssh_ecdsa_private_fields(
    key_type: &str,
    cursor: &mut &[u8],
) -> Result<(EcdsaPrivateKey, String), SshKeyError> {
    let expected_curve = match key_type {
        "ecdsa-sha2-nistp384" => "nistp384",
        "ecdsa-sha2-nistp521" => "nistp521",
        _ => return Err(SshKeyError::UnsupportedKeyType(key_type.to_string())),
    };

    let curve_name = read_string(cursor)
        .ok_or_else(|| SshKeyError::InvalidFormat("truncated ecdsa curve_name".to_string()))?;
    if curve_name != expected_curve {
        return Err(SshKeyError::InvalidFormat(format!(
            "ecdsa curve_name '{curve_name}' does not match key type '{key_type}'"
        )));
    }
    let q_sec1 = read_bytes(cursor)
        .ok_or_else(|| SshKeyError::InvalidFormat("truncated ecdsa public point Q".to_string()))?;
    let d_mpint = read_bytes(cursor)
        .ok_or_else(|| SshKeyError::InvalidFormat("truncated ecdsa scalar d".to_string()))?;
    let comment = read_string(cursor)
        .ok_or_else(|| SshKeyError::InvalidFormat("truncated ecdsa comment".to_string()))?;

    let key = match key_type {
        "ecdsa-sha2-nistp384" => {
            let d = Zeroizing::new(decode_ssh_mpint_fixed::<48>(d_mpint)?);
            let sk = p384::ecdsa::SigningKey::from_slice(&*d).map_err(|_| {
                SshKeyError::InvalidFormat("invalid P-384 private scalar".to_string())
            })?;
            if sk.verifying_key().to_sec1_point(false).as_bytes() != q_sec1 {
                return Err(SshKeyError::InvalidFormat(
                    "ecdsa P-384 public point Q does not match private scalar".to_string(),
                ));
            }
            EcdsaPrivateKey::P384(sk)
        }
        "ecdsa-sha2-nistp521" => {
            let d = Zeroizing::new(decode_ssh_mpint_fixed::<66>(d_mpint)?);
            let sk = p521::ecdsa::SigningKey::from_slice(&*d).map_err(|_| {
                SshKeyError::InvalidFormat("invalid P-521 private scalar".to_string())
            })?;
            if sk.verifying_key().to_sec1_point(false).as_bytes() != q_sec1 {
                return Err(SshKeyError::InvalidFormat(
                    "ecdsa P-521 public point Q does not match private scalar".to_string(),
                ));
            }
            EcdsaPrivateKey::P521(sk)
        }
        _ => unreachable!(),
    };

    Ok((key, comment))
}

/// Parses a SEC1 `ECPrivateKey` DER structure, optionally paired with an outer PKCS#8 `namedCurve` OID.
pub(crate) fn parse_sec1_ec_der(
    der: &[u8],
    outer_curve_oid: Option<&[u8]>,
) -> Result<EcdsaPrivateKey, SshKeyError> {
    let mut cur = der;
    let mut seq = read_asn1_tag_and_value(&mut cur, 0x30)
        .ok_or_else(|| SshKeyError::InvalidFormat("invalid SEC1 ECPrivateKey SEQUENCE".to_string()))?;
    let version = read_asn1_tag_and_value(&mut seq, 0x02)
        .ok_or_else(|| SshKeyError::InvalidFormat("invalid SEC1 ECPrivateKey version".to_string()))?;
    if version != [1] {
        return Err(SshKeyError::InvalidFormat(
            "unsupported SEC1 ECPrivateKey version".to_string(),
        ));
    }
    let priv_octets = read_asn1_tag_and_value(&mut seq, 0x04).ok_or_else(|| {
        SshKeyError::InvalidFormat("invalid SEC1 ECPrivateKey privateKey".to_string())
    })?;

    let mut inner_curve_oid: Option<&[u8]> = None;
    let mut pub_sec1: Option<&[u8]> = None;

    while !seq.is_empty() {
        match seq[0] {
            0xa0 => {
                let mut ctx0 = read_asn1_tag_and_value(&mut seq, 0xa0).ok_or_else(|| {
                    SshKeyError::InvalidFormat("invalid SEC1 [0] ECParameters".to_string())
                })?;
                let oid = read_asn1_tag_and_value(&mut ctx0, 0x06).ok_or_else(|| {
                    SshKeyError::InvalidFormat("invalid SEC1 namedCurve OID".to_string())
                })?;
                inner_curve_oid = Some(oid);
            }
            0xa1 => {
                let mut ctx1 = read_asn1_tag_and_value(&mut seq, 0xa1).ok_or_else(|| {
                    SshKeyError::InvalidFormat("invalid SEC1 [1] publicKey".to_string())
                })?;
                let bits = read_asn1_tag_and_value(&mut ctx1, 0x03).ok_or_else(|| {
                    SshKeyError::InvalidFormat("invalid SEC1 publicKey BIT STRING".to_string())
                })?;
                if bits.len() < 2 || bits[0] != 0 {
                    return Err(SshKeyError::InvalidFormat(
                        "invalid SEC1 publicKey BIT STRING padding".to_string(),
                    ));
                }
                pub_sec1 = Some(&bits[1..]);
            }
            _ => {
                return Err(SshKeyError::InvalidFormat(
                    "unexpected tag in SEC1 ECPrivateKey".to_string(),
                ));
            }
        }
    }

    let curve_oid = match (outer_curve_oid, inner_curve_oid) {
        (Some(outer), Some(inner)) if outer != inner => {
            return Err(SshKeyError::InvalidFormat(
                "PKCS#8 and SEC1 curve OIDs do not match".to_string(),
            ));
        }
        (Some(outer), _) => outer,
        (None, Some(inner)) => inner,
        (None, None) => {
            return Err(SshKeyError::InvalidFormat(
                "missing EC curve OID in private key".to_string(),
            ));
        }
    };

    if curve_oid == OID_SECP384R1 {
        let scalar = pad_be_scalar::<48>(priv_octets, "P-384")?;
        let sk = p384::ecdsa::SigningKey::from_slice(&*scalar)
            .map_err(|_| SshKeyError::InvalidFormat("invalid P-384 private scalar".to_string()))?;
        if let Some(q_bytes) = pub_sec1 {
            let parsed_vk = p384::ecdsa::VerifyingKey::from_sec1_bytes(q_bytes).map_err(|_| {
                SshKeyError::InvalidFormat("invalid SEC1 P-384 public key".to_string())
            })?;
            if parsed_vk != *sk.verifying_key() {
                return Err(SshKeyError::InvalidFormat(
                    "SEC1 P-384 public key does not match private scalar".to_string(),
                ));
            }
        }
        Ok(EcdsaPrivateKey::P384(sk))
    } else if curve_oid == OID_SECP521R1 {
        let scalar = pad_be_scalar::<66>(priv_octets, "P-521")?;
        let sk = p521::ecdsa::SigningKey::from_slice(&*scalar)
            .map_err(|_| SshKeyError::InvalidFormat("invalid P-521 private scalar".to_string()))?;
        if let Some(q_bytes) = pub_sec1 {
            let parsed_vk = p521::ecdsa::VerifyingKey::from_sec1_bytes(q_bytes).map_err(|_| {
                SshKeyError::InvalidFormat("invalid SEC1 P-521 public key".to_string())
            })?;
            if parsed_vk != *sk.verifying_key() {
                return Err(SshKeyError::InvalidFormat(
                    "SEC1 P-521 public key does not match private scalar".to_string(),
                ));
            }
        }
        Ok(EcdsaPrivateKey::P521(sk))
    } else if curve_oid == OID_SECP256R1 {
        Err(SshKeyError::UnsupportedKeyType(
            "ecdsa-sha2-nistp256".to_string(),
        ))
    } else {
        Err(SshKeyError::UnsupportedKeyType(format!(
            "ec-oid-{}",
            hex::encode(curve_oid)
        )))
    }
}

fn pad_be_scalar<const N: usize>(
    octets: &[u8],
    curve_label: &str,
) -> Result<Zeroizing<[u8; N]>, SshKeyError> {
    if octets.is_empty() || octets.len() > N {
        return Err(SshKeyError::InvalidFormat(format!(
            "invalid {curve_label} SEC1 privateKey length {} (expected 1..={N})",
            octets.len()
        )));
    }
    let mut out = Zeroizing::new([0u8; N]);
    out[N - octets.len()..].copy_from_slice(octets);
    Ok(out)
}

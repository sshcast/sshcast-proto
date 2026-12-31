package auth

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"math/big"
	"strings"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	sshcastv1 "stingr.net/go/sshcast-proto/gen/go/sshcast/v1"
	"google.golang.org/protobuf/proto"
)

const (
	AlgHybridP384MlDsa65 byte = 0x02
	V2MasterSeedSize          = 48
	V2SeedSize                = 1 + V2MasterSeedSize // 49
	V2P384PubkeySize          = 97
	V2MlDsa65PubkeySize       = 1952
	V2PubkeySize              = 1 + V2P384PubkeySize + V2MlDsa65PubkeySize // 2050
	V2P384SigSize             = 96
	V2MlDsa65SigSize          = 3309
	V2SigSize                 = 1 + V2P384SigSize + V2MlDsa65SigSize // 3406

	E2EEVersionV3        uint32 = 3
	KemAlgHybridV3       byte   = 0x02
	HybridKemPubkeySize         = 1282 // 1 + 97 + 1184
	HybridKemEncapSize          = 1186 // 1 + 97 + 1088
	AEADNonceSize               = 12
	AEADTagSize                 = 16
	KeyTagSize                  = 32

	UserPubKeyPrefixV1     = "sc_pub_"
	UserPubKeyPrefixV2     = "sc_pub2_"
	OperatorPubKeyPrefixV1 = "sc_op_pub_"
	OperatorPubKeyPrefixV2 = "sc_op_pub2_"

	DomainUserCert    = "sshcast-user-cert-v1\x00"
	DomainNodeGrant   = "sshcast-node-grant-v1\x00"
	DomainNodeAuth    = "sshcast-rpc-auth-v1\x00"
	DomainSignRequest = "sshcast-sign-request-v1\x00"
	DomainZellijFrame = "sshcast-zellij-frame-v1\x00"

	DomainUserCertV2    = "sshcast-user-cert-v2\x00"
	DomainNodeGrantV2   = "sshcast-node-grant-v2\x00"
	DomainNodeAuthV2    = "sshcast-rpc-auth-v2\x00"
	DomainSignRequestV2 = "sshcast-sign-request-v2\x00"
	DomainZellijFrameV2 = "sshcast-zellij-frame-v2\x00"

	DomainNodeGrantV3    = "sshcast-node-grant-v3\x00"
	DomainSignRequestV3  = "sshcast-sign-req-v3\x00"
	DomainSignResponseV3 = "sshcast-sign-resp-v3\x00"
	DomainZellijStatusV3 = "sshcast-zellij-status-v3\x00"
	DomainDeleteAcctV1   = "sshcast-delete-account-v1\x00"

	UserCertPrefix = "sc_cert_"

	// DefaultMaxClockSkewMs is the default maximum allowed clock skew (5 minutes) for RPC auth tokens.
	DefaultMaxClockSkewMs uint64 = 5 * 60 * 1000
)

var (
	ErrNilGrant               = errors.New("node grant is nil")
	ErrNilUserCert            = errors.New("user certificate is nil")
	ErrNilAuth                = errors.New("node auth is nil")
	ErrNilSignRequest         = errors.New("sign request is nil")
	ErrNilPrivateKey          = errors.New("private key is nil")
	ErrInvalidKeyLength       = errors.New("invalid public key (expected 32-byte Ed25519 or 2050-byte v2 hybrid key)")
	ErrInvalidSeedLength      = errors.New("invalid private key seed (expected 32-byte Ed25519 or 49-byte v2 hybrid seed)")
	ErrInvalidSigLength       = errors.New("invalid signature (expected 64-byte Ed25519 or 3406-byte v2 hybrid signature)")
	ErrEmptyIdentity          = errors.New("user_id or node_id is empty")
	ErrUnspecifiedRole        = errors.New("node role is unspecified")
	ErrGrantExpired           = errors.New("node grant has expired")
	ErrUserCertExpired        = errors.New("user certificate has expired")
	ErrInvalidUserCertSig     = errors.New("invalid operator signature on user certificate")
	ErrUserCertPubkeyMismatch = errors.New("user certificate user_pubkey does not match node grant user_pubkey")
	ErrInvalidGrantSig        = errors.New("invalid user signature on node grant")
	ErrInvalidNodeAuthSig     = errors.New("invalid node signature on RPC auth")
	ErrAuthTimestampSkew      = errors.New("RPC auth timestamp outside allowed clock skew window")
	ErrRoleMismatch           = errors.New("node role does not match required role")
	ErrHostnameMismatch       = errors.New("process_context.hostname does not match relay grant node_id")
	ErrInvalidRelayGrantSig   = errors.New("invalid relay signature on sign request")
	ErrInvalidClientSig       = errors.New("invalid client signature on sign response")
	ErrInvalidUserEncPubkey   = errors.New("invalid user E2EE KEM public key in node grant")
	ErrInvalidEncryptedEnv    = errors.New("invalid encrypted E2EE envelope")
	ErrPlaintextProhibited    = errors.New("plaintext fields are prohibited in v3 E2EE messages")
	ErrInvalidKeyTag          = errors.New("invalid key routing tag (expected 32 bytes)")
	ErrNilSignResponse        = errors.New("sign response is nil")
	ErrNilZellijStatus        = errors.New("relay zellij status is nil")
	ErrNilZellijFrame         = errors.New("zellij tunnel frame is nil")
	ErrSigVerifyFailed        = errors.New("signature verification failed")
)

// PrivateKey holds either a legacy v1 Ed25519 signing key or a v2 Hybrid ECDSA P-384 + ML-DSA-65 key.
type PrivateKey struct {
	edPriv   ed25519.PrivateKey
	seed49   []byte
	p384Priv *ecdsa.PrivateKey
	mldsaKey *mldsa65.PrivateKey
	pubBytes []byte
}

// GenerateHybridKey generates a fresh v2 Hybrid P-384 + ML-DSA-65 signing key.
func GenerateHybridKey() (*PrivateKey, error) {
	var masterSeed [V2MasterSeedSize]byte
	if _, err := rand.Read(masterSeed[:]); err != nil {
		return nil, fmt.Errorf("generate hybrid master seed: %w", err)
	}
	return NewHybridPrivateKeyFromMasterSeed(masterSeed[:])
}

// GenerateEd25519Key generates a legacy v1 Ed25519 signing key.
func GenerateEd25519Key() (*PrivateKey, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return NewEd25519PrivateKey(priv)
}

// NewEd25519PrivateKey wraps a 64-byte ed25519.PrivateKey (or 32-byte seed).
func NewEd25519PrivateKey(priv ed25519.PrivateKey) (*PrivateKey, error) {
	if len(priv) == ed25519.SeedSize {
		priv = ed25519.NewKeyFromSeed(priv)
	}
	if len(priv) != ed25519.PrivateKeySize {
		return nil, ErrInvalidSeedLength
	}
	pub := make([]byte, ed25519.PublicKeySize)
	copy(pub, priv.Public().(ed25519.PublicKey))
	privCopy := make(ed25519.PrivateKey, len(priv))
	copy(privCopy, priv)
	return &PrivateKey{
		edPriv:   privCopy,
		pubBytes: pub,
	}, nil
}

// NewHybridPrivateKeyFromMasterSeed deterministically expands a 48-byte master seed
// into P-384 + ML-DSA-65 keys using the exact same domain separation as Rust sshcast-proto.
func NewHybridPrivateKeyFromMasterSeed(masterSeed []byte) (*PrivateKey, error) {
	if len(masterSeed) != V2MasterSeedSize {
		return nil, ErrInvalidSeedLength
	}
	seed49 := make([]byte, V2SeedSize)
	seed49[0] = AlgHybridP384MlDsa65
	copy(seed49[1:], masterSeed)

	var p384Key *ecdsa.PrivateKey
	for ctr := uint32(0); ; ctr++ {
		h := sha512.New()
		h.Write([]byte("sshcast-hybrid-p384-sk-v2\x00"))
		h.Write(masterSeed)
		var ctrBuf [4]byte
		binary.BigEndian.PutUint32(ctrBuf[:], ctr)
		h.Write(ctrBuf[:])
		digest := h.Sum(nil)
		if sk, err := ecdsa.ParseRawPrivateKey(elliptic.P384(), digest[:48]); err == nil {
			p384Key = sk
			break
		}
	}

	hMl := sha512.New()
	hMl.Write([]byte("sshcast-hybrid-mldsa65-sk-v2\x00"))
	hMl.Write(masterSeed)
	digestMl := hMl.Sum(nil)
	var mldsaSeed [mldsa65.SeedSize]byte
	copy(mldsaSeed[:], digestMl[:mldsa65.SeedSize])
	mldsaPub, mldsaKey := mldsa65.NewKeyFromSeed(&mldsaSeed)

	p384PubBytes, err := p384Key.PublicKey.Bytes()
	if err != nil {
		return nil, fmt.Errorf("encode P-384 public key: %w", err)
	}
	if len(p384PubBytes) != V2P384PubkeySize {
		return nil, fmt.Errorf("unexpected P-384 public key length: %d", len(p384PubBytes))
	}
	mldsaPubBytes, err := mldsaPub.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("encode ML-DSA-65 public key: %w", err)
	}
	if len(mldsaPubBytes) != V2MlDsa65PubkeySize {
		return nil, fmt.Errorf("unexpected ML-DSA-65 public key length: %d", len(mldsaPubBytes))
	}

	pubBytes := make([]byte, V2PubkeySize)
	pubBytes[0] = AlgHybridP384MlDsa65
	copy(pubBytes[1:1+V2P384PubkeySize], p384PubBytes)
	copy(pubBytes[1+V2P384PubkeySize:], mldsaPubBytes)

	return &PrivateKey{
		seed49:   seed49,
		p384Priv: p384Key,
		mldsaKey: mldsaKey,
		pubBytes: pubBytes,
	}, nil
}

// ParsePrivateKeySeed parses a 32-byte v1 Ed25519 seed, 64-byte Ed25519 private key,
// or 49-byte v2 `[0x02 || masterSeed48]` into a PrivateKey.
func ParsePrivateKeySeed(b []byte) (*PrivateKey, error) {
	if len(b) == ed25519.SeedSize || len(b) == ed25519.PrivateKeySize {
		return NewEd25519PrivateKey(b)
	}
	if len(b) == V2SeedSize && b[0] == AlgHybridP384MlDsa65 {
		return NewHybridPrivateKeyFromMasterSeed(b[1:])
	}
	return nil, ErrInvalidSeedLength
}

// IsLegacyEd25519 reports whether this PrivateKey is a v1 Ed25519 key.
func (k *PrivateKey) IsLegacyEd25519() bool {
	return k != nil && len(k.edPriv) == ed25519.PrivateKeySize
}

// PublicKeyBytes returns a copy of the wire-format public key bytes (32B v1 or 2050B v2).
func (k *PrivateKey) PublicKeyBytes() []byte {
	if k == nil {
		return nil
	}
	out := make([]byte, len(k.pubBytes))
	copy(out, k.pubBytes)
	return out
}

// SeedBytes returns a copy of the canonical private seed bytes (32B v1 or 49B v2).
func (k *PrivateKey) SeedBytes() []byte {
	if k == nil {
		return nil
	}
	if k.IsLegacyEd25519() {
		seed := make([]byte, ed25519.SeedSize)
		copy(seed, k.edPriv.Seed())
		return seed
	}
	seed := make([]byte, len(k.seed49))
	copy(seed, k.seed49)
	return seed
}

// SignMessage signs msg using v1 Ed25519 or v2 Hybrid P-384 + ML-DSA-65.
func (k *PrivateKey) SignMessage(msg []byte) ([]byte, error) {
	if k == nil {
		return nil, ErrNilPrivateKey
	}
	if k.IsLegacyEd25519() {
		return ed25519.Sign(k.edPriv, msg), nil
	}
	h := sha512.Sum384(msg)
	r, s, err := ecdsa.Sign(rand.Reader, k.p384Priv, h[:])
	if err != nil {
		return nil, err
	}
	mlSig := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(k.mldsaKey, msg, nil, false, mlSig); err != nil {
		return nil, err
	}
	if len(mlSig) != V2MlDsa65SigSize {
		return nil, fmt.Errorf("unexpected ML-DSA-65 signature size %d", len(mlSig))
	}
	out := make([]byte, V2SigSize)
	out[0] = AlgHybridP384MlDsa65
	r.FillBytes(out[1 : 1+48])
	s.FillBytes(out[1+48 : 1+V2P384SigSize])
	copy(out[1+V2P384SigSize:], mlSig)
	return out, nil
}

// IsLegacyEd25519Pubkey reports whether pk is a 32-byte v1 Ed25519 public key.
func IsLegacyEd25519Pubkey(pk []byte) bool {
	return len(pk) == ed25519.PublicKeySize
}

// ParsePublicKeyBytes validates wire-format public key bytes (32B v1 or 2050B v2).
func ParsePublicKeyBytes(pk []byte) error {
	if len(pk) == ed25519.PublicKeySize {
		return nil
	}
	if len(pk) == V2PubkeySize && pk[0] == AlgHybridP384MlDsa65 {
		p384Slice := pk[1 : 1+V2P384PubkeySize]
		if _, err := ecdsa.ParseUncompressedPublicKey(elliptic.P384(), p384Slice); err != nil {
			return ErrInvalidKeyLength
		}
		var mldsaPub mldsa65.PublicKey
		if err := mldsaPub.UnmarshalBinary(pk[1+V2P384PubkeySize:]); err != nil {
			return ErrInvalidKeyLength
		}
		return nil
	}
	return ErrInvalidKeyLength
}

// VerifySignatureBytes verifies sig over msg against pk (32B v1 or 2050B v2).
func VerifySignatureBytes(pk, msg, sig []byte) error {
	return verifySignatureBytesWithErr(pk, msg, sig, ErrSigVerifyFailed)
}

func verifySignatureBytesWithErr(pk, msg, sig []byte, mismatchErr error) error {
	if len(pk) == ed25519.PublicKeySize {
		if len(sig) != ed25519.SignatureSize {
			return ErrInvalidSigLength
		}
		if !ed25519.Verify(ed25519.PublicKey(pk), msg, sig) {
			return mismatchErr
		}
		return nil
	}
	if len(pk) == V2PubkeySize && pk[0] == AlgHybridP384MlDsa65 {
		p384Pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P384(), pk[1:1+V2P384PubkeySize])
		if err != nil {
			return ErrInvalidKeyLength
		}
		var mldsaPub mldsa65.PublicKey
		if err := mldsaPub.UnmarshalBinary(pk[1+V2P384PubkeySize:]); err != nil {
			return ErrInvalidKeyLength
		}
		if len(sig) != V2SigSize || sig[0] != AlgHybridP384MlDsa65 {
			return ErrInvalidSigLength
		}
		r := new(big.Int).SetBytes(sig[1 : 1+48])
		s := new(big.Int).SetBytes(sig[1+48 : 1+V2P384SigSize])
		if r.Sign() <= 0 || s.Sign() <= 0 {
			return mismatchErr
		}
		h := sha512.Sum384(msg)
		if !ecdsa.Verify(p384Pub, h[:], r, s) {
			return mismatchErr
		}
		if !mldsa65.Verify(&mldsaPub, msg, nil, sig[1+V2P384SigSize:]) {
			return mismatchErr
		}
		return nil
	}
	return ErrInvalidKeyLength
}

// FormatUserPubKeyToken formats a user public key as sc_pub_<hex> (v1) or sc_pub2_<b64url> (v2).
func FormatUserPubKeyToken(pk []byte) (string, error) {
	if err := ParsePublicKeyBytes(pk); err != nil {
		return "", err
	}
	if IsLegacyEd25519Pubkey(pk) {
		return UserPubKeyPrefixV1 + hex.EncodeToString(pk), nil
	}
	return UserPubKeyPrefixV2 + base64.RawURLEncoding.EncodeToString(pk), nil
}

// FormatOperatorPubKeyToken formats an operator public key as sc_op_pub_<hex> (v1) or sc_op_pub2_<b64url> (v2).
func FormatOperatorPubKeyToken(pk []byte) (string, error) {
	if err := ParsePublicKeyBytes(pk); err != nil {
		return "", err
	}
	if IsLegacyEd25519Pubkey(pk) {
		return OperatorPubKeyPrefixV1 + hex.EncodeToString(pk), nil
	}
	return OperatorPubKeyPrefixV2 + base64.RawURLEncoding.EncodeToString(pk), nil
}

// ParsePubKeyToken parses sc_pub_, sc_pub2_, sc_op_pub_, sc_op_pub2_, or unprefixed hex/base64 public keys.
func ParsePubKeyToken(raw string) ([]byte, error) {
	s := strings.TrimSpace(raw)
	if strings.HasPrefix(s, UserPubKeyPrefixV2) || strings.HasPrefix(s, OperatorPubKeyPrefixV2) {
		rest := strings.TrimPrefix(strings.TrimPrefix(s, OperatorPubKeyPrefixV2), UserPubKeyPrefixV2)
		rest = strings.TrimRight(strings.TrimSpace(rest), "=")
		b, err := base64.RawURLEncoding.DecodeString(rest)
		if err != nil || IsLegacyEd25519Pubkey(b) {
			return nil, fmt.Errorf("invalid v2 hybrid public key token: %q", raw)
		}
		if err := ParsePublicKeyBytes(b); err != nil {
			return nil, fmt.Errorf("invalid v2 hybrid public key: %w", err)
		}
		return b, nil
	}
	if strings.HasPrefix(s, UserPubKeyPrefixV1) || strings.HasPrefix(s, OperatorPubKeyPrefixV1) {
		rest := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(s, OperatorPubKeyPrefixV1), UserPubKeyPrefixV1))
		if b, err := hex.DecodeString(rest); err == nil && len(b) == ed25519.PublicKeySize {
			return b, nil
		}
		for _, enc := range []*base64.Encoding{
			base64.RawURLEncoding,
			base64.URLEncoding,
			base64.RawStdEncoding,
			base64.StdEncoding,
		} {
			if b, err := enc.DecodeString(rest); err == nil && len(b) == ed25519.PublicKeySize {
				return b, nil
			}
		}
		return nil, fmt.Errorf("invalid 32-byte Ed25519 public key encoding: %q", raw)
	}
	if b, err := hex.DecodeString(s); err == nil && ParsePublicKeyBytes(b) == nil {
		return b, nil
	}
	for _, enc := range []*base64.Encoding{
		base64.RawURLEncoding,
		base64.URLEncoding,
		base64.RawStdEncoding,
		base64.StdEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil && ParsePublicKeyBytes(b) == nil {
			return b, nil
		}
	}
	return nil, fmt.Errorf("invalid public key encoding: %q", raw)
}

// DeriveUserID computes a deterministic user_id from a v1 Ed25519 or v2 Hybrid user public key.
func DeriveUserID(userPubkey []byte) string {
	if len(userPubkey) == ed25519.PublicKeySize {
		return "sc_u_" + hex.EncodeToString(userPubkey[:16])
	}
	h := sha256.New()
	h.Write([]byte("sshcast-user-id-v2\x00"))
	h.Write(userPubkey)
	sum := h.Sum(nil)
	return "sc_u_" + hex.EncodeToString(sum[:16])
}

func appendU8(buf []byte, v uint8) []byte {
	return append(buf, v)
}

func appendU32(buf []byte, v uint32) []byte {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return append(buf, b[:]...)
}

func appendU64(buf []byte, v uint64) []byte {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], v)
	return append(buf, b[:]...)
}

func appendBytes(buf []byte, data []byte) []byte {
	buf = appendU32(buf, uint32(len(data)))
	return append(buf, data...)
}

func appendString(buf []byte, s string) []byte {
	buf = appendU32(buf, uint32(len(s)))
	return append(buf, s...)
}

// CanonicalUserCertBytes returns the deterministic byte representation of a UserCert.
func CanonicalUserCertBytes(c *sshcastv1.UserCert) []byte {
	domain := DomainUserCertV2
	if IsLegacyEd25519Pubkey(c.GetOperatorPubkey()) {
		domain = DomainUserCert
	}
	buf := make([]byte, 0, 256+len(c.GetUserPubkey())+len(c.GetOperatorPubkey()))
	buf = append(buf, domain...)
	buf = appendString(buf, c.GetUserId())
	buf = appendBytes(buf, c.GetUserPubkey())
	buf = appendBytes(buf, c.GetOperatorPubkey())
	buf = appendU64(buf, c.GetIssuedAtUnixSec())
	buf = appendU64(buf, c.GetExpiresAtUnixSec())
	return buf
}

// SignUserCert signs c in-place using operatorPrivkey (v1 Ed25519 or v2 Hybrid).
func SignUserCert(c *sshcastv1.UserCert, operatorPrivkey *PrivateKey) error {
	if c == nil {
		return ErrNilUserCert
	}
	if operatorPrivkey == nil {
		return ErrNilPrivateKey
	}
	if err := ParsePublicKeyBytes(c.GetUserPubkey()); err != nil {
		return err
	}
	c.OperatorPubkey = operatorPrivkey.PublicKeyBytes()
	if c.UserId == "" {
		c.UserId = DeriveUserID(c.UserPubkey)
	}
	msg := CanonicalUserCertBytes(c)
	sig, err := operatorPrivkey.SignMessage(msg)
	if err != nil {
		return err
	}
	c.OperatorSignature = sig
	return nil
}

// VerifyUserCert verifies a UserCert's structure, optional expected userPubkey, expiration, and operator signature.
func VerifyUserCert(c *sshcastv1.UserCert, expectedUserPubkey []byte, nowUnixSec uint64) error {
	if c == nil {
		return ErrNilUserCert
	}
	if err := ParsePublicKeyBytes(c.GetUserPubkey()); err != nil {
		return err
	}
	if err := ParsePublicKeyBytes(c.GetOperatorPubkey()); err != nil {
		return err
	}
	if c.GetUserId() == "" {
		return ErrEmptyIdentity
	}
	if len(expectedUserPubkey) > 0 && !bytes.Equal(c.GetUserPubkey(), expectedUserPubkey) {
		return ErrUserCertPubkeyMismatch
	}
	if c.GetExpiresAtUnixSec() > 0 && nowUnixSec > c.GetExpiresAtUnixSec() {
		return ErrUserCertExpired
	}
	msg := CanonicalUserCertBytes(c)
	return verifySignatureBytesWithErr(c.GetOperatorPubkey(), msg, c.GetOperatorSignature(), ErrInvalidUserCertSig)
}

// EncodeUserCertToken encodes a signed UserCert into a compact sc_cert_<base64url> token string.
func EncodeUserCertToken(c *sshcastv1.UserCert) (string, error) {
	if c == nil {
		return "", ErrNilUserCert
	}
	raw, err := proto.Marshal(c)
	if err != nil {
		return "", err
	}
	return UserCertPrefix + base64.RawURLEncoding.EncodeToString(raw), nil
}

// DecodeUserCertToken decodes an sc_cert_<base64url> token string into a UserCert.
func DecodeUserCertToken(token string) (*sshcastv1.UserCert, error) {
	trimmed := strings.TrimSpace(token)
	for _, field := range strings.Fields(trimmed) {
		if strings.HasPrefix(field, UserCertPrefix) {
			trimmed = field
			break
		}
	}
	if !strings.HasPrefix(trimmed, UserCertPrefix) {
		return nil, fmt.Errorf("user certificate token must start with %q", UserCertPrefix)
	}
	b64 := strings.TrimRight(strings.TrimPrefix(trimmed, UserCertPrefix), "=")
	raw, err := base64.RawURLEncoding.DecodeString(b64)
	if err != nil {
		return nil, fmt.Errorf("invalid base64 in user certificate token: %w", err)
	}
	cert := &sshcastv1.UserCert{}
	if err := proto.Unmarshal(raw, cert); err != nil {
		return nil, fmt.Errorf("failed to decode UserCert protobuf: %w", err)
	}
	return cert, nil
}

// CanonicalNodeGrantBytes returns the deterministic byte representation of a NodeGrant.
// When UserEncPubkey is non-empty, uses DomainNodeGrantV3 and binds UserEncPubkey into the signature.
func CanonicalNodeGrantBytes(g *sshcastv1.NodeGrant) []byte {
	domain := DomainNodeGrantV2
	if len(g.GetUserEncPubkey()) > 0 {
		domain = DomainNodeGrantV3
	} else if IsLegacyEd25519Pubkey(g.GetUserPubkey()) {
		domain = DomainNodeGrant
	}
	buf := make([]byte, 0, 256+len(g.GetUserPubkey())+len(g.GetNodePubkey())+len(g.GetUserEncPubkey()))
	buf = append(buf, domain...)
	buf = appendString(buf, g.GetUserId())
	buf = appendBytes(buf, g.GetUserPubkey())
	buf = appendString(buf, g.GetNodeId())
	buf = appendU32(buf, uint32(g.GetRole()))
	buf = appendBytes(buf, g.GetNodePubkey())
	buf = appendU64(buf, g.GetIssuedAtUnixSec())
	buf = appendU64(buf, g.GetExpiresAtUnixSec())
	if len(g.GetUserEncPubkey()) > 0 {
		buf = appendBytes(buf, g.GetUserEncPubkey())
	}
	return buf
}

// CanonicalNodeAuthBytes returns the deterministic byte representation of a NodeAuth.
func CanonicalNodeAuthBytes(a *sshcastv1.NodeAuth) []byte {
	domain := DomainNodeAuthV2
	if a.GetGrant() != nil && IsLegacyEd25519Pubkey(a.GetGrant().GetNodePubkey()) {
		domain = DomainNodeAuth
	}
	buf := make([]byte, 0, 160)
	buf = append(buf, domain...)
	var grantSig []byte
	if a.GetGrant() != nil {
		grantSig = a.GetGrant().GetUserSignature()
	}
	buf = appendBytes(buf, grantSig)
	buf = appendU64(buf, a.GetTimestampUnixMs())
	buf = appendBytes(buf, a.GetNonce())
	return buf
}

// CanonicalSignRequestBytes returns the deterministic byte representation of a SignRequest.
// When EncryptedPayload is non-nil (v3 E2EE), signs only outer metadata and the encrypted envelope.
func CanonicalSignRequestBytes(r *sshcastv1.SignRequest) []byte {
	var relayGrantSig []byte
	if r.GetRelayGrant() != nil {
		relayGrantSig = r.GetRelayGrant().GetUserSignature()
	}
	if enc := r.GetEncryptedPayload(); enc != nil {
		buf := make([]byte, 0, 256+len(r.GetKeyTag())+len(enc.GetKemEncapsulation())+len(enc.GetNonce())+len(enc.GetCiphertext()))
		buf = append(buf, DomainSignRequestV3...)
		buf = appendString(buf, r.GetRequestId())
		buf = appendU64(buf, r.GetTimestampUnixMs())
		buf = appendBytes(buf, r.GetKeyTag())
		buf = appendU32(buf, enc.GetVersion())
		buf = appendBytes(buf, enc.GetKemEncapsulation())
		buf = appendBytes(buf, enc.GetNonce())
		buf = appendBytes(buf, enc.GetCiphertext())
		buf = appendBytes(buf, relayGrantSig)
		return buf
	}

	domain := DomainSignRequestV2
	if r.GetRelayGrant() != nil && IsLegacyEd25519Pubkey(r.GetRelayGrant().GetNodePubkey()) {
		domain = DomainSignRequest
	}
	buf := make([]byte, 0, 512)
	buf = append(buf, domain...)
	buf = appendString(buf, r.GetRequestId())
	buf = appendU64(buf, r.GetTimestampUnixMs())
	buf = appendBytes(buf, r.GetKeyBlob())
	buf = appendBytes(buf, r.GetData())
	buf = appendU32(buf, r.GetFlags())

	pc := r.GetProcessContext()
	buf = appendString(buf, pc.GetHostname())
	buf = appendU32(buf, pc.GetUid())
	buf = appendU32(buf, pc.GetPid())
	buf = appendString(buf, pc.GetComm())
	buf = appendString(buf, pc.GetCmdline())
	buf = appendString(buf, pc.GetCwd())
	ancestors := pc.GetAncestors()
	buf = appendU32(buf, uint32(len(ancestors)))
	for _, anc := range ancestors {
		buf = appendU32(buf, anc.GetPid())
		buf = appendString(buf, anc.GetComm())
		buf = appendString(buf, anc.GetCmdline())
	}

	sc := r.GetSshAuthContext()
	var isUserauth uint8
	if sc.GetIsUserauthRequest() {
		isUserauth = 1
	}
	buf = appendU8(buf, isUserauth)
	buf = appendString(buf, sc.GetTargetUsername())
	buf = appendString(buf, sc.GetServiceName())
	buf = appendString(buf, sc.GetPubkeyAlgorithm())
	buf = appendBytes(buf, sc.GetSessionId())

	buf = appendBytes(buf, relayGrantSig)
	return buf
}

// CanonicalSignResponseBytes returns the deterministic byte representation of a v3 E2EE SignResponse.
func CanonicalSignResponseBytes(r *sshcastv1.SignResponse) []byte {
	buf := make([]byte, 0, 256)
	buf = append(buf, DomainSignResponseV3...)
	buf = appendString(buf, r.GetRequestId())
	if enc := r.GetEncryptedPayload(); enc != nil {
		buf = appendU32(buf, enc.GetVersion())
		buf = appendBytes(buf, enc.GetKemEncapsulation())
		buf = appendBytes(buf, enc.GetNonce())
		buf = appendBytes(buf, enc.GetCiphertext())
	} else {
		buf = appendU32(buf, 0)
		buf = appendBytes(buf, nil)
		buf = appendBytes(buf, nil)
		buf = appendBytes(buf, nil)
	}
	var clientGrantSig []byte
	if r.GetClientGrant() != nil {
		clientGrantSig = r.GetClientGrant().GetUserSignature()
	}
	buf = appendBytes(buf, clientGrantSig)
	return buf
}

// CanonicalRelayZellijStatusBytes returns the deterministic byte representation of a v3 E2EE RelayZellijStatus.
func CanonicalRelayZellijStatusBytes(s *sshcastv1.RelayZellijStatus) []byte {
	buf := make([]byte, 0, 256)
	buf = append(buf, DomainZellijStatusV3...)
	buf = appendString(buf, s.GetNodeId())
	buf = appendU64(buf, s.GetUpdatedAtUnixMs())
	if enc := s.GetEncryptedStatus(); enc != nil {
		buf = appendU32(buf, enc.GetVersion())
		buf = appendBytes(buf, enc.GetKemEncapsulation())
		buf = appendBytes(buf, enc.GetNonce())
		buf = appendBytes(buf, enc.GetCiphertext())
	} else {
		buf = appendU32(buf, 0)
		buf = appendBytes(buf, nil)
		buf = appendBytes(buf, nil)
		buf = appendBytes(buf, nil)
	}
	var relayGrantSig []byte
	if s.GetRelayGrant() != nil {
		relayGrantSig = s.GetRelayGrant().GetUserSignature()
	}
	buf = appendBytes(buf, relayGrantSig)
	return buf
}

// CanonicalZellijFrameBytes returns the canonical byte representation signed by ZellijTunnelFrame.SenderSignature.
func CanonicalZellijFrameBytes(f *sshcastv1.ZellijTunnelFrame) []byte {
	domain := DomainZellijFrameV2
	if f.GetSenderGrant() != nil && IsLegacyEd25519Pubkey(f.GetSenderGrant().GetNodePubkey()) {
		domain = DomainZellijFrame
	}
	buf := make([]byte, 0, 256+len(f.GetPayload()))
	buf = append(buf, domain...)
	var grantSig []byte
	if f.GetSenderGrant() != nil {
		grantSig = f.GetSenderGrant().GetUserSignature()
	}
	buf = appendBytes(buf, grantSig)
	buf = appendString(buf, f.GetTunnelId())
	buf = appendString(buf, f.GetRelayNodeId())
	buf = appendString(buf, f.GetClientNodeId())
	buf = appendU32(buf, uint32(f.GetFrameType()))
	buf = appendBytes(buf, f.GetPayload())
	return buf
}

// CanonicalDeleteAccountBytes returns the transcript signed by the User Root key for POST /api/v1/account/delete.
func CanonicalDeleteAccountBytes(userPubkey []byte, timestampUnixMs uint64, nonce []byte) []byte {
	buf := make([]byte, 0, len(DomainDeleteAcctV1)+len(userPubkey)+len(nonce)+24)
	buf = append(buf, DomainDeleteAcctV1...)
	buf = appendBytes(buf, userPubkey)
	buf = appendU64(buf, timestampUnixMs)
	buf = appendBytes(buf, nonce)
	return buf
}

// ValidateEncryptedEnvelope checks basic structural invariants of a v3 EncryptedEnvelope.
func ValidateEncryptedEnvelope(env *sshcastv1.EncryptedEnvelope, requireKem bool) error {
	if env == nil || env.GetVersion() != E2EEVersionV3 {
		return ErrInvalidEncryptedEnv
	}
	if len(env.GetNonce()) != AEADNonceSize || len(env.GetCiphertext()) < AEADTagSize {
		return ErrInvalidEncryptedEnv
	}
	if requireKem {
		encap := env.GetKemEncapsulation()
		if len(encap) != HybridKemEncapSize || encap[0] != KemAlgHybridV3 {
			return ErrInvalidEncryptedEnv
		}
	} else if len(env.GetKemEncapsulation()) != 0 {
		return ErrInvalidEncryptedEnv
	}
	return nil
}

// ValidateUserEncPubkey checks structural validity of a 1282-byte Hybrid KEM public key.
func ValidateUserEncPubkey(pk []byte) error {
	if len(pk) != HybridKemPubkeySize || pk[0] != KemAlgHybridV3 || pk[1] != 0x04 {
		return ErrInvalidUserEncPubkey
	}
	return nil
}

// SignNodeGrant signs g in-place using userPrivkey (v1 Ed25519 or v2 Hybrid).
func SignNodeGrant(g *sshcastv1.NodeGrant, userPrivkey *PrivateKey) error {
	if g == nil {
		return ErrNilGrant
	}
	if userPrivkey == nil {
		return ErrNilPrivateKey
	}
	g.UserPubkey = userPrivkey.PublicKeyBytes()
	if g.UserId == "" {
		g.UserId = DeriveUserID(g.UserPubkey)
	}
	msg := CanonicalNodeGrantBytes(g)
	sig, err := userPrivkey.SignMessage(msg)
	if err != nil {
		return err
	}
	g.UserSignature = sig
	return nil
}

// VerifyNodeGrant verifies a NodeGrant's structure, optional UserEncPubkey, expiration, and user signature.
func VerifyNodeGrant(g *sshcastv1.NodeGrant, nowUnixSec uint64) error {
	if g == nil {
		return ErrNilGrant
	}
	if err := ParsePublicKeyBytes(g.GetUserPubkey()); err != nil {
		return err
	}
	if err := ParsePublicKeyBytes(g.GetNodePubkey()); err != nil {
		return err
	}
	if len(g.GetUserEncPubkey()) > 0 {
		if err := ValidateUserEncPubkey(g.GetUserEncPubkey()); err != nil {
			return err
		}
	}
	if g.GetUserId() == "" || g.GetNodeId() == "" {
		return ErrEmptyIdentity
	}
	if g.GetRole() == sshcastv1.NodeRole_NODE_ROLE_UNSPECIFIED {
		return ErrUnspecifiedRole
	}
	if g.GetExpiresAtUnixSec() > 0 && nowUnixSec > g.GetExpiresAtUnixSec() {
		return ErrGrantExpired
	}
	msg := CanonicalNodeGrantBytes(g)
	if err := verifySignatureBytesWithErr(g.GetUserPubkey(), msg, g.GetUserSignature(), ErrInvalidGrantSig); err != nil {
		return err
	}
	if g.GetUserCert() != nil {
		if err := VerifyUserCert(g.GetUserCert(), g.GetUserPubkey(), nowUnixSec); err != nil {
			return err
		}
	}
	return nil
}

// SignNodeAuth signs a NodeAuth in-place using nodePrivkey (v1 Ed25519 or v2 Hybrid).
func SignNodeAuth(a *sshcastv1.NodeAuth, nodePrivkey *PrivateKey) error {
	if a == nil || a.Grant == nil {
		return ErrNilAuth
	}
	if nodePrivkey == nil {
		return ErrNilPrivateKey
	}
	msg := CanonicalNodeAuthBytes(a)
	sig, err := nodePrivkey.SignMessage(msg)
	if err != nil {
		return err
	}
	a.NodeSignature = sig
	return nil
}

// VerifyNodeAuth verifies both the embedded NodeGrant and the RPC caller's NodeAuth signature and timestamp skew.
func VerifyNodeAuth(a *sshcastv1.NodeAuth, expectedRole sshcastv1.NodeRole, nowUnixMs uint64, maxSkewMs uint64) error {
	if a == nil || a.GetGrant() == nil {
		return ErrNilAuth
	}
	if err := VerifyNodeGrant(a.GetGrant(), nowUnixMs/1000); err != nil {
		return err
	}
	if expectedRole != sshcastv1.NodeRole_NODE_ROLE_UNSPECIFIED && a.GetGrant().GetRole() != expectedRole {
		return fmt.Errorf("%w: got %v, want %v", ErrRoleMismatch, a.GetGrant().GetRole(), expectedRole)
	}
	if err := ParsePublicKeyBytes(a.GetGrant().GetNodePubkey()); err != nil {
		return err
	}
	if maxSkewMs > 0 && nowUnixMs > 0 {
		var diff uint64
		if nowUnixMs >= a.GetTimestampUnixMs() {
			diff = nowUnixMs - a.GetTimestampUnixMs()
		} else {
			diff = a.GetTimestampUnixMs() - nowUnixMs
		}
		if diff > maxSkewMs && maxSkewMs != math.MaxUint64 {
			return ErrAuthTimestampSkew
		}
	}
	msg := CanonicalNodeAuthBytes(a)
	return verifySignatureBytesWithErr(a.GetGrant().GetNodePubkey(), msg, a.GetNodeSignature(), ErrInvalidNodeAuthSig)
}

// SignSignRequest signs a SignRequest in-place using the relay's nodePrivkey (v1 Ed25519 or v2 Hybrid).
func SignSignRequest(r *sshcastv1.SignRequest, relayPrivkey *PrivateKey) error {
	if r == nil || r.RelayGrant == nil {
		return ErrNilSignRequest
	}
	if relayPrivkey == nil {
		return ErrNilPrivateKey
	}
	msg := CanonicalSignRequestBytes(r)
	sig, err := relayPrivkey.SignMessage(msg)
	if err != nil {
		return err
	}
	r.RelaySignature = sig
	return nil
}

// VerifySignRequest verifies the relay's NodeGrant and end-to-end relay signature over the SignRequest.
// For v3 E2EE requests (EncryptedPayload != nil), verifies envelope structure and rejects plaintext fields.
func VerifySignRequest(r *sshcastv1.SignRequest, nowUnixSec uint64) error {
	if r == nil || r.GetRelayGrant() == nil {
		return ErrNilSignRequest
	}
	grant := r.GetRelayGrant()
	if err := VerifyNodeGrant(grant, nowUnixSec); err != nil {
		return err
	}
	if grant.GetRole() != sshcastv1.NodeRole_NODE_ROLE_RELAY {
		return fmt.Errorf("%w: sign request grant role is %v", ErrRoleMismatch, grant.GetRole())
	}
	if enc := r.GetEncryptedPayload(); enc != nil {
		if len(r.GetKeyBlob()) > 0 || len(r.GetData()) > 0 || r.GetFlags() != 0 || r.GetProcessContext() != nil || r.GetSshAuthContext() != nil {
			return ErrPlaintextProhibited
		}
		if len(r.GetKeyTag()) != KeyTagSize {
			return ErrInvalidKeyTag
		}
		if err := ValidateEncryptedEnvelope(enc, true); err != nil {
			return err
		}
	} else if r.GetProcessContext() != nil && r.GetProcessContext().GetHostname() != grant.GetNodeId() {
		return fmt.Errorf("%w: context=%q vs grant=%q", ErrHostnameMismatch, r.GetProcessContext().GetHostname(), grant.GetNodeId())
	}
	msg := CanonicalSignRequestBytes(r)
	return verifySignatureBytesWithErr(grant.GetNodePubkey(), msg, r.GetRelaySignature(), ErrInvalidRelayGrantSig)
}

// VerifySignRequestE2EE enforces v3 E2EE SignRequest rules (EncryptedPayload + UserEncPubkey required).
func VerifySignRequestE2EE(r *sshcastv1.SignRequest, nowUnixSec uint64) error {
	if r == nil || r.GetEncryptedPayload() == nil {
		return ErrInvalidEncryptedEnv
	}
	if err := ValidateUserEncPubkey(r.GetRelayGrant().GetUserEncPubkey()); err != nil {
		return err
	}
	return VerifySignRequest(r, nowUnixSec)
}

// SignSignResponse signs a v3 E2EE SignResponse in-place using clientPrivkey.
func SignSignResponse(r *sshcastv1.SignResponse, clientPrivkey *PrivateKey) error {
	if r == nil || r.ClientGrant == nil {
		return ErrNilSignResponse
	}
	if clientPrivkey == nil {
		return ErrNilPrivateKey
	}
	if err := ValidateEncryptedEnvelope(r.GetEncryptedPayload(), true); err != nil {
		return err
	}
	msg := CanonicalSignResponseBytes(r)
	sig, err := clientPrivkey.SignMessage(msg)
	if err != nil {
		return err
	}
	r.ClientSignature = sig
	return nil
}

// VerifySignResponse verifies a v3 E2EE SignResponse and rejects plaintext fields.
func VerifySignResponse(r *sshcastv1.SignResponse, nowUnixSec uint64) error {
	if r == nil || r.GetClientGrant() == nil {
		return ErrNilSignResponse
	}
	grant := r.GetClientGrant()
	if err := VerifyNodeGrant(grant, nowUnixSec); err != nil {
		return err
	}
	if grant.GetRole() != sshcastv1.NodeRole_NODE_ROLE_CLIENT {
		return fmt.Errorf("%w: sign response grant role is %v", ErrRoleMismatch, grant.GetRole())
	}
	if err := ValidateUserEncPubkey(grant.GetUserEncPubkey()); err != nil {
		return err
	}
	if r.GetApproved() || len(r.GetSignatureBlob()) > 0 || r.GetErrorMessage() != "" {
		return ErrPlaintextProhibited
	}
	if err := ValidateEncryptedEnvelope(r.GetEncryptedPayload(), true); err != nil {
		return err
	}
	msg := CanonicalSignResponseBytes(r)
	return verifySignatureBytesWithErr(grant.GetNodePubkey(), msg, r.GetClientSignature(), ErrInvalidClientSig)
}

// SignRelayZellijStatus signs a v3 E2EE RelayZellijStatus in-place using relayPrivkey.
func SignRelayZellijStatus(s *sshcastv1.RelayZellijStatus, relayPrivkey *PrivateKey) error {
	if s == nil || s.RelayGrant == nil {
		return ErrNilZellijStatus
	}
	if relayPrivkey == nil {
		return ErrNilPrivateKey
	}
	if err := ValidateEncryptedEnvelope(s.GetEncryptedStatus(), true); err != nil {
		return err
	}
	msg := CanonicalRelayZellijStatusBytes(s)
	sig, err := relayPrivkey.SignMessage(msg)
	if err != nil {
		return err
	}
	s.RelaySignature = sig
	return nil
}

// VerifyRelayZellijStatus verifies a v3 E2EE RelayZellijStatus and rejects plaintext sessions.
func VerifyRelayZellijStatus(s *sshcastv1.RelayZellijStatus, nowUnixSec uint64) error {
	if s == nil || s.GetRelayGrant() == nil {
		return ErrNilZellijStatus
	}
	grant := s.GetRelayGrant()
	if err := VerifyNodeGrant(grant, nowUnixSec); err != nil {
		return err
	}
	if grant.GetRole() != sshcastv1.NodeRole_NODE_ROLE_RELAY {
		return fmt.Errorf("%w: zellij status grant role is %v", ErrRoleMismatch, grant.GetRole())
	}
	if grant.GetNodeId() != s.GetNodeId() {
		return fmt.Errorf("%w: status=%q vs grant=%q", ErrHostnameMismatch, s.GetNodeId(), grant.GetNodeId())
	}
	if len(s.GetSessions()) > 0 || s.GetZellijEnabled() {
		return ErrPlaintextProhibited
	}
	if err := ValidateEncryptedEnvelope(s.GetEncryptedStatus(), true); err != nil {
		return err
	}
	msg := CanonicalRelayZellijStatusBytes(s)
	return verifySignatureBytesWithErr(grant.GetNodePubkey(), msg, s.GetRelaySignature(), ErrInvalidRelayGrantSig)
}

// VerifyZellijTunnelFrame verifies a signed ZellijTunnelFrame control frame.
func VerifyZellijTunnelFrame(f *sshcastv1.ZellijTunnelFrame, expectedRole sshcastv1.NodeRole, expectedUserPubkey []byte, nowUnixSec uint64) error {
	if f == nil || f.GetSenderGrant() == nil {
		return ErrNilZellijFrame
	}
	grant := f.GetSenderGrant()
	if err := VerifyNodeGrant(grant, nowUnixSec); err != nil {
		return err
	}
	if grant.GetRole() != expectedRole {
		return fmt.Errorf("%w: zellij frame grant role is %v", ErrRoleMismatch, grant.GetRole())
	}
	if len(expectedUserPubkey) > 0 && !bytes.Equal(grant.GetUserPubkey(), expectedUserPubkey) {
		return ErrInvalidGrantSig
	}
	expectedNodeID := grant.GetNodeId()
	if expectedRole == sshcastv1.NodeRole_NODE_ROLE_RELAY {
		expectedNodeID = f.GetRelayNodeId()
	} else if expectedRole == sshcastv1.NodeRole_NODE_ROLE_CLIENT {
		expectedNodeID = f.GetClientNodeId()
	}
	if grant.GetNodeId() != expectedNodeID {
		return fmt.Errorf("%w: frame=%q vs grant=%q", ErrHostnameMismatch, expectedNodeID, grant.GetNodeId())
	}
	msg := CanonicalZellijFrameBytes(f)
	return verifySignatureBytesWithErr(grant.GetNodePubkey(), msg, f.GetSenderSignature(), ErrInvalidRelayGrantSig)
}

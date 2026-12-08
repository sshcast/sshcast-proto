package auth

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"testing"

	sshcastv1 "stingr.net/go/sshcast-proto/gen/go/sshcast/v1"
)

func deterministicKeypair(seedByte byte) ([]byte, *PrivateKey) {
	seed := bytes.Repeat([]byte{seedByte}, ed25519.SeedSize)
	priv, err := ParsePrivateKeySeed(seed)
	if err != nil {
		panic(err)
	}
	return priv.PublicKeyBytes(), priv
}

func deterministicHybridKeypair(seedByte byte) ([]byte, *PrivateKey) {
	seed := bytes.Repeat([]byte{seedByte}, V2MasterSeedSize)
	priv, err := NewHybridPrivateKeyFromMasterSeed(seed)
	if err != nil {
		panic(err)
	}
	return priv.PublicKeyBytes(), priv
}

func TestNodeGrantAuthAndSignRequest(t *testing.T) {
	userPub, userPriv := deterministicKeypair(0x11)
	relayPub, relayPriv := deterministicKeypair(0x22)

	grant := &sshcastv1.NodeGrant{
		UserId:           DeriveUserID(userPub),
		UserPubkey:       userPub,
		NodeId:           "server-x.infra.local",
		Role:             sshcastv1.NodeRole_NODE_ROLE_RELAY,
		NodePubkey:       relayPub,
		IssuedAtUnixSec:  1700000000,
		ExpiresAtUnixSec: 1800000000,
	}
	if err := SignNodeGrant(grant, userPriv); err != nil {
		t.Fatalf("SignNodeGrant failed: %v", err)
	}
	if err := VerifyNodeGrant(grant, 1750000000); err != nil {
		t.Fatalf("VerifyNodeGrant failed: %v", err)
	}
	if err := VerifyNodeGrant(grant, 1800000001); err != ErrGrantExpired {
		t.Fatalf("expected ErrGrantExpired, got %v", err)
	}

	authMsg := &sshcastv1.NodeAuth{
		Grant:           grant,
		TimestampUnixMs: 1750000000000,
		Nonce:           []byte{1, 2, 3, 4, 5, 6, 7, 8},
	}
	if err := SignNodeAuth(authMsg, relayPriv); err != nil {
		t.Fatalf("SignNodeAuth failed: %v", err)
	}
	if err := VerifyNodeAuth(authMsg, sshcastv1.NodeRole_NODE_ROLE_RELAY, 1750000010000, DefaultMaxClockSkewMs); err != nil {
		t.Fatalf("VerifyNodeAuth failed: %v", err)
	}

	req := &sshcastv1.SignRequest{
		RequestId:       "req-001",
		TimestampUnixMs: 1750000000000,
		KeyBlob:         []byte("ssh-ed25519-pubkey-blob"),
		Data:            []byte("challenge-payload"),
		Flags:           0,
		ProcessContext: &sshcastv1.ProcessContext{
			Hostname: "server-x.infra.local",
			Uid:      1000,
			Pid:      41892,
			Comm:     "ssh",
			Cmdline:  "ssh server-y scp -t /tmp",
			Cwd:      "/home/pavel/rpmbuild",
			Ancestors: []*sshcastv1.ProcessAncestor{
				{Pid: 41890, Comm: "scp", Cmdline: "scp pkg.rpm server-y:/tmp"},
				{Pid: 1890, Comm: "zsh", Cmdline: "-zsh"},
			},
		},
		SshAuthContext: &sshcastv1.SshAuthContext{
			IsUserauthRequest: true,
			TargetUsername:    "pavel",
			ServiceName:       "ssh-connection",
			PubkeyAlgorithm:   "ssh-ed25519",
			SessionId:         []byte{0xaa, 0xbb, 0xcc, 0xdd},
		},
		RelayGrant: grant,
		Auth:       authMsg,
	}
	if err := SignSignRequest(req, relayPriv); err != nil {
		t.Fatalf("SignSignRequest failed: %v", err)
	}
	if err := VerifySignRequest(req, 1750000000); err != nil {
		t.Fatalf("VerifySignRequest failed: %v", err)
	}

	// Verify exact parity with Rust v1 Ed25519 vectors
	if hex.EncodeToString(grant.UserSignature) != "4119f0a42f08f67f4d33e95dbe69ad8cf2515d2b5a730465a781dfa26148b5e73367aa9b811ab1cc79e699ce6a079108f3f118c9fd30027a26fa811bcef5c40f" {
		t.Fatalf("v1 grant signature mismatch")
	}

	// Tamper with hostname -> must fail
	req.ProcessContext.Hostname = "spoofed-host.local"
	if err := VerifySignRequest(req, 1750000000); err == nil {
		t.Fatalf("expected hostname mismatch error when hostname is spoofed")
	}
}

func TestUserCertAndNodeGrantRoundtrip(t *testing.T) {
	_, opPriv := deterministicKeypair(0x55)
	userPub, userPriv := deterministicKeypair(0x11)
	nodePub, _ := deterministicKeypair(0x22)

	cert := &sshcastv1.UserCert{
		UserId:           DeriveUserID(userPub),
		UserPubkey:       userPub,
		IssuedAtUnixSec:  1700000000,
		ExpiresAtUnixSec: 1800000000,
	}
	if err := SignUserCert(cert, opPriv); err != nil {
		t.Fatalf("SignUserCert failed: %v", err)
	}
	if err := VerifyUserCert(cert, userPub, 1750000000); err != nil {
		t.Fatalf("VerifyUserCert failed: %v", err)
	}

	tok, err := EncodeUserCertToken(cert)
	if err != nil {
		t.Fatalf("EncodeUserCertToken failed: %v", err)
	}
	decodedCert, err := DecodeUserCertToken(tok)
	if err != nil {
		t.Fatalf("DecodeUserCertToken failed: %v", err)
	}

	grant := &sshcastv1.NodeGrant{
		UserId:           DeriveUserID(userPub),
		UserPubkey:       userPub,
		NodeId:           "macbook",
		Role:             sshcastv1.NodeRole_NODE_ROLE_CLIENT,
		NodePubkey:       nodePub,
		IssuedAtUnixSec:  1700000000,
		ExpiresAtUnixSec: 0,
		UserCert:         decodedCert,
	}
	if err := SignNodeGrant(grant, userPriv); err != nil {
		t.Fatalf("SignNodeGrant failed: %v", err)
	}
	if err := VerifyNodeGrant(grant, 1750000000); err != nil {
		t.Fatalf("VerifyNodeGrant with UserCert failed: %v", err)
	}
}

func TestV2HybridSignVerifyAndTokens(t *testing.T) {
	opPub, opPriv := deterministicHybridKeypair(0x55)
	userPub, userPriv := deterministicHybridKeypair(0x11)
	relayPub, relayPriv := deterministicHybridKeypair(0x22)

	if len(userPub) != V2PubkeySize || userPub[0] != AlgHybridP384MlDsa65 {
		t.Fatalf("unexpected v2 pubkey len=%d hdr=%x", len(userPub), userPub[0])
	}
	userTok, err := FormatUserPubKeyToken(userPub)
	if err != nil {
		t.Fatalf("FormatUserPubKeyToken failed: %v", err)
	}
	parsedUserPub, err := ParsePubKeyToken(userTok)
	if err != nil || !bytes.Equal(parsedUserPub, userPub) {
		t.Fatalf("ParsePubKeyToken roundtrip failed: %v", err)
	}
	opTok, err := FormatOperatorPubKeyToken(opPub)
	if err != nil {
		t.Fatalf("FormatOperatorPubKeyToken failed: %v", err)
	}
	parsedOpPub, err := ParsePubKeyToken(opTok)
	if err != nil || !bytes.Equal(parsedOpPub, opPub) {
		t.Fatalf("ParsePubKeyToken(op) roundtrip failed: %v", err)
	}

	sum := sha256.Sum256(userPub)
	t.Logf("GO_V2_USER_PK_SHA256=%x", sum)
	const wantSHA256 = "03b6ebf3b142dcb93ae35cfec2bc363bd3a18abfd1fd4356fd853b0cb0113538"
	if hex.EncodeToString(sum[:]) != wantSHA256 {
		t.Fatalf("v2 user_pubkey SHA-256 mismatch: got %x, want %s", sum, wantSHA256)
	}
	uid := DeriveUserID(userPub)
	t.Logf("GO_V2_USER_ID=%s", uid)
	const wantUID = "sc_u_33828677bd90d0e5908dd9118d51db2c"
	if uid != wantUID {
		t.Fatalf("v2 user_id mismatch: got %s, want %s", uid, wantUID)
	}

	cert := &sshcastv1.UserCert{
		UserId:           uid,
		UserPubkey:       userPub,
		IssuedAtUnixSec:  1700000000,
		ExpiresAtUnixSec: 1800000000,
	}
	if err := SignUserCert(cert, opPriv); err != nil {
		t.Fatalf("SignUserCert v2 failed: %v", err)
	}
	if len(cert.OperatorSignature) != V2SigSize {
		t.Fatalf("unexpected v2 cert sig len=%d", len(cert.OperatorSignature))
	}
	if err := VerifyUserCert(cert, userPub, 1750000000); err != nil {
		t.Fatalf("VerifyUserCert v2 failed: %v", err)
	}

	// Flip 1 bit in P-384 half -> must fail
	cert.OperatorSignature[1] ^= 0x01
	if err := VerifyUserCert(cert, userPub, 1750000000); err != ErrInvalidUserCertSig {
		t.Fatalf("expected ErrInvalidUserCertSig on P-384 tamper, got %v", err)
	}
	cert.OperatorSignature[1] ^= 0x01

	// Flip 1 bit in ML-DSA-65 half -> must fail
	cert.OperatorSignature[1+V2P384SigSize+5] ^= 0x01
	if err := VerifyUserCert(cert, userPub, 1750000000); err != ErrInvalidUserCertSig {
		t.Fatalf("expected ErrInvalidUserCertSig on ML-DSA tamper, got %v", err)
	}
	cert.OperatorSignature[1+V2P384SigSize+5] ^= 0x01

	grant := &sshcastv1.NodeGrant{
		UserId:           uid,
		UserPubkey:       userPub,
		NodeId:           "relay-v2.local",
		Role:             sshcastv1.NodeRole_NODE_ROLE_RELAY,
		NodePubkey:       relayPub,
		IssuedAtUnixSec:  1700000000,
		ExpiresAtUnixSec: 1800000000,
		UserCert:         cert,
	}
	if err := SignNodeGrant(grant, userPriv); err != nil {
		t.Fatalf("SignNodeGrant v2 failed: %v", err)
	}
	if err := VerifyNodeGrant(grant, 1750000000); err != nil {
		t.Fatalf("VerifyNodeGrant v2 failed: %v", err)
	}

	authMsg := &sshcastv1.NodeAuth{
		Grant:           grant,
		TimestampUnixMs: 1750000000000,
		Nonce:           bytes.Repeat([]byte{9}, 16),
	}
	if err := SignNodeAuth(authMsg, relayPriv); err != nil {
		t.Fatalf("SignNodeAuth v2 failed: %v", err)
	}
	if err := VerifyNodeAuth(authMsg, sshcastv1.NodeRole_NODE_ROLE_RELAY, 1750000005000, DefaultMaxClockSkewMs); err != nil {
		t.Fatalf("VerifyNodeAuth v2 failed: %v", err)
	}

	sreq := &sshcastv1.SignRequest{
		RequestId:       "req-v2-1",
		TimestampUnixMs: 1750000000000,
		KeyBlob:         []byte("ecdsa-sha2-nistp384-blob"),
		Data:            []byte("challenge-v2"),
		Flags:           0,
		ProcessContext: &sshcastv1.ProcessContext{
			Hostname: "relay-v2.local",
			Uid:      1000,
			Pid:      777,
			Comm:     "ssh",
			Cmdline:  "ssh host",
			Cwd:      "/tmp",
		},
		RelayGrant: grant,
		Auth:       authMsg,
	}
	if err := SignSignRequest(sreq, relayPriv); err != nil {
		t.Fatalf("SignSignRequest v2 failed: %v", err)
	}
	if err := VerifySignRequest(sreq, 1750000000); err != nil {
		t.Fatalf("VerifySignRequest v2 failed: %v", err)
	}
	t.Logf("GO_V2_SIG_MLDSA_HEX=%x", sreq.RelaySignature[1+V2P384SigSize:1+V2P384SigSize+64])
}

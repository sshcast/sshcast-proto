# `sshcast-proto`

Shared Protobuf wire protocol (`sshcast.v1`), **Protocol v2 Hybrid ECDSA P-384 + ML-DSA-65** (with Phase 2 dual-accept legacy v1 Ed25519) zero-trust application cryptography (`NodeGrant`, `NodeAuth`, end-to-end signed `SignRequest`), RFC 4252 `SSH_MSG_USERAUTH_REQUEST` payload parser, and compact `sc2_<base64>` / legacy `sc1_<base64>` enrollment bundle codec for the **Sshcast** Roaming SSH Agent architecture.

Exported simultaneously as:
1. **Rust crate** (`sshcast-proto`) used by [`sshcast-relay`](https://github.com/sshcast/sshcast-relay) and [`sshcast-client`](https://github.com/sshcast/sshcast-client).
2. **Go module** ([`stingr.net/go/sshcast-proto`](https://github.com/sshcast/sshcast-proto)) used by [`sshcast-server`](https://github.com/sshcast/sshcast-server).

## Features
- **Zero-Trust Edge Cryptography (`src/crypto.rs` & `pkg/auth/auth.go`):**
  - Byte-for-byte cross-language canonical **Protocol v2 Hybrid (ECDSA P-384 + ML-DSA-65)** and legacy v1 Ed25519 signatures for `NodeGrant` (signed by the user's root key), `NodeAuth` (per-RPC authentication with replay/skew protection), and `SignRequest` (end-to-end relay signature binding `hostname == node_id`, caller process ancestry, and challenge data).
  - Works transparently behind TLS-terminating proxies such as **Cloudflare**, **Ferron**, and **Nginx** (`grpc_pass` to `h2c`) without requiring edge mTLS client certificates.
- **RFC 4252 SSH Userauth Parser (`src/ssh.rs`):**
  - Inspects `SSH2_AGENTC_SIGN_REQUEST` payloads to extract `target_username`, `service_name`, `pubkey_algorithm`, and `session_id` when packet type `50` (`SSH_MSG_USERAUTH_REQUEST`) is signed.
- **Compact Enrollment Bundle (`src/bundle.rs`):**
  - Encodes and decodes `sc2_<base64>` (and legacy `sc1_<base64>`) tokens containing coordinator URLs, generated node private key seed (49B v2 hybrid or 32B v1 Ed25519), and user-signed `NodeGrant`.

## Testing

```bash
# Run Rust unit & cross-language parity tests
cargo test

# Run Go unit & cross-language parity tests
go test ./...
```

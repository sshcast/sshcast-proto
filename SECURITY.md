# Security Policy

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues, pull requests, or discussions.

Instead, please report suspected vulnerabilities privately through either:

- **GitHub Security Advisories:** [https://github.com/sshcast/sshcast-proto/security/advisories/new](https://github.com/sshcast/sshcast-proto/security/advisories/new)
- **Email:** `security@sshcast.net`

When submitting a report, please include:

- A description of the vulnerability and affected component(s) or version(s).
- Steps to reproduce or a minimal proof of concept.
- Potential security impact and any suggested mitigations.

We aim to acknowledge reports promptly, coordinate remediation across the Sshcast repositories (`sshcast-proto`, `sshcast-server`, `sshcast-relay`, `sshcast-client`), and publish a coordinated advisory once fixes are available.

## Zero-Trust Hybrid Cryptographic Threat Model

`sshcast-proto` implements the wire definitions and cross-language canonical application cryptography (`src/crypto.rs` and `pkg/auth/auth.go`) for the Sshcast architecture. New identity keys default to **Protocol v2 Hybrid ECDSA P-384 + ML-DSA-65** (`0x02` tag, 49-byte seed, 2,050-byte public key, 3,406-byte signature), while **Phase 2 dual-accept** retains verification compatibility for legacy v1 Ed25519 keys until operators enforce strict v2-only mode. Coordinators (`sshcast-server`) and TLS-terminating edge proxies (Cloudflare, Ferron, or Nginx `grpc_pass` to `h2c`) cannot forge identities or tamper with SSH signing requests without detection.

Each cryptographic layer uses explicit, domain-separated, length-prefixed canonical byte encodings (v2 suffixes `-v2\0`; legacy v1 uses `-v1\0`):

1. **`UserCert` (`sshcast-user-cert-v2\0` / `-v1\0`)**
   - Optional operator-signed certificate issued by a swarm operator key (`operator_pubkey`: `sc_op_pub2_...` or legacy `sc_op_pub_...`) authorizing a user's root public key (`user_pubkey`: `sc_pub2_...` or legacy `sc_pub_...`) and deterministic `user_id` (`sc_u_<hex16>`), with issuance and optional expiration timestamps (`issued_at_unix_sec`, `expires_at_unix_sec`).
   - When attached to a `NodeGrant`, verifiers validate the operator signature, expiration, and that `user_cert.user_pubkey` matches `grant.user_pubkey`.

2. **`NodeGrant` (`sshcast-node-grant-v2\0` / `-v1\0`)**
   - Signed by the user's root identity private key (`user_pubkey`), delegating a specific `node_id` and `NodeRole` (`NODE_ROLE_RELAY` or `NODE_ROLE_CLIENT`) to a node's public key (`node_pubkey`), with optional expiration (`expires_at_unix_sec`) and optional `user_cert`.
   - Enforces least-privilege role separation so a compromised relay cannot impersonate a workstation client or vice versa.

3. **`NodeAuth` (`sshcast-rpc-auth-v2\0` / `-v1\0`)**
   - Per-RPC and stream-handshake authentication token signed by the node's identity key (`node_pubkey`) over the embedded `NodeGrant`'s `user_signature`, a millisecond timestamp (`timestamp_unix_ms`), and a random `nonce`.
   - Verifiers enforce the embedded `NodeGrant`, expected `NodeRole`, signature validity, and bounded clock skew (default `DEFAULT_MAX_CLOCK_SKEW_MS` = 5 minutes) to prevent replay attacks without relying on edge mTLS certificates.

4. **End-to-End Signed `SignRequest` (`sshcast-sign-request-v2\0` / `-v1\0`)**
   - Relays sign every `SignRequest` end-to-end with their node identity key (`relay_signature`) over `request_id`, `timestamp_unix_ms`, `key_blob`, SSH challenge `data`, `flags`, caller `ProcessContext` (`hostname`, `uid`, `pid`, `comm`, `cmdline`, `cwd`, and process `ancestors`), parsed RFC 4252 `SshAuthContext` (`is_userauth_request`, `target_username`, `service_name`, `pubkey_algorithm`, `session_id`), and `relay_grant.user_signature`.
   - Workstation clients (`sshcast-client`) independently verify that `relay_grant` is valid for `NODE_ROLE_RELAY`, that `process_context.hostname` matches `relay_grant.node_id` (when `process_context` is present), and that `relay_signature` verifies under `relay_grant.node_pubkey`. A compromised coordinator or proxy cannot silently alter the SSH challenge payload, target username, or process ancestry seen by the user.

## Artifact Verification (SHA256 & Provenance)

When consuming released binaries, source archives, or packages from `https://github.com/sshcast`:

1. **SHA256 Checksum Verification**
   - Download the release artifact alongside its published `SHA256SUMS` file from the GitHub Release page and verify the digest locally before use:
     ```bash
     sha256sum -c SHA256SUMS --ignore-missing
     ```
     (On macOS, use `shasum -a 256 -c SHA256SUMS`.)

2. **Build Provenance Verification**
   - Where GitHub Release artifact attestations are published, verify SLSA build provenance with the GitHub CLI:
     ```bash
     gh attestation verify <artifact-file> --owner sshcast
     ```

3. **Source & Dependency Integrity**
   - Verify release tags and commit signatures in git when building from source, and build with locked dependencies (`cargo test --offline` / `Cargo.lock` and `go.sum` verification).

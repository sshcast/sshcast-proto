pub mod v1 {
    include!("pb/sshcast.v1.rs");
}

pub mod bundle;
pub mod crypto;
pub(crate) mod des3_pem;
pub mod dns;
pub mod e2ee;
pub(crate) mod ecdsa_ssh;
pub(crate) mod openssh_cipher;
pub mod p2p;
pub(crate) mod rsa_ssh;
pub mod ssh;

#[cfg(test)]
mod tests {
    use super::bundle::EnrollmentBundle;
    use super::crypto::{
        derive_user_id, format_operator_pubkey_token, format_user_pubkey_token, parse_pubkey_token,
        sign_node_auth, sign_node_grant, sign_sign_request, verify_node_auth, verify_node_grant,
        verify_sign_request, CryptoError, IdentitySigningKey, ALG_HYBRID_P384_MLDSA65,
        DEFAULT_MAX_CLOCK_SKEW_MS, V2_PUBKEY_LEN, V2_SIG_LEN,
    };
    use super::ssh::{parse_public_key_blob, parse_ssh_auth_context};
    use super::v1::{
        NodeAuth, NodeGrant, NodeRole, ProcessAncestor, ProcessContext, SignRequest, SshAuthContext,
    };
    use sha2::{Digest, Sha256};

    fn write_ssh_bytes(buf: &mut Vec<u8>, data: &[u8]) {
        buf.extend_from_slice(&(data.len() as u32).to_be_bytes());
        buf.extend_from_slice(data);
    }

    #[test]
    fn test_crypto_grant_auth_and_sign_request() {
        let user_sk = IdentitySigningKey::from_ed25519_seed(&[0x11; 32]);
        let relay_sk = IdentitySigningKey::from_ed25519_seed(&[0x22; 32]);

        let user_pk = user_sk.public_key_bytes();
        let relay_pk = relay_sk.public_key_bytes();

        let mut grant = NodeGrant {
            user_id: derive_user_id(&user_pk),
            user_pubkey: user_pk,
            node_id: "server-x.infra.local".to_string(),
            role: NodeRole::Relay as i32,
            node_pubkey: relay_pk,
            issued_at_unix_sec: 1_700_000_000,
            expires_at_unix_sec: 1_800_000_000,
            user_signature: Vec::new(),
            user_cert: None,
            user_enc_pubkey: Vec::new(),
        };

        sign_node_grant(&mut grant, &user_sk);
        assert!(verify_node_grant(&grant, 1_750_000_000).is_ok());
        assert_eq!(
            verify_node_grant(&grant, 1_800_000_001),
            Err(CryptoError::GrantExpired)
        );

        let mut auth = NodeAuth {
            grant: Some(grant.clone()),
            timestamp_unix_ms: 1_750_000_000_000,
            nonce: vec![1, 2, 3, 4, 5, 6, 7, 8],
            node_signature: Vec::new(),
        };
        sign_node_auth(&mut auth, &relay_sk).unwrap();
        assert!(verify_node_auth(
            &auth,
            Some(NodeRole::Relay),
            1_750_000_010_000,
            DEFAULT_MAX_CLOCK_SKEW_MS
        )
        .is_ok());

        let mut req = SignRequest {
            request_id: "req-001".to_string(),
            timestamp_unix_ms: 1_750_000_000_000,
            key_blob: b"ssh-ed25519-pubkey-blob".to_vec(),
            data: b"challenge-payload".to_vec(),
            flags: 0,
            process_context: Some(ProcessContext {
                hostname: "server-x.infra.local".to_string(),
                uid: 1000,
                pid: 41892,
                comm: "ssh".to_string(),
                cmdline: "ssh server-y scp -t /tmp".to_string(),
                cwd: "/home/pavel/rpmbuild".to_string(),
                ancestors: vec![
                    ProcessAncestor {
                        pid: 41890,
                        comm: "scp".to_string(),
                        cmdline: "scp pkg.rpm server-y:/tmp".to_string(),
                    },
                    ProcessAncestor {
                        pid: 1890,
                        comm: "zsh".to_string(),
                        cmdline: "-zsh".to_string(),
                    },
                ],
            }),
            ssh_auth_context: Some(SshAuthContext {
                is_userauth_request: true,
                target_username: "pavel".to_string(),
                service_name: "ssh-connection".to_string(),
                pubkey_algorithm: "ssh-ed25519".to_string(),
                session_id: vec![0xaa, 0xbb, 0xcc, 0xdd],
            }),
            relay_grant: Some(grant.clone()),
            relay_signature: Vec::new(),
            auth: Some(auth),
            key_tag: Vec::new(),
            encrypted_payload: None,
        };

        sign_sign_request(&mut req, &relay_sk).unwrap();
        assert!(verify_sign_request(&req, 1_750_000_000).is_ok());

        // Verify byte-for-byte cross-language parity with Go pkg/auth
        assert_eq!(
            hex::encode(&grant.user_signature),
            "4119f0a42f08f67f4d33e95dbe69ad8cf2515d2b5a730465a781dfa26148b5e73367aa9b811ab1cc79e699ce6a079108f3f118c9fd30027a26fa811bcef5c40f"
        );
        assert_eq!(
            hex::encode(&req.auth.as_ref().unwrap().node_signature),
            "d841770dc47940692537f2185d0a28b84768086a99dba89af2b64a59ec6772a4baee9e65d918fc2cfe83c8b97054d0c4b4ca46b4ffa6b2452aad96f1ab52cd07"
        );
        assert_eq!(
            hex::encode(&req.relay_signature),
            "b80a4716e2ac58b2f9615bec2feea0e148d9293dd1040179831e84b8ca5db1825f1f50430987d3ca8470d264f87033b0f98267f3dd32f1abc359ec703c38da00"
        );

        // Tamper with hostname -> must fail
        req.process_context.as_mut().unwrap().hostname = "spoofed.local".to_string();
        assert!(matches!(
            verify_sign_request(&req, 1_750_000_000),
            Err(CryptoError::HostnameMismatch { .. })
        ));
    }

    #[test]
    fn test_rfc4252_ssh_auth_context_parser() {
        let mut payload = Vec::new();
        let session_id = [0x10, 0x20, 0x30, 0x40];
        write_ssh_bytes(&mut payload, &session_id);
        payload.push(50); // SSH_MSG_USERAUTH_REQUEST
        write_ssh_bytes(&mut payload, b"root");
        write_ssh_bytes(&mut payload, b"ssh-connection");
        write_ssh_bytes(&mut payload, b"publickey");
        payload.push(1); // TRUE
        write_ssh_bytes(&mut payload, b"ssh-ed25519");
        write_ssh_bytes(&mut payload, b"dummy-pubkey-blob");

        let parsed = parse_ssh_auth_context(&payload);
        assert!(parsed.is_userauth_request);
        assert_eq!(parsed.target_username, "root");
        assert_eq!(parsed.service_name, "ssh-connection");
        assert_eq!(parsed.pubkey_algorithm, "ssh-ed25519");
        assert_eq!(parsed.session_id, session_id);

        // Non-userauth arbitrary data returns false
        let non_auth = parse_ssh_auth_context(b"arbitrary-sshsig-data");
        assert!(!non_auth.is_userauth_request);
    }

    #[test]
    fn test_parse_public_key_blob() {
        let mut blob = Vec::new();
        write_ssh_bytes(&mut blob, b"ssh-ed25519");
        write_ssh_bytes(&mut blob, &[0x42; 32]);

        let pk = parse_public_key_blob(blob.clone(), "pavel@workstation");
        assert_eq!(pk.key_type, "ssh-ed25519");
        assert_eq!(pk.comment, "pavel@workstation");
        assert!(pk.fingerprint_sha256.starts_with("SHA256:"));
    }

    #[test]
    fn test_enrollment_bundle_roundtrip() {
        let user_sk = IdentitySigningKey::from_ed25519_seed(&[0x11; 32]);
        let node_sk = IdentitySigningKey::from_ed25519_seed(&[0x33; 32]);

        let mut grant = NodeGrant {
            user_id: String::new(),
            user_pubkey: Vec::new(),
            node_id: "server-x.infra.local".to_string(),
            role: NodeRole::Relay as i32,
            node_pubkey: node_sk.public_key_bytes(),
            issued_at_unix_sec: 1_700_000_000,
            expires_at_unix_sec: 0,
            user_signature: Vec::new(),
            user_cert: None,
            user_enc_pubkey: Vec::new(),
        };
        sign_node_grant(&mut grant, &user_sk);

        let bundle = EnrollmentBundle::new(
            vec!["https://coord1.example.com".to_string()],
            node_sk.clone(),
            grant.clone(),
        );
        let token = bundle.encode().unwrap();
        assert!(token.starts_with("sc1_"));

        let decoded = EnrollmentBundle::decode(&token).unwrap();
        assert_eq!(decoded.servers, bundle.servers);
        assert_eq!(decoded.node_signing_key.seed_bytes(), node_sk.seed_bytes());
        assert_eq!(decoded.grant, grant);
        assert!(verify_node_grant(&decoded.grant, 1_750_000_000).is_ok());

        // v2 hybrid bundle roundtrip (sc2_)
        let user_v2 = IdentitySigningKey::from_v2_master_seed(&[0x44; 48]);
        let node_v2 = IdentitySigningKey::from_v2_master_seed(&[0x55; 48]);
        let mut grant_v2 = NodeGrant {
            user_id: String::new(),
            user_pubkey: Vec::new(),
            node_id: "relay-v2.infra.local".to_string(),
            role: NodeRole::Relay as i32,
            node_pubkey: node_v2.public_key_bytes(),
            issued_at_unix_sec: 1_700_000_000,
            expires_at_unix_sec: 0,
            user_signature: Vec::new(),
            user_cert: None,
            user_enc_pubkey: Vec::new(),
        };
        sign_node_grant(&mut grant_v2, &user_v2);
        let bundle_v2 = EnrollmentBundle::new(
            vec!["https://coord1.example.com".to_string()],
            node_v2.clone(),
            grant_v2.clone(),
        );
        let token_v2 = bundle_v2.encode().unwrap();
        assert!(token_v2.starts_with("sc2_"));
        let decoded_v2 = EnrollmentBundle::decode(&token_v2).unwrap();
        assert_eq!(decoded_v2.node_signing_key.seed_bytes(), node_v2.seed_bytes());
        assert_eq!(decoded_v2.grant, grant_v2);
        assert!(verify_node_grant(&decoded_v2.grant, 1_750_000_000).is_ok());
    }

    #[test]
    fn test_zellij_p2p_signing_stun_and_cipher() {
        use super::crypto::{sign_zellij_tunnel_frame, verify_zellij_tunnel_frame};
        use super::e2ee::{derive_user_e2ee_keys, HybridKemKeypair};
        use super::p2p::{
            build_stun_binding_request, derive_p2p_connection_keys, derive_zellij_tunnel_keys,
            open_zellij_tunnel_frame, parse_stun_binding_response, seal_zellij_tunnel_frame,
            P2pAeadStreamState, P2pAnswerHandshake, P2pCandidatesPayload, P2pEndpointHandshake,
            ZellijOpenAck, ZellijOpenInit, STUN_ATTR_XOR_MAPPED_ADDRESS, STUN_BINDING_RESPONSE,
            STUN_MAGIC_COOKIE, ZELLIJ_DIR_C2R, ZELLIJ_DIR_R2C,
        };
        use super::v1::{ZellijFrameType, ZellijTunnelFrame};
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine;

        let user_sk = IdentitySigningKey::from_ed25519_seed(&[0x11; 32]);
        let user_e2ee = derive_user_e2ee_keys(&user_sk.seed_bytes());
        let client_sk = IdentitySigningKey::from_ed25519_seed(&[0x22; 32]);
        let relay_sk = IdentitySigningKey::from_ed25519_seed(&[0x33; 32]);

        let mut client_grant = NodeGrant {
            user_id: String::new(),
            user_pubkey: Vec::new(),
            node_id: "bandura".to_string(),
            role: NodeRole::Client as i32,
            node_pubkey: client_sk.public_key_bytes(),
            issued_at_unix_sec: 1_700_000_000,
            expires_at_unix_sec: 0,
            user_signature: Vec::new(),
            user_cert: None,
            user_enc_pubkey: user_e2ee.user_enc_keypair.public_key_bytes(),
        };
        sign_node_grant(&mut client_grant, &user_sk);

        let mut relay_grant = NodeGrant {
            user_id: String::new(),
            user_pubkey: Vec::new(),
            node_id: "sunduk.stingr.net".to_string(),
            role: NodeRole::Relay as i32,
            node_pubkey: relay_sk.public_key_bytes(),
            issued_at_unix_sec: 1_700_000_000,
            expires_at_unix_sec: 0,
            user_signature: Vec::new(),
            user_cert: None,
            user_enc_pubkey: user_e2ee.user_enc_keypair.public_key_bytes(),
        };
        sign_node_grant(&mut relay_grant, &user_sk);

        // Relayed tunnel OPEN / OPEN_ACK + AEAD DATA roundtrip
        let open_kp = HybridKemKeypair::generate();
        let open_init = ZellijOpenInit {
            client_eph_kem_pubkey_b64: URL_SAFE_NO_PAD.encode(open_kp.public_key_slice()),
            client_salt_b64: URL_SAFE_NO_PAD.encode([0x12u8; 32]),
        };
        let mut open_frame = ZellijTunnelFrame {
            tunnel_id: "tun-1".to_string(),
            relay_node_id: "sunduk.stingr.net".to_string(),
            client_node_id: "bandura".to_string(),
            frame_type: ZellijFrameType::Open as i32,
            payload: open_init.to_bytes(),
            error_message: String::new(),
            sender_grant: Some(client_grant.clone()),
            sender_signature: Vec::new(),
            seq: 0,
        };
        sign_zellij_tunnel_frame(&mut open_frame, &client_sk).unwrap();
        let (ack_encap, ack_ss) =
            super::e2ee::hybrid_kem_encapsulate(open_kp.public_key_slice()).unwrap();
        let ack_body = ZellijOpenAck {
            relay_kem_encapsulation_b64: URL_SAFE_NO_PAD.encode(&ack_encap),
            relay_salt_b64: URL_SAFE_NO_PAD.encode([0x34u8; 32]),
        };
        let mut ack_frame = ZellijTunnelFrame {
            tunnel_id: "tun-1".to_string(),
            relay_node_id: "sunduk.stingr.net".to_string(),
            client_node_id: "bandura".to_string(),
            frame_type: ZellijFrameType::OpenAck as i32,
            payload: ack_body.to_bytes(),
            error_message: String::new(),
            sender_grant: Some(relay_grant.clone()),
            sender_signature: Vec::new(),
            seq: 0,
        };
        sign_zellij_tunnel_frame(&mut ack_frame, &relay_sk).unwrap();
        let dec_ss = open_kp.decapsulate(&ack_encap).unwrap();
        assert_eq!(*ack_ss, *dec_ss);
        let (c2r_k, r2c_k) = derive_zellij_tunnel_keys(
            "tun-1",
            "bandura",
            "sunduk.stingr.net",
            &dec_ss,
            &open_frame.sender_signature,
            &ack_frame.sender_signature,
            &[0x12u8; 32],
            &[0x34u8; 32],
        );
        let ct = seal_zellij_tunnel_frame(
            &c2r_k,
            "tun-1",
            ZellijFrameType::Data as i32,
            ZELLIJ_DIR_C2R,
            0,
            b"GET /work HTTP/1.1\r\n\r\n",
        );
        let pt = open_zellij_tunnel_frame(
            &c2r_k,
            "tun-1",
            ZellijFrameType::Data as i32,
            ZELLIJ_DIR_C2R,
            0,
            &ct,
        )
        .unwrap();
        assert_eq!(pt, b"GET /work HTTP/1.1\r\n\r\n");
        assert!(open_zellij_tunnel_frame(
            &r2c_k,
            "tun-1",
            ZellijFrameType::Data as i32,
            ZELLIJ_DIR_C2R,
            0,
            &ct
        )
        .is_err());

        // Direct P2P Hybrid KEM offer/answer + per-connection salt AEAD framing
        let offer_kp = HybridKemKeypair::generate();
        let offer_hs = P2pEndpointHandshake::new(
            vec!["192.168.1.10:50001".to_string()],
            vec!["203.0.113.10:50002".to_string()],
            offer_kp.public_key_slice(),
        );
        let mut offer_frame = ZellijTunnelFrame {
            tunnel_id: "p2p-1".to_string(),
            relay_node_id: "sunduk.stingr.net".to_string(),
            client_node_id: "bandura".to_string(),
            frame_type: ZellijFrameType::P2pOffer as i32,
            payload: offer_hs.to_bytes(),
            error_message: String::new(),
            sender_grant: Some(client_grant.clone()),
            sender_signature: Vec::new(),
            seq: 0,
        };
        sign_zellij_tunnel_frame(&mut offer_frame, &client_sk).unwrap();
        assert!(verify_zellij_tunnel_frame(
            &offer_frame,
            NodeRole::Client,
            &relay_grant.user_pubkey,
            1_750_000_000
        )
        .is_ok());

        let relay_cands = P2pCandidatesPayload {
            tcp_candidates: vec!["192.168.1.20:60001".to_string()],
            udp_candidates: vec!["198.51.100.20:60002".to_string()],
        };
        let (answer_hs, relay_master) = P2pAnswerHandshake::seal_from_offer(
            "p2p-1",
            &offer_hs,
            &offer_frame.sender_signature,
            &relay_cands,
        )
        .unwrap();
        let mut answer_frame = ZellijTunnelFrame {
            tunnel_id: "p2p-1".to_string(),
            relay_node_id: "sunduk.stingr.net".to_string(),
            client_node_id: "bandura".to_string(),
            frame_type: ZellijFrameType::P2pAnswer as i32,
            payload: answer_hs.to_bytes(),
            error_message: String::new(),
            sender_grant: Some(relay_grant.clone()),
            sender_signature: Vec::new(),
            seq: 0,
        };
        sign_zellij_tunnel_frame(&mut answer_frame, &relay_sk).unwrap();
        assert!(verify_zellij_tunnel_frame(
            &answer_frame,
            NodeRole::Relay,
            &client_grant.user_pubkey,
            1_750_000_000
        )
        .is_ok());

        let (opened_cands, client_master) = answer_hs
            .open_with_offer_key("p2p-1", &offer_kp, &offer_frame.sender_signature)
            .unwrap();
        assert_eq!(opened_cands, relay_cands);
        assert_eq!(*client_master, *relay_master);

        let (c_tok1, r_tok1, c2r_k1, _r2c_k1) =
            derive_p2p_connection_keys(&client_master, &[0x01; 32], &[0x02; 32]);
        let (_c_tok2, _r_tok2, c2r_k2, _r2c_k2) =
            derive_p2p_connection_keys(&client_master, &[0x03; 32], &[0x04; 32]);
        assert_ne!(*c_tok1, *r_tok1);
        assert_ne!(*c2r_k1, *c2r_k2);

        let mut tx = P2pAeadStreamState::new(*c2r_k1, ZELLIJ_DIR_C2R);
        let mut rx = P2pAeadStreamState::new(*c2r_k1, ZELLIJ_DIR_C2R);
        let orig = b"GET /work HTTP/1.1\r\nHost: 127.0.0.1:8082\r\n\r\n";
        let framed = tx.seal_frame(orig).unwrap();
        assert_eq!(rx.open_frame(&framed[4..]).unwrap(), orig);
        assert!(rx.open_frame(&framed[4..]).is_err());
        let _ = ZELLIJ_DIR_R2C;

        // STUN Binding Request + XOR-MAPPED-ADDRESS Response
        let (_req_pkt, tx_id) = build_stun_binding_request();
        let ip_u32 = u32::from_be_bytes([203, 0, 113, 42]) ^ STUN_MAGIC_COOKIE;
        let xport = 54321u16 ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
        let mut resp = Vec::new();
        resp.extend_from_slice(&STUN_BINDING_RESPONSE.to_be_bytes());
        resp.extend_from_slice(&12u16.to_be_bytes());
        resp.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
        resp.extend_from_slice(&tx_id);
        resp.extend_from_slice(&STUN_ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
        resp.extend_from_slice(&8u16.to_be_bytes());
        resp.push(0);
        resp.push(0x01); // IPv4
        resp.extend_from_slice(&xport.to_be_bytes());
        resp.extend_from_slice(&ip_u32.to_be_bytes());

        let parsed_addr = parse_stun_binding_response(&resp, &tx_id).unwrap();
        assert_eq!(parsed_addr.to_string(), "203.0.113.42:54321");
    }

    #[test]
    fn test_openssh_private_key_parse_and_sign() {
        use super::ssh::{LoadedSshKey, SshKeyError};

        // 1. Roundtrip in-memory PEM export + import + sign + verify
        let key = LoadedSshKey::generate_ed25519("pavel@sshcast-test");
        let pem = key.to_openssh_pem();
        let parsed = LoadedSshKey::parse_openssh_pem(&pem, None).unwrap();
        assert_eq!(parsed.key_blob(), key.key_blob());
        assert_eq!(parsed.fingerprint_sha256(), key.fingerprint_sha256());
        assert_eq!(parsed.comment(), "pavel@sshcast-test");
        assert_eq!(parsed.key_type(), "ssh-ed25519");

        let challenge = b"SSH2_AGENTC_SIGN_REQUEST test challenge payload";
        let sig_blob = parsed.sign_ssh_data(challenge, 0).unwrap();
        parsed.verify_ssh_signature_blob(challenge, &sig_blob).unwrap();

        // 2. Test real ssh-keygen output (unencrypted, aes256-ctr, and chacha20-poly1305@openssh.com)
        let tmp_dir = std::env::temp_dir().join(format!("sshcast_ssh_key_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::fs::create_dir_all(&tmp_dir).unwrap();

        // 2a. Unencrypted key via ssh-keygen
        let plain_path = tmp_dir.join("id_ed25519_plain");
        let status = std::process::Command::new("ssh-keygen")
            .args([
                "-q",
                "-t",
                "ed25519",
                "-N",
                "",
                "-C",
                "plain@test",
                "-f",
                plain_path.to_str().unwrap(),
            ])
            .status()
            .unwrap();
        assert!(status.success());
        let plain_pem = std::fs::read_to_string(&plain_path).unwrap();
        let loaded_plain = LoadedSshKey::parse_openssh_pem(&plain_pem, None).unwrap();
        assert_eq!(loaded_plain.comment(), "plain@test");
        let sig = loaded_plain.sign_ssh_data(challenge, 0).unwrap();
        loaded_plain.verify_ssh_signature_blob(challenge, &sig).unwrap();

        // 2b. Encrypted key with aes256-ctr (default) via ssh-keygen
        let aes_path = tmp_dir.join("id_ed25519_aes");
        let status = std::process::Command::new("ssh-keygen")
            .args([
                "-q",
                "-t",
                "ed25519",
                "-a",
                "4",
                "-Z",
                "aes256-ctr",
                "-N",
                "correct-horse-battery-staple",
                "-C",
                "aes@test",
                "-f",
                aes_path.to_str().unwrap(),
            ])
            .status()
            .unwrap();
        assert!(status.success());
        let aes_pem = std::fs::read_to_string(&aes_path).unwrap();
        assert!(matches!(
            LoadedSshKey::parse_openssh_pem(&aes_pem, None),
            Err(SshKeyError::PassphraseRequired)
        ));
        assert!(matches!(
            LoadedSshKey::parse_openssh_pem(&aes_pem, Some("wrong-passphrase")),
            Err(SshKeyError::InvalidPassphrase)
        ));
        let loaded_aes =
            LoadedSshKey::parse_openssh_pem(&aes_pem, Some("correct-horse-battery-staple")).unwrap();
        assert_eq!(loaded_aes.comment(), "aes@test");
        let sig_aes = loaded_aes.sign_ssh_data(challenge, 0).unwrap();
        loaded_aes.verify_ssh_signature_blob(challenge, &sig_aes).unwrap();

        // 2c. Encrypted key with chacha20-poly1305@openssh.com via ssh-keygen
        let chacha_path = tmp_dir.join("id_ed25519_chacha");
        let status = std::process::Command::new("ssh-keygen")
            .args([
                "-q",
                "-t",
                "ed25519",
                "-a",
                "4",
                "-Z",
                "chacha20-poly1305@openssh.com",
                "-N",
                "chacha-passphrase",
                "-C",
                "chacha@test",
                "-f",
                chacha_path.to_str().unwrap(),
            ])
            .status()
            .unwrap();
        assert!(status.success());
        let chacha_pem = std::fs::read_to_string(&chacha_path).unwrap();
        let loaded_chacha =
            LoadedSshKey::parse_openssh_pem(&chacha_pem, Some("chacha-passphrase")).unwrap();
        assert_eq!(loaded_chacha.comment(), "chacha@test");
        let sig_chacha = loaded_chacha.sign_ssh_data(challenge, 0).unwrap();
        loaded_chacha
            .verify_ssh_signature_blob(challenge, &sig_chacha)
            .unwrap();

        // 2d. RSA key in OpenSSH format and PKCS#1 PEM format via ssh-keygen
        let rsa_openssh_path = tmp_dir.join("id_rsa_openssh");
        let status = std::process::Command::new("ssh-keygen")
            .args([
                "-q",
                "-t",
                "rsa",
                "-b",
                "2048",
                "-N",
                "",
                "-C",
                "rsa-openssh@test",
                "-f",
                rsa_openssh_path.to_str().unwrap(),
            ])
            .status()
            .unwrap();
        assert!(status.success());
        let rsa_openssh_pem = std::fs::read_to_string(&rsa_openssh_path).unwrap();
        let loaded_rsa1 = LoadedSshKey::parse_openssh_pem(&rsa_openssh_pem, None).unwrap();
        assert_eq!(loaded_rsa1.key_type(), "ssh-rsa");
        assert_eq!(loaded_rsa1.comment(), "rsa-openssh@test");
        for flags in [0u32, 2u32, 4u32] {
            let sig = loaded_rsa1.sign_ssh_data(challenge, flags).unwrap();
            loaded_rsa1.verify_ssh_signature_blob(challenge, &sig).unwrap();
        }

        let rsa_pem_path = tmp_dir.join("id_rsa_pem");
        let status = std::process::Command::new("ssh-keygen")
            .args([
                "-q",
                "-t",
                "rsa",
                "-b",
                "2048",
                "-m",
                "PEM",
                "-N",
                "",
                "-C",
                "rsa-pem@test",
                "-f",
                rsa_pem_path.to_str().unwrap(),
            ])
            .status()
            .unwrap();
        assert!(status.success());
        let rsa_classic_pem = std::fs::read_to_string(&rsa_pem_path).unwrap();
        assert!(rsa_classic_pem.contains("BEGIN RSA PRIVATE KEY"));
        let loaded_rsa2 = LoadedSshKey::parse_openssh_pem(&rsa_classic_pem, None).unwrap();
        assert_eq!(loaded_rsa2.key_type(), "ssh-rsa");
        let sig_rsa2 = loaded_rsa2.sign_ssh_data(challenge, 4).unwrap();
        loaded_rsa2.verify_ssh_signature_blob(challenge, &sig_rsa2).unwrap();

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_des3_encrypted_rsa_pem_key() {
        use super::ssh::{LoadedSshKey, SshKeyError};
        const DES3_RSA_PEM: &str = "\
-----BEGIN RSA PRIVATE KEY-----
Proc-Type: 4,ENCRYPTED
DEK-Info: DES-EDE3-CBC,01AA5FFFC3713A44

RM9DdIv31APmzuuQMyH3nOOfBglW02vSPg4QoYPIxK+kds1lqSEoCpaPs6hIuGm7
mVD+kL+3Qax9up6uD4Mu4e5KjNqObbJtrrBAJt2UfGe8pwFkvS2u4+/ieYzO6iy3
bD0QoCWCO61iAKf4w3OZOH2NeIffzavjH8gIsS6LxwGFZzSyZNwl8O0KR5szQdSZ
lwQkHnYRS4MdiA7MK1OFlZalHoMkgSbPeOy50g74pwMYpZCp/3Gx1xtCGGPwVBQr
nUGErHN6TaRfqq1jZ380CfxISaAQNQ44NdTwIXeX7c+3Wg5q1cegrg6hIDUSSI6i
Unil9xBxhwfuaDPDz2Z8FDSDExtFGe/xD+KIZnq3Dfe0tJu0Djd7Zpn3EWxEQ1k5
QX0AxYU7qVXxIwX1ZvnUkWN18Zg44uWnbI7VejRuq2OHIUQf6LWe62giJs+acMCT
QwtMI+IyxXIGJFAOuqhPvoN7KPOo6E05j9HVy+eHQlse67/p1XmgWW2punn/lRp8
+0aqO7yfiNPZbURPKB3uXS+MiH89yCDGnxOfCqgKdVk9ZWTbeMkzLF3iS5O5v7yx
+LpaM/zUv5eMXS/1Cl3PqjCkvnPjKWpEP6lWPk7Mlmmo/VCPVgPdGmmPDsE+p71y
YE8bfRhW2pt+fJLu8vg07KdG4AvjgXH1OAA0+agQA7O4pHQ/bGGlx6cICKGvOV3+
dHzsFSX02JICYJ+3xAiZKj8TjmVqhFmWMbyPkhWT4auHGVfcrOhjb3tx1VEVYjsM
tz/jnMhOnAAZ8LfXYe2LujW8mR4jPR5sKBLyBcOhS5PHaS95a7pPfH5YrNDCa+iX
66eitDxco9Ookz1eK5j4wuSwFiGaQYEAvAGptOwnVz+chjegwSnHdoZgZUAM/mWz
rgXPsdymlKYOePbLUeXrZdJ2Mik6ThLWZjcz/hjdrdUaTbHMQkNjmsJCLompMfX+
ZNOnD08karqJj7lfWW2u0y2liuxyYo6ZOk0+J/CbthiuAao3IGLrf9pCD3vFwaS5
yTDuJbFwRN5hWGY9IPNojo2TOHGjJfhOU16OOp+tIoPZzXEXoqePG/F/OX8Ht8Mg
sYvCUf1sa7hPfdZLkhqRdayDqoAv53x1ZX11QXoVg1WOYnwsnyEF5bSl68V8GuuF
SHGQrb1ZP/czgjlZYZiZu4/a+byKsdUqt/Z3LHUm3uHrBDv4Fh3jA+LXimxeZb7d
M3KEhCAj7LnMa74wvQZybAyP+sAaywjdcHa5O+oNM3Bb1mzZcPuTP8gBxTmgzw3L
Df2TTqEVzArTVfjO7kyPDQkXMJDLTPezSUTvkNSieYraIY5VXaTDcaQVo3Vs7TEZ
LnBFAFLOuc1ezW2E2VX1PLC1KIdhbZDuQFztGVjHgPRYg6Oc8Dqc9a79v50Z5Iku
jJjnnEKSNAOdHtA35wLXu54frlvdjX0ke9avrx27/XVGzfPOjN8KVUS1gwmA+BeR
nJGOFJFTXXsIfIvFV4Nrd4iTnkwq6oZaW0yjHk+4UsAJ6xqxCZUE1sQrejKhmigs
O/ovlk9wRix3IoPnrJfrDxYCOePLCipAMH2xbnNOPT+xA2MZg8a/tTAcFM+f9uEq
-----END RSA PRIVATE KEY-----";

        assert!(matches!(
            LoadedSshKey::parse_openssh_pem(DES3_RSA_PEM, None),
            Err(SshKeyError::PassphraseRequired)
        ));
        assert!(matches!(
            LoadedSshKey::parse_openssh_pem(DES3_RSA_PEM, Some("wrong")),
            Err(SshKeyError::InvalidPassphrase)
        ));
        let key = LoadedSshKey::parse_openssh_pem(DES3_RSA_PEM, Some("secret123")).unwrap();
        assert_eq!(key.public_key_proto().key_type, "ssh-rsa");
        let sig = key.sign_ssh_data(b"hello des3 rsa", 4).unwrap();
        key.verify_ssh_signature_blob(b"hello des3 rsa", &sig)
            .unwrap();
    }

    #[test]
    fn test_dns_txt_parser_and_wire_codec() {
        use super::dns::{
            build_dns_txt_query, is_dns_discovery_entry, parse_dns_txt_response,
            parse_txt_coordinator_records, parse_txt_swarm_records, txt_lookup_qname,
        };

        assert_eq!(
            is_dns_discovery_entry("sshcast.net"),
            Some("sshcast.net".to_string())
        );
        assert_eq!(
            is_dns_discovery_entry("dns:sshcast.net"),
            Some("sshcast.net".to_string())
        );
        assert_eq!(is_dns_discovery_entry("https://c1.sshcast.net"), None);
        assert_eq!(txt_lookup_qname("sshcast.net"), "_sshcast.sshcast.net");
        assert_eq!(
            txt_lookup_qname("_sshcast.sshcast.net."),
            "_sshcast.sshcast.net"
        );

        let kv_records = vec![
            "v=sshcast1; coordinators=c1.sshcast.net,https://c2.sshcast.net/; operator=op.sshcast.net".to_string(),
            "c3.sshcast.net c1.sshcast.net".to_string(),
        ];
        let swarm = parse_txt_swarm_records(&kv_records);
        assert_eq!(
            swarm.servers,
            vec![
                "https://c1.sshcast.net".to_string(),
                "https://c2.sshcast.net".to_string(),
                "https://c3.sshcast.net".to_string(),
            ]
        );
        assert_eq!(
            swarm.operator_url,
            Some("https://op.sshcast.net".to_string())
        );
        assert_eq!(
            parse_txt_coordinator_records(&kv_records),
            vec![
                "https://c1.sshcast.net".to_string(),
                "https://c2.sshcast.net".to_string(),
                "https://c3.sshcast.net".to_string(),
            ]
        );

        let query = build_dns_txt_query("_sshcast.sshcast.net", 0x4242).unwrap();
        // Build a synthetic RFC 1035 response with compression pointer 0xC00C to question name
        let mut resp = Vec::new();
        resp.extend_from_slice(&0x4242u16.to_be_bytes());
        resp.extend_from_slice(&0x8180u16.to_be_bytes()); // standard response, no error
        resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
        resp.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT = 1
        resp.extend_from_slice(&0u16.to_be_bytes());
        resp.extend_from_slice(&0u16.to_be_bytes());
        resp.extend_from_slice(&query[12..]); // Echo question section
        resp.extend_from_slice(&0xC00Cu16.to_be_bytes()); // Name pointer to offset 12
        resp.extend_from_slice(&16u16.to_be_bytes()); // TYPE = TXT (16)
        resp.extend_from_slice(&1u16.to_be_bytes()); // CLASS = IN (1)
        resp.extend_from_slice(&300u32.to_be_bytes()); // TTL = 300
        let txt_str = b"c1.sshcast.net c2.sshcast.net";
        resp.extend_from_slice(&((txt_str.len() + 1) as u16).to_be_bytes()); // RDLENGTH
        resp.push(txt_str.len() as u8);
        resp.extend_from_slice(txt_str);

        let (txts, truncated) = parse_dns_txt_response(&resp, 0x4242).unwrap();
        assert!(!truncated);
        assert_eq!(txts, vec!["c1.sshcast.net c2.sshcast.net".to_string()]);
    }

    #[test]
    fn test_operator_user_cert_and_node_grant() {
        use super::bundle::{decode_user_cert_token, encode_user_cert_token};
        use super::crypto::{sign_user_cert, verify_user_cert};
        use super::v1::UserCert;

        let op_sk = IdentitySigningKey::from_ed25519_seed(&[0x55; 32]);
        let user_sk = IdentitySigningKey::from_ed25519_seed(&[0x11; 32]);
        let node_sk = IdentitySigningKey::from_ed25519_seed(&[0x22; 32]);
        let user_pk = user_sk.public_key_bytes();

        let mut cert = UserCert {
            user_id: derive_user_id(&user_pk),
            user_pubkey: user_pk.clone(),
            operator_pubkey: Vec::new(),
            issued_at_unix_sec: 1_700_000_000,
            expires_at_unix_sec: 1_800_000_000,
            operator_signature: Vec::new(),
        };
        sign_user_cert(&mut cert, &op_sk);
        assert!(verify_user_cert(&cert, &user_pk, 1_750_000_000).is_ok());

        let token = encode_user_cert_token(&cert);
        assert!(token.starts_with("sc_cert_"));
        let decoded_cert = decode_user_cert_token(&token).unwrap();
        assert_eq!(decoded_cert, cert);

        let mut grant = NodeGrant {
            user_id: String::new(),
            user_pubkey: Vec::new(),
            node_id: "macbook".to_string(),
            role: NodeRole::Client as i32,
            node_pubkey: node_sk.public_key_bytes(),
            issued_at_unix_sec: 1_700_000_000,
            expires_at_unix_sec: 0,
            user_signature: Vec::new(),
            user_cert: Some(decoded_cert),
            user_enc_pubkey: Vec::new(),
        };
        sign_node_grant(&mut grant, &user_sk);
        assert!(verify_node_grant(&grant, 1_750_000_000).is_ok());
    }

    #[test]
    fn test_openssh_ecdsa_p384_and_p521_parse_sign_and_interop() {
        use super::ssh::{LoadedSshKey, SshKeyError};
        use base64::engine::general_purpose::STANDARD;
        use base64::Engine;
        #[cfg(unix)]
        use std::os::unix::fs::PermissionsExt;

        let challenge = b"SSH2_AGENTC_SIGN_REQUEST ECDSA P-384/P-521 test payload";

        // 1. Seed derivation determinism & short-seed rejection
        assert!(LoadedSshKey::from_ecdsa_p384_seed(&[0x11; 47], "short").is_err());
        assert!(LoadedSshKey::from_ecdsa_p521_seed(&[0x22; 65], "short").is_err());

        let k384_a = LoadedSshKey::from_ecdsa_p384_seed(&[0x33; 64], "seed384@test").unwrap();
        let k384_b = LoadedSshKey::from_ecdsa_p384_seed(&[0x33; 64], "seed384@test").unwrap();
        assert_eq!(k384_a.key_blob(), k384_b.key_blob());
        assert_eq!(k384_a.key_type(), "ecdsa-sha2-nistp384");

        let k521_a = LoadedSshKey::from_ecdsa_p521_seed(&[0x44; 80], "seed521@test").unwrap();
        let k521_b = LoadedSshKey::from_ecdsa_p521_seed(&[0x44; 80], "seed521@test").unwrap();
        assert_eq!(k521_a.key_blob(), k521_b.key_blob());
        assert_eq!(k521_a.key_type(), "ecdsa-sha2-nistp521");

        // 2. Roundtrip generated keys (default P-384 + explicit P-521)
        let def_key = LoadedSshKey::generate_default("default-p384@test");
        assert_eq!(def_key.key_type(), "ecdsa-sha2-nistp384");
        let p521_key = LoadedSshKey::generate_ecdsa_p521("p521@test");
        assert_eq!(p521_key.key_type(), "ecdsa-sha2-nistp521");

        let tmp_dir =
            std::env::temp_dir().join(format!("sshcast_ecdsa_key_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::fs::create_dir_all(&tmp_dir).unwrap();

        for (idx, (generated, expected_type, bits_str)) in [
            (&def_key, "ecdsa-sha2-nistp384", "384"),
            (&p521_key, "ecdsa-sha2-nistp521", "521"),
        ]
        .into_iter()
        .enumerate()
        {
            // 2a. Internal PEM roundtrip + sign/verify
            let pem = generated.to_openssh_pem();
            let reparsed = LoadedSshKey::parse_openssh_pem(&pem, None).unwrap();
            assert_eq!(reparsed.key_type(), expected_type);
            assert_eq!(reparsed.key_blob(), generated.key_blob());
            assert_eq!(reparsed.fingerprint_sha256(), generated.fingerprint_sha256());
            assert_eq!(reparsed.comment(), generated.comment());
            let sig = reparsed.sign_ssh_data(challenge, 0).unwrap();
            reparsed.verify_ssh_signature_blob(challenge, &sig).unwrap();

            // 2b. Verify ssh-keygen agrees on public key blob & SHA256 fingerprint for our exported PEM
            let exported_path = tmp_dir.join(format!("exported_{idx}"));
            std::fs::write(&exported_path, &pem).unwrap();
            #[cfg(unix)]
            std::fs::set_permissions(&exported_path, std::fs::Permissions::from_mode(0o600)).unwrap();

            let y_out = std::process::Command::new("ssh-keygen")
                .args(["-y", "-f", exported_path.to_str().unwrap()])
                .output()
                .unwrap();
            assert!(
                y_out.status.success(),
                "ssh-keygen -y failed: {}",
                String::from_utf8_lossy(&y_out.stderr)
            );
            let y_line = String::from_utf8(y_out.stdout).unwrap();
            let mut parts = y_line.split_whitespace();
            assert_eq!(parts.next(), Some(expected_type));
            assert_eq!(parts.next(), Some(STANDARD.encode(generated.key_blob()).as_str()));

            let lf_out = std::process::Command::new("ssh-keygen")
                .args(["-lf", exported_path.to_str().unwrap()])
                .output()
                .unwrap();
            assert!(
                lf_out.status.success(),
                "ssh-keygen -lf failed: {}",
                String::from_utf8_lossy(&lf_out.stderr)
            );
            let lf_line = String::from_utf8(lf_out.stdout).unwrap();
            assert!(
                lf_line.contains(generated.fingerprint_sha256()),
                "fingerprint mismatch: {lf_line} vs {}",
                generated.fingerprint_sha256()
            );

            // 2c. OpenSSH unencrypted, aes256-ctr, chacha20-poly1305, SEC1 PEM, PKCS#8
            let plain_path = tmp_dir.join(format!("openssh_plain_{idx}"));
            let st = std::process::Command::new("ssh-keygen")
                .args([
                    "-q",
                    "-t",
                    "ecdsa",
                    "-b",
                    bits_str,
                    "-N",
                    "",
                    "-C",
                    "openssh-plain@test",
                    "-f",
                    plain_path.to_str().unwrap(),
                ])
                .status()
                .unwrap();
            assert!(st.success());
            let loaded =
                LoadedSshKey::parse_openssh_pem(&std::fs::read_to_string(&plain_path).unwrap(), None)
                    .unwrap();
            assert_eq!(loaded.key_type(), expected_type);
            assert_eq!(loaded.comment(), "openssh-plain@test");
            let sig = loaded.sign_ssh_data(challenge, 0).unwrap();
            loaded.verify_ssh_signature_blob(challenge, &sig).unwrap();

            for cipher in ["aes256-ctr", "chacha20-poly1305@openssh.com"] {
                let enc_path = tmp_dir.join(format!("openssh_{cipher}_{idx}"));
                let st = std::process::Command::new("ssh-keygen")
                    .args([
                        "-q",
                        "-t",
                        "ecdsa",
                        "-b",
                        bits_str,
                        "-a",
                        "4",
                        "-Z",
                        cipher,
                        "-N",
                        "ecdsa-passphrase",
                        "-C",
                        "openssh-enc@test",
                        "-f",
                        enc_path.to_str().unwrap(),
                    ])
                    .status()
                    .unwrap();
                assert!(st.success());
                let enc_pem = std::fs::read_to_string(&enc_path).unwrap();
                assert!(matches!(
                    LoadedSshKey::parse_openssh_pem(&enc_pem, None),
                    Err(SshKeyError::PassphraseRequired)
                ));
                assert!(matches!(
                    LoadedSshKey::parse_openssh_pem(&enc_pem, Some("wrong")),
                    Err(SshKeyError::InvalidPassphrase)
                ));
                let loaded_enc =
                    LoadedSshKey::parse_openssh_pem(&enc_pem, Some("ecdsa-passphrase")).unwrap();
                assert_eq!(loaded_enc.key_type(), expected_type);
                let sig = loaded_enc.sign_ssh_data(challenge, 0).unwrap();
                loaded_enc.verify_ssh_signature_blob(challenge, &sig).unwrap();
            }

            // SEC1 PEM (-m PEM)
            let sec1_path = tmp_dir.join(format!("sec1_pem_{idx}"));
            let st = std::process::Command::new("ssh-keygen")
                .args([
                    "-q",
                    "-t",
                    "ecdsa",
                    "-b",
                    bits_str,
                    "-m",
                    "PEM",
                    "-N",
                    "",
                    "-f",
                    sec1_path.to_str().unwrap(),
                ])
                .status()
                .unwrap();
            assert!(st.success());
            let sec1_pem = std::fs::read_to_string(&sec1_path).unwrap();
            assert!(sec1_pem.contains("BEGIN EC PRIVATE KEY"));
            let loaded_sec1 = LoadedSshKey::parse_openssh_pem(&sec1_pem, None).unwrap();
            assert_eq!(loaded_sec1.key_type(), expected_type);
            let sec1_pub_path = tmp_dir.join(format!("sec1_pem_{idx}.pub"));
            let sec1_pub_line = std::fs::read_to_string(&sec1_pub_path).unwrap();
            assert_eq!(
                sec1_pub_line.split_whitespace().nth(1),
                Some(STANDARD.encode(loaded_sec1.key_blob()).as_str())
            );
            let sig = loaded_sec1.sign_ssh_data(challenge, 0).unwrap();
            loaded_sec1.verify_ssh_signature_blob(challenge, &sig).unwrap();

            // PKCS#8 (-m PKCS8)
            let pkcs8_path = tmp_dir.join(format!("pkcs8_pem_{idx}"));
            let st = std::process::Command::new("ssh-keygen")
                .args([
                    "-q",
                    "-t",
                    "ecdsa",
                    "-b",
                    bits_str,
                    "-m",
                    "PKCS8",
                    "-N",
                    "",
                    "-f",
                    pkcs8_path.to_str().unwrap(),
                ])
                .status()
                .unwrap();
            assert!(st.success());
            let pkcs8_pem = std::fs::read_to_string(&pkcs8_path).unwrap();
            assert!(pkcs8_pem.contains("BEGIN PRIVATE KEY"));
            let loaded_pkcs8 = LoadedSshKey::parse_openssh_pem(&pkcs8_pem, None).unwrap();
            assert_eq!(loaded_pkcs8.key_type(), expected_type);
            let pkcs8_pub_path = tmp_dir.join(format!("pkcs8_pem_{idx}.pub"));
            let pkcs8_pub_line = std::fs::read_to_string(&pkcs8_pub_path).unwrap();
            assert_eq!(
                pkcs8_pub_line.split_whitespace().nth(1),
                Some(STANDARD.encode(loaded_pkcs8.key_blob()).as_str())
            );
            let sig = loaded_pkcs8.sign_ssh_data(challenge, 0).unwrap();
            loaded_pkcs8.verify_ssh_signature_blob(challenge, &sig).unwrap();
        }

        // 3. P-256 remains rejected (256-bit curve)
        let p256_path = tmp_dir.join("id_ecdsa_p256");
        let st = std::process::Command::new("ssh-keygen")
            .args(["-q", "-t", "ecdsa", "-b", "256", "-N", "", "-f", p256_path.to_str().unwrap()])
            .status()
            .unwrap();
        assert!(st.success());
        let p256_pem = std::fs::read_to_string(&p256_path).unwrap();
        assert!(matches!(
            LoadedSshKey::parse_openssh_pem(&p256_pem, None),
            Err(SshKeyError::UnsupportedKeyType(ref t)) if t == "ecdsa-sha2-nistp256"
        ));

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_v2_hybrid_identity_signing_verification_and_tokens() {
        use super::bundle::{decode_user_cert_token, encode_user_cert_token};
        use super::crypto::{sign_user_cert, sign_zellij_tunnel_frame, verify_user_cert, verify_zellij_tunnel_frame};
        use super::v1::{UserCert, ZellijFrameType, ZellijTunnelFrame};

        let op_sk = IdentitySigningKey::from_v2_master_seed(&[0x55; 48]);
        let user_sk = IdentitySigningKey::from_v2_master_seed(&[0x11; 48]);
        let relay_sk = IdentitySigningKey::from_v2_master_seed(&[0x22; 48]);
        let client_sk = IdentitySigningKey::from_v2_master_seed(&[0x33; 48]);

        let op_pk = op_sk.public_key_bytes();
        let user_pk = user_sk.public_key_bytes();
        let relay_pk = relay_sk.public_key_bytes();
        assert_eq!(op_pk.len(), V2_PUBKEY_LEN);
        assert_eq!(op_pk[0], ALG_HYBRID_P384_MLDSA65);
        assert_eq!(user_pk.len(), V2_PUBKEY_LEN);

        // Token formatting & parsing
        let user_tok = format_user_pubkey_token(&user_pk).unwrap();
        assert!(user_tok.starts_with("sc_pub2_"));
        assert_eq!(parse_pubkey_token(&user_tok).unwrap(), user_pk);

        let op_tok = format_operator_pubkey_token(&op_pk).unwrap();
        assert!(op_tok.starts_with("sc_op_pub2_"));
        assert_eq!(parse_pubkey_token(&op_tok).unwrap(), op_pk);

        // Print SHA-256 of deterministic user_pk and user_id for cross-language Go parity
        let user_pk_sha = hex::encode(Sha256::digest(&user_pk));
        assert_eq!(
            user_pk_sha,
            "03b6ebf3b142dcb93ae35cfec2bc363bd3a18abfd1fd4356fd853b0cb0113538"
        );
        let uid = derive_user_id(&user_pk);
        assert_eq!(uid, "sc_u_33828677bd90d0e5908dd9118d51db2c");
        let cross_sig = user_sk.sign(b"sshcast-cross-lang-v2");
        assert_eq!(cross_sig.len(), V2_SIG_LEN);
        assert!(super::crypto::verify_signature_bytes(&user_pk, b"sshcast-cross-lang-v2", &cross_sig).is_ok());
        assert_eq!(cross_sig[0], ALG_HYBRID_P384_MLDSA65);
        assert_eq!(
            cross_sig[1 + 96..].len(),
            super::crypto::V2_MLDSA65_SIG_LEN
        );

        // Seed roundtrip
        let seed_bytes = user_sk.seed_bytes();
        assert_eq!(seed_bytes.len(), 49);
        let reparsed_sk = IdentitySigningKey::from_seed_bytes(&seed_bytes).unwrap();
        assert_eq!(reparsed_sk.public_key_bytes(), user_pk);

        let mut cert = UserCert {
            user_id: uid.clone(),
            user_pubkey: user_pk.clone(),
            operator_pubkey: Vec::new(),
            issued_at_unix_sec: 1_700_000_000,
            expires_at_unix_sec: 1_800_000_000,
            operator_signature: Vec::new(),
        };
        sign_user_cert(&mut cert, &op_sk);
        assert_eq!(cert.operator_signature.len(), V2_SIG_LEN);
        assert!(verify_user_cert(&cert, &user_pk, 1_750_000_000).is_ok());

        // Flip 1 bit in P-384 half of signature -> must fail
        let mut bad_p384_cert = cert.clone();
        bad_p384_cert.operator_signature[1] ^= 0x01;
        assert_eq!(
            verify_user_cert(&bad_p384_cert, &user_pk, 1_750_000_000),
            Err(CryptoError::InvalidUserCertSignature)
        );

        // Flip 1 bit in ML-DSA-65 half of signature -> must fail
        let mut bad_mldsa_cert = cert.clone();
        bad_mldsa_cert.operator_signature[1 + 96 + 10] ^= 0x01;
        assert_eq!(
            verify_user_cert(&bad_mldsa_cert, &user_pk, 1_750_000_000),
            Err(CryptoError::InvalidUserCertSignature)
        );

        let cert_tok = encode_user_cert_token(&cert);
        let decoded_cert = decode_user_cert_token(&cert_tok).unwrap();

        let mut relay_grant = NodeGrant {
            user_id: uid.clone(),
            user_pubkey: user_pk.clone(),
            node_id: "relay-v2.local".to_string(),
            role: NodeRole::Relay as i32,
            node_pubkey: relay_pk.clone(),
            issued_at_unix_sec: 1_700_000_000,
            expires_at_unix_sec: 1_800_000_000,
            user_signature: Vec::new(),
            user_cert: Some(decoded_cert),
            user_enc_pubkey: Vec::new(),
        };
        sign_node_grant(&mut relay_grant, &user_sk);
        assert_eq!(relay_grant.user_signature.len(), V2_SIG_LEN);
        assert!(verify_node_grant(&relay_grant, 1_750_000_000).is_ok());

        let auth = super::crypto::create_node_auth_with_nonce(
            relay_grant.clone(),
            &relay_sk,
            1_750_000_000_000,
            vec![9; 16],
        )
        .unwrap();
        assert_eq!(auth.node_signature.len(), V2_SIG_LEN);
        assert!(verify_node_auth(
            &auth,
            Some(NodeRole::Relay),
            1_750_000_005_000,
            DEFAULT_MAX_CLOCK_SKEW_MS
        )
        .is_ok());

        let mut sreq = SignRequest {
            request_id: "req-v2-1".to_string(),
            timestamp_unix_ms: 1_750_000_000_000,
            key_blob: b"ecdsa-sha2-nistp384-blob".to_vec(),
            data: b"challenge-v2".to_vec(),
            flags: 0,
            process_context: Some(ProcessContext {
                hostname: "relay-v2.local".to_string(),
                uid: 1000,
                pid: 777,
                comm: "ssh".to_string(),
                cmdline: "ssh host".to_string(),
                cwd: "/tmp".to_string(),
                ancestors: Vec::new(),
            }),
            ssh_auth_context: None,
            relay_grant: Some(relay_grant.clone()),
            relay_signature: Vec::new(),
            auth: Some(auth.clone()),
            key_tag: Vec::new(),
            encrypted_payload: None,
        };
        sign_sign_request(&mut sreq, &relay_sk).unwrap();
        assert_eq!(sreq.relay_signature.len(), V2_SIG_LEN);
        assert!(verify_sign_request(&sreq, 1_750_000_000).is_ok());

        // Tamper ML-DSA half of SignRequest -> fail
        let mut bad_sreq = sreq.clone();
        bad_sreq.relay_signature[200] ^= 0x80;
        assert_eq!(
            verify_sign_request(&bad_sreq, 1_750_000_000),
            Err(CryptoError::InvalidRelaySignature)
        );

        // Mixed v1 user root + v2 client node grant & Zellij frame
        let mixed_user_v1 = IdentitySigningKey::from_ed25519_seed(&[0x77; 32]);
        let mut mixed_client_grant = NodeGrant {
            user_id: String::new(),
            user_pubkey: Vec::new(),
            node_id: "mixed-client".to_string(),
            role: NodeRole::Client as i32,
            node_pubkey: client_sk.public_key_bytes(),
            issued_at_unix_sec: 1_700_000_000,
            expires_at_unix_sec: 0,
            user_signature: Vec::new(),
            user_cert: None,
            user_enc_pubkey: Vec::new(),
        };
        sign_node_grant(&mut mixed_client_grant, &mixed_user_v1);
        assert_eq!(mixed_client_grant.user_signature.len(), 64);
        assert!(verify_node_grant(&mixed_client_grant, 1_750_000_000).is_ok());

        let mut zf = ZellijTunnelFrame {
            tunnel_id: "t-v2".to_string(),
            relay_node_id: "relay-v2.local".to_string(),
            client_node_id: "mixed-client".to_string(),
            frame_type: ZellijFrameType::Open as i32,
            payload: b"hello".to_vec(),
            error_message: String::new(),
            sender_grant: Some(mixed_client_grant),
            sender_signature: Vec::new(),
            seq: 0,
        };
        sign_zellij_tunnel_frame(&mut zf, &client_sk).unwrap();
        assert_eq!(zf.sender_signature.len(), V2_SIG_LEN);
        assert!(verify_zellij_tunnel_frame(
            &zf,
            NodeRole::Client,
            &mixed_user_v1.public_key_bytes(),
            1_750_000_000
        )
        .is_ok());

    }
}

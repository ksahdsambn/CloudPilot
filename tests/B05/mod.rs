//! Stage B task B05 integration test suite (`AWS-01.5`, `ID-01`, `LOG-01`).
//!
//! Covers:
//! - MasterKeyRing loading from restricted Docker secret files (`0400`/`0600` Unix mode enforcement)
//! - AES-256-GCM encryption/decryption roundtrip with 96-bit cryptographic random nonces
//! - Unique nonces across identical plaintexts
//! - Cross-object, cross-credential, and cross-version AAD tamper rejection
//! - Bit-flip authentication tag / nonce / ciphertext tamper rejection
//! - Versioned key rotation (`v1 -> v2`) & recovery + retired-key fail-closed behavior
//! - Missing, unreadable, empty, malformed, and all-zero key file fail-closed + security alerts
//! - Insecure file mode rejection (`0644`, `0640`, `0700`, `0444`)
//! - Zero secret leakage in `Debug`, `Display`, error messages, and redaction helpers

use cp_core::{EncryptedPayload, ErrorCode, SecretCipher};
use cp_providers::secrets::{
    init_secrets_dir_idempotent, mask_access_key_id, redact_optional_secret, redact_secret,
    AesGcmSecretCipher, KeyFilePolicy, MasterKey, MasterKeyRing, RecordingSecurityAlertSink,
    RedactedBytes, RedactedString, SecurityAlertKind, AES_GCM_NONCE_LEN, DEFAULT_BACKUP_KEY_FILE,
    DEFAULT_DB_PASSWORD_FILE, DEFAULT_MASTER_KEY_FILE, MASTER_KEY_LEN,
};
use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use tempfile::TempDir;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

fn write_secret_file(path: &Path, contents: &[u8], mode: u32) {
    fs::write(path, contents).expect("write secret file");
    #[cfg(unix)]
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("set permissions");
    #[cfg(not(unix))]
    let _ = mode;
}

fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[test]
fn b05_encrypt_decrypt_roundtrip_all_key_formats() {
    let tmp = TempDir::new().expect("tempdir");

    // 1) Raw 32-byte binary key with 0400 permissions
    let raw_key_path = tmp.path().join("master_key_raw");
    let raw_key_bytes: [u8; MASTER_KEY_LEN] = [
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        0x01, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xa0, 0xb0, 0xc0, 0xd0, 0xe0,
        0xf0, 0x02,
    ];
    write_secret_file(&raw_key_path, &raw_key_bytes, 0o400);
    let ring_raw = MasterKeyRing::from_file(1, &raw_key_path, KeyFilePolicy::strict())
        .expect("load 0400 raw key");
    let cipher_raw = AesGcmSecretCipher::new(ring_raw).expect("cipher raw");

    let secret = br#"{"access_key_id":"AKIAIOSFODNN7EXAMPLE","secret":"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}"#;
    let encrypted = cipher_raw
        .encrypt_for_object("cloud_credential", "cred_01JABC", secret)
        .expect("encrypt json credential");
    assert_eq!(encrypted.key_version, 1);
    assert_eq!(encrypted.nonce.len(), AES_GCM_NONCE_LEN);

    let decrypted = cipher_raw
        .decrypt_for_object("cloud_credential", "cred_01JABC", &encrypted)
        .expect("decrypt json credential");
    assert_eq!(decrypted.as_slice(), secret);

    // Also test empty plaintext roundtrip via SecretCipher trait
    let trait_cipher: &dyn SecretCipher = &cipher_raw;
    let empty_enc = trait_cipher
        .encrypt(b"dns_provider:dns_01:1", b"")
        .expect("encrypt empty");
    let empty_dec = trait_cipher
        .decrypt(b"dns_provider:dns_01:1", &empty_enc)
        .expect("decrypt empty");
    assert!(empty_dec.is_empty());

    // 2) 64-char hex key with trailing newline and 0600 permissions
    let hex_key_path = tmp.path().join("master_key_hex");
    let hex_content = format!("{}\n", to_hex(&raw_key_bytes));
    write_secret_file(&hex_key_path, hex_content.as_bytes(), 0o600);
    let ring_hex = MasterKeyRing::from_file(1, &hex_key_path, KeyFilePolicy::strict())
        .expect("load 0600 hex key");
    let cipher_hex = AesGcmSecretCipher::new(ring_hex).expect("cipher hex");
    // Cross-verify hex key decodes to the exact same key bytes
    let cross_dec = cipher_hex
        .decrypt_for_object("cloud_credential", "cred_01JABC", &encrypted)
        .expect("decrypt with hex-loaded identical key");
    assert_eq!(cross_dec.as_slice(), secret);

    // 3) Standard base64-encoded 32-byte key (44 chars) with whitespace and 0400 permissions
    // Base64 of 32 bytes `[0x42; 32]` is `"QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI="`
    let b64_key_path = tmp.path().join("master_key_b64");
    write_secret_file(
        &b64_key_path,
        b"  QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI= \n",
        0o400,
    );
    let ring_b64 = MasterKeyRing::from_file(1, &b64_key_path, KeyFilePolicy::strict())
        .expect("load 0400 base64 key");
    let cipher_b64 = AesGcmSecretCipher::new(ring_b64).expect("cipher b64");
    let b64_enc = cipher_b64
        .encrypt_for_object("notification_channel", "notif_77", b"tg-bot-token")
        .expect("encrypt with b64 key");
    let b64_dec = cipher_b64
        .decrypt_for_object("notification_channel", "notif_77", &b64_enc)
        .expect("decrypt with b64 key");
    assert_eq!(b64_dec.as_slice(), b"tg-bot-token");
}

#[test]
fn b05_unique_nonces_across_identical_plaintexts() {
    let key = MasterKey::generate().expect("generate key");
    let ring = MasterKeyRing::from_keys(1, [(1, key)]).expect("ring");
    let cipher = AesGcmSecretCipher::new(ring).expect("cipher");

    let mut nonces: HashSet<Vec<u8>> = HashSet::new();
    let mut ciphertexts: HashSet<Vec<u8>> = HashSet::new();

    for _ in 0..64 {
        let payload = cipher
            .encrypt_for_object(
                "cloud_credential",
                "cred_same",
                b"identical-plaintext-secret",
            )
            .expect("encrypt");
        assert_eq!(payload.nonce.len(), AES_GCM_NONCE_LEN);
        assert!(
            nonces.insert(payload.nonce.clone()),
            "duplicate 96-bit nonce detected across identical plaintexts"
        );
        assert!(
            ciphertexts.insert(payload.ciphertext.clone()),
            "duplicate ciphertext detected across identical plaintexts"
        );
    }
}

#[test]
fn b05_cross_object_cross_credential_and_cross_version_aad_tamper_rejection() {
    let sink = Arc::new(RecordingSecurityAlertSink::new());
    let key_v1 = MasterKey::from_raw_bytes([0x21; MASTER_KEY_LEN]).expect("key v1");
    let key_v2 = MasterKey::from_raw_bytes([0x22; MASTER_KEY_LEN]).expect("key v2");
    let ring = MasterKeyRing::from_keys_with_sink(1, [(1, key_v1), (2, key_v2)], sink.clone())
        .expect("ring");
    let cipher = AesGcmSecretCipher::with_alert_sink(ring, sink.clone()).expect("cipher");

    let payload = cipher
        .encrypt_for_object("cloud_credential", "cred_owner_a", b"secret-for-a")
        .expect("encrypt");

    // 1) Cross-credential transplant (same object_type, different object_id)
    let err_cross_id = cipher
        .decrypt_for_object("cloud_credential", "cred_owner_b", &payload)
        .expect_err("must reject cross-credential AAD transplant");
    assert_eq!(err_cross_id.code, ErrorCode::EncryptionError);

    // 2) Cross-object-type transplant (different object_type, same object_id)
    let err_cross_type = cipher
        .decrypt_for_object("dns_provider", "cred_owner_a", &payload)
        .expect_err("must reject cross-object-type AAD transplant");
    assert_eq!(err_cross_type.code, ErrorCode::EncryptionError);

    // 3) Key version tampering in payload metadata (even when key v2 is loaded)
    let mut version_tampered = payload.clone();
    version_tampered.key_version = 2;
    let err_cross_ver = cipher
        .decrypt_for_object("cloud_credential", "cred_owner_a", &version_tampered)
        .expect_err("must reject key_version tampering");
    assert_eq!(err_cross_ver.code, ErrorCode::EncryptionError);

    // 4) Even if key v1 and key v2 had identical key bytes, effective AAD binds key_version!
    let same_bytes_ring = MasterKeyRing::from_keys_with_sink(
        1,
        [
            (
                1,
                MasterKey::from_raw_bytes([0x33; MASTER_KEY_LEN]).unwrap(),
            ),
            (
                2,
                MasterKey::from_raw_bytes([0x33; MASTER_KEY_LEN]).unwrap(),
            ),
        ],
        sink.clone(),
    )
    .expect("same-bytes ring");
    let same_bytes_cipher =
        AesGcmSecretCipher::with_alert_sink(same_bytes_ring, sink.clone()).expect("cipher");
    let raw_payload = same_bytes_cipher
        .encrypt(b"cloud_credential:cred_x", b"secret-x")
        .expect("encrypt raw");
    let mut raw_version_tampered = raw_payload.clone();
    raw_version_tampered.key_version = 2;
    let err_raw_ver = same_bytes_cipher
        .decrypt(b"cloud_credential:cred_x", &raw_version_tampered)
        .expect_err("effective AAD must reject key_version mutation even with identical key bytes");
    assert_eq!(err_raw_ver.code, ErrorCode::EncryptionError);

    // 5) Invalid AAD components must fail closed (delimiter collision prevention)
    assert!(AesGcmSecretCipher::build_aad("", "cred_1", 1).is_err());
    assert!(AesGcmSecretCipher::build_aad("cred", "", 1).is_err());
    assert!(AesGcmSecretCipher::build_aad("a:b", "c", 1).is_err());
    assert!(AesGcmSecretCipher::build_aad("a", "b:c", 1).is_err());
    assert!(AesGcmSecretCipher::build_aad("a", "b\0c", 1).is_err());
    assert!(AesGcmSecretCipher::build_aad("cred", "id", 0).is_err());

    assert_eq!(cipher.alert_count(), 3);
    assert!(sink
        .alerts()
        .iter()
        .any(|a| a.kind == SecurityAlertKind::AadMismatchOrTampered));
}

#[test]
fn b05_bit_flip_auth_tag_and_nonce_tamper_rejection() {
    let sink = Arc::new(RecordingSecurityAlertSink::new());
    let key = MasterKey::generate().expect("key");
    let ring = MasterKeyRing::from_keys_with_sink(1, [(1, key)], sink.clone()).expect("ring");
    let cipher = AesGcmSecretCipher::with_alert_sink(ring, sink.clone()).expect("cipher");

    let payload = cipher
        .encrypt_for_object("user_mfa_totp", "user_01", b"JBSWY3DPEHPK3PXP")
        .expect("encrypt");

    // 1) Flip bit in ciphertext body
    let mut ct_flipped = payload.clone();
    ct_flipped.ciphertext[0] ^= 0x01;
    let err_ct = cipher
        .decrypt_for_object("user_mfa_totp", "user_01", &ct_flipped)
        .expect_err("bit-flipped ciphertext must fail");
    assert_eq!(err_ct.code, ErrorCode::EncryptionError);

    // 2) Flip bit in trailing 16-byte GCM auth tag
    let mut tag_flipped = payload.clone();
    let last_idx = tag_flipped.ciphertext.len() - 1;
    tag_flipped.ciphertext[last_idx] ^= 0x80;
    let err_tag = cipher
        .decrypt_for_object("user_mfa_totp", "user_01", &tag_flipped)
        .expect_err("bit-flipped auth tag must fail");
    assert_eq!(err_tag.code, ErrorCode::EncryptionError);

    // 3) Flip bit in 96-bit nonce
    let mut nonce_flipped = payload.clone();
    nonce_flipped.nonce[0] ^= 0x01;
    let err_nonce = cipher
        .decrypt_for_object("user_mfa_totp", "user_01", &nonce_flipped)
        .expect_err("bit-flipped nonce must fail");
    assert_eq!(err_nonce.code, ErrorCode::EncryptionError);

    // 4) Wrong nonce length
    let mut short_nonce = payload.clone();
    short_nonce.nonce.pop();
    let err_short_nonce = cipher
        .decrypt_for_object("user_mfa_totp", "user_01", &short_nonce)
        .expect_err("short nonce must fail");
    assert_eq!(err_short_nonce.code, ErrorCode::EncryptionError);

    // 5) Truncated ciphertext shorter than 16-byte GCM tag
    let short_ct = EncryptedPayload {
        key_version: 1,
        nonce: payload.nonce.clone(),
        ciphertext: vec![0u8; 15],
    };
    let err_short_ct = cipher
        .decrypt_for_object("user_mfa_totp", "user_01", &short_ct)
        .expect_err("truncated ciphertext must fail");
    assert_eq!(err_short_ct.code, ErrorCode::EncryptionError);

    let alerts = sink.alerts();
    assert!(
        alerts
            .iter()
            .filter(|a| a.kind == SecurityAlertKind::AadMismatchOrTampered)
            .count()
            >= 3
    );
    assert!(alerts
        .iter()
        .any(|a| a.kind == SecurityAlertKind::InvalidNonceLength));
    assert!(alerts
        .iter()
        .any(|a| a.kind == SecurityAlertKind::CiphertextTooShort));
}

#[test]
fn b05_versioned_key_rotation_and_recovery() {
    let tmp = TempDir::new().expect("tempdir");
    let sink = Arc::new(RecordingSecurityAlertSink::new());

    // Start with Docker secret master_key (v1)
    let v1_path = tmp.path().join(DEFAULT_MASTER_KEY_FILE);
    let v1_hex = to_hex(&[0x41; MASTER_KEY_LEN]);
    write_secret_file(&v1_path, v1_hex.as_bytes(), 0o400);

    let ring_v1 = MasterKeyRing::from_secrets_dir_with_sink(
        tmp.path(),
        None,
        KeyFilePolicy::strict(),
        sink.clone(),
    )
    .expect("load v1 keyring");
    assert_eq!(ring_v1.active_version(), 1);
    assert_eq!(ring_v1.versions(), vec![1]);

    let cipher_v1 = AesGcmSecretCipher::with_alert_sink(ring_v1, sink.clone()).expect("cipher v1");
    let old_cred = cipher_v1
        .encrypt_for_object("cloud_credential", "cred_prod", b"aws-secret-key-v1")
        .expect("encrypt with v1");
    let old_raw = cipher_v1
        .encrypt(b"instance_template:tpl_1", b"#!/bin/bash\necho hi\n")
        .expect("encrypt raw with v1");
    assert_eq!(old_cred.key_version, 1);
    assert_eq!(old_raw.key_version, 1);

    // Mount master_key_v2 (0600) alongside v1 and reload keyring -> auto-selects v2 as active
    let v2_path = tmp.path().join("master_key_v2");
    let v2_hex = to_hex(&[0x52; MASTER_KEY_LEN]);
    write_secret_file(&v2_path, v2_hex.as_bytes(), 0o600);

    let ring_v2 = MasterKeyRing::from_secrets_dir_with_sink(
        tmp.path(),
        None,
        KeyFilePolicy::strict(),
        sink.clone(),
    )
    .expect("load v1+v2 keyring");
    assert_eq!(ring_v2.active_version(), 2);
    assert_eq!(ring_v2.versions(), vec![1, 2]);

    let cipher_v2 = AesGcmSecretCipher::with_alert_sink(ring_v2, sink.clone()).expect("cipher v2");
    assert_eq!(cipher_v2.current_key_version(), 2);

    // Existing v1 secrets remain recoverable before rotation
    let recovered_before_rotation = cipher_v2
        .decrypt_for_object("cloud_credential", "cred_prod", &old_cred)
        .expect("decrypt v1 secret under v1+v2 keyring");
    assert_eq!(recovered_before_rotation.as_slice(), b"aws-secret-key-v1");

    // Rotate v1 -> v2 with fresh nonce and re-bound AAD
    let rotated_cred = cipher_v2
        .rotate_ciphertext("cloud_credential", "cred_prod", &old_cred)
        .expect("rotate credential ciphertext");
    assert_eq!(rotated_cred.key_version, 2);
    assert_ne!(rotated_cred.nonce, old_cred.nonce);
    assert_ne!(rotated_cred.ciphertext, old_cred.ciphertext);

    let rotated_raw = cipher_v2
        .rotate_ciphertext_with_aad(b"instance_template:tpl_1", &old_raw)
        .expect("rotate raw payload");
    assert_eq!(rotated_raw.key_version, 2);
    assert_ne!(rotated_raw.nonce, old_raw.nonce);

    // Retire v1 key file -> only v2 remains loaded
    fs::remove_file(&v1_path).expect("remove retired v1 key");
    let ring_v2_only = MasterKeyRing::from_secrets_dir_with_sink(
        tmp.path(),
        None,
        KeyFilePolicy::strict(),
        sink.clone(),
    )
    .expect("load v2-only keyring");
    assert_eq!(ring_v2_only.versions(), vec![2]);
    let cipher_v2_only =
        AesGcmSecretCipher::with_alert_sink(ring_v2_only, sink.clone()).expect("cipher v2-only");

    // Rotated secrets decrypt cleanly with v2-only keyring
    let dec_rotated = cipher_v2_only
        .decrypt_for_object("cloud_credential", "cred_prod", &rotated_cred)
        .expect("decrypt rotated cred");
    assert_eq!(dec_rotated.as_slice(), b"aws-secret-key-v1");

    let dec_rotated_raw = cipher_v2_only
        .decrypt(b"instance_template:tpl_1", &rotated_raw)
        .expect("decrypt rotated raw");
    assert_eq!(dec_rotated_raw.as_slice(), b"#!/bin/bash\necho hi\n");

    // Unrotated v1 ciphertext fails closed with MissingKeyVersion security alert
    let err_missing_v1 = cipher_v2_only
        .decrypt_for_object("cloud_credential", "cred_prod", &old_cred)
        .expect_err("retired v1 payload must fail closed");
    assert_eq!(err_missing_v1.code, ErrorCode::EncryptionError);
    assert!(sink
        .alerts()
        .iter()
        .any(|a| a.kind == SecurityAlertKind::MissingKeyVersion && a.key_version == Some(1)));
}

#[test]
fn b05_missing_empty_malformed_key_files_fail_closed() {
    let tmp = TempDir::new().expect("tempdir");
    let sink = Arc::new(RecordingSecurityAlertSink::new());

    // 1) Missing file
    let missing_path = tmp.path().join("does_not_exist");
    let err_missing =
        MasterKeyRing::from_file_with_sink(1, &missing_path, KeyFilePolicy::strict(), sink.clone())
            .expect_err("missing key file must fail closed");
    assert_eq!(err_missing.code, ErrorCode::EncryptionError);

    // 2) Missing directory
    let err_missing_dir = MasterKeyRing::from_secrets_dir_with_sink(
        tmp.path().join("missing_dir"),
        None,
        KeyFilePolicy::strict(),
        sink.clone(),
    )
    .expect_err("missing secrets dir must fail closed");
    assert_eq!(err_missing_dir.code, ErrorCode::EncryptionError);

    // 3) Empty file
    let empty_path = tmp.path().join("empty_key");
    write_secret_file(&empty_path, b"", 0o600);
    let err_empty =
        MasterKeyRing::from_file_with_sink(1, &empty_path, KeyFilePolicy::strict(), sink.clone())
            .expect_err("empty key file must fail closed");
    assert_eq!(err_empty.code, ErrorCode::EncryptionError);

    // 4) Whitespace-only file
    let ws_path = tmp.path().join("ws_key");
    write_secret_file(&ws_path, b"   \n\t  ", 0o600);
    let err_ws =
        MasterKeyRing::from_file_with_sink(1, &ws_path, KeyFilePolicy::strict(), sink.clone())
            .expect_err("whitespace-only key file must fail closed");
    assert_eq!(err_ws.code, ErrorCode::EncryptionError);

    // 5) Malformed key (wrong byte length / invalid hex)
    let bad_path = tmp.path().join("bad_key");
    write_secret_file(&bad_path, b"not-a-valid-256-bit-key", 0o600);
    let err_bad =
        MasterKeyRing::from_file_with_sink(1, &bad_path, KeyFilePolicy::strict(), sink.clone())
            .expect_err("malformed key file must fail closed");
    assert_eq!(err_bad.code, ErrorCode::EncryptionError);

    // 6) All-zero 32-byte key rejected
    let zero_path = tmp.path().join("zero_key");
    write_secret_file(&zero_path, &[0u8; MASTER_KEY_LEN], 0o600);
    let err_zero =
        MasterKeyRing::from_file_with_sink(1, &zero_path, KeyFilePolicy::strict(), sink.clone())
            .expect_err("all-zero key file must fail closed");
    assert_eq!(err_zero.code, ErrorCode::EncryptionError);

    // 7) Path pointing to a directory rather than regular file
    let subdir = tmp.path().join("subdir");
    fs::create_dir(&subdir).expect("mkdir");
    let err_dir =
        MasterKeyRing::from_file_with_sink(1, &subdir, KeyFilePolicy::strict(), sink.clone())
            .expect_err("directory as key file must fail closed");
    assert_eq!(err_dir.code, ErrorCode::EncryptionError);

    let alerts = sink.alerts();
    assert!(alerts
        .iter()
        .any(|a| a.kind == SecurityAlertKind::KeyFileMissing));
    assert!(alerts
        .iter()
        .any(|a| a.kind == SecurityAlertKind::KeyFileEmpty));
    assert!(alerts
        .iter()
        .any(|a| a.kind == SecurityAlertKind::KeyFileMalformed));
}

#[cfg(unix)]
#[test]
fn b05_insecure_unix_file_permissions_rejected_when_strict() {
    let tmp = TempDir::new().expect("tempdir");
    let key_hex = to_hex(&[0x7a; MASTER_KEY_LEN]);

    for bad_mode in [0o644, 0o640, 0o700, 0o444, 0o666] {
        let sink = Arc::new(RecordingSecurityAlertSink::new());
        let path = tmp.path().join(format!("key_{bad_mode:o}"));
        write_secret_file(&path, key_hex.as_bytes(), bad_mode);

        let err =
            MasterKeyRing::from_file_with_sink(1, &path, KeyFilePolicy::strict(), sink.clone())
                .expect_err("insecure permissions must fail closed under strict policy");
        assert_eq!(err.code, ErrorCode::EncryptionError);
        assert!(
            sink.alerts()
                .iter()
                .any(|a| a.kind == SecurityAlertKind::KeyFileInsecurePermissions),
            "expected KeyFileInsecurePermissions alert for mode {bad_mode:#o}"
        );

        // Explicitly relaxed policy allows loading when configured
        let relaxed_ring = MasterKeyRing::from_file(1, &path, KeyFilePolicy::relaxed())
            .expect("relaxed policy allows non-0400/0600 mode");
        assert_eq!(relaxed_ring.active_version(), 1);
    }

    for good_mode in [0o400, 0o600] {
        let path = tmp.path().join(format!("good_key_{good_mode:o}"));
        write_secret_file(&path, key_hex.as_bytes(), good_mode);
        let ring = MasterKeyRing::from_file(1, &path, KeyFilePolicy::strict())
            .expect("0400/0600 must succeed under strict policy");
        assert_eq!(ring.active_version(), 1);
    }
}

#[test]
fn b05_zero_secret_leakage_in_debug_display_and_errors() {
    let tmp = TempDir::new().expect("tempdir");
    let sentinel_key_bytes: [u8; MASTER_KEY_LEN] = [
        0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde,
        0xf0, 0x0f, 0xed, 0xcb, 0xa9, 0x87, 0x65, 0x43, 0x21, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54,
        0x32, 0x10,
    ];
    let sentinel_hex = to_hex(&sentinel_key_bytes);
    let key = MasterKey::from_raw_bytes(sentinel_key_bytes).expect("master key");

    let key_debug = format!("{key:?}");
    let key_display = format!("{key}");
    assert!(!key_debug.contains("deadbeef"));
    assert!(!key_debug.contains("222"));
    assert!(!key_display.contains("deadbeef"));
    assert_eq!(key_display, "[REDACTED]");

    let ring = MasterKeyRing::from_keys(1, [(1, key)]).expect("ring");
    let ring_debug = format!("{ring:?}");
    assert!(!ring_debug.contains("deadbeef"));
    assert!(!ring_debug.contains(&sentinel_hex));
    assert!(ring_debug.contains("active_version: 1"));

    let cipher = AesGcmSecretCipher::new(ring).expect("cipher");
    let cipher_debug = format!("{cipher:?}");
    assert!(!cipher_debug.contains("deadbeef"));
    assert!(!cipher_debug.contains(&sentinel_hex));
    assert!(cipher_debug.contains("active_version: 1"));

    // Secret wrappers must never leak values or lengths in Debug/Display
    let secret_str = RedactedString::new("SUPER_SECRET_AWS_KEY_SENTINEL_998877");
    let secret_bytes = RedactedBytes::new(b"RAW_PRIVATE_KEY_SENTINEL_445566".to_vec());
    assert_eq!(format!("{secret_str:?}"), "[REDACTED]");
    assert_eq!(format!("{secret_str}"), "[REDACTED]");
    assert_eq!(format!("{secret_bytes:?}"), "[REDACTED]");
    assert_eq!(format!("{secret_bytes}"), "[REDACTED]");
    assert!(!format!("{secret_str:?}").contains("SENTINEL"));
    assert!(!format!("{secret_bytes:?}").contains("SENTINEL"));

    // Malformed key file error must not echo file contents
    let malformed_secret_file = tmp.path().join("bad_secret");
    write_secret_file(
        &malformed_secret_file,
        b"LEAK_SENTINEL_SECRET_MATERIAL_DO_NOT_ECHO",
        0o600,
    );
    let err = MasterKeyRing::from_file(1, &malformed_secret_file, KeyFilePolicy::strict())
        .expect_err("must fail");
    assert!(!err.message.contains("LEAK_SENTINEL"));

    // Redaction & masking helpers
    assert_eq!(redact_secret("secret_value"), "[REDACTED]");
    assert_eq!(redact_optional_secret(Some("secret_value")), "[REDACTED]");
    assert_eq!(redact_optional_secret(None), "[NONE]");
    assert_eq!(
        mask_access_key_id("AKIAIOSFODNN7EXAMPLE"),
        "AKIA************MPLE"
    );
    assert_eq!(
        mask_access_key_id("ASIA1234567890ABCDEF"),
        "ASIA************CDEF"
    );
    assert_eq!(mask_access_key_id("shortkey"), "[REDACTED]");
}

#[test]
fn b05_init_secrets_dir_idempotent_preserves_existing() {
    let tmp = TempDir::new().expect("tempdir");
    let secrets_dir = tmp.path().join("secrets");

    let first = init_secrets_dir_idempotent(&secrets_dir).expect("cold init");
    assert_eq!(
        first.created_files,
        vec![
            DEFAULT_MASTER_KEY_FILE,
            DEFAULT_DB_PASSWORD_FILE,
            DEFAULT_BACKUP_KEY_FILE
        ]
    );
    assert!(first.preserved_files.is_empty());

    #[cfg(unix)]
    for name in [
        DEFAULT_MASTER_KEY_FILE,
        DEFAULT_DB_PASSWORD_FILE,
        DEFAULT_BACKUP_KEY_FILE,
    ] {
        let mode = fs::metadata(secrets_dir.join(name))
            .expect("stat")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "secret file {name} must be 0600");
    }

    let original_master = fs::read(secrets_dir.join(DEFAULT_MASTER_KEY_FILE)).expect("read");
    let original_db = fs::read(secrets_dir.join(DEFAULT_DB_PASSWORD_FILE)).expect("read");
    let original_backup = fs::read(secrets_dir.join(DEFAULT_BACKUP_KEY_FILE)).expect("read");

    let second = init_secrets_dir_idempotent(&secrets_dir).expect("idempotent re-run");
    assert!(second.created_files.is_empty());
    assert_eq!(second.preserved_files.len(), 3);
    assert_eq!(
        fs::read(secrets_dir.join(DEFAULT_MASTER_KEY_FILE)).expect("read"),
        original_master
    );
    assert_eq!(
        fs::read(secrets_dir.join(DEFAULT_DB_PASSWORD_FILE)).expect("read"),
        original_db
    );
    assert_eq!(
        fs::read(secrets_dir.join(DEFAULT_BACKUP_KEY_FILE)).expect("read"),
        original_backup
    );

    let ring = MasterKeyRing::from_secrets_dir(&secrets_dir, None, KeyFilePolicy::strict())
        .expect("load generated keyring");
    let cipher = AesGcmSecretCipher::new(ring).expect("cipher");
    let payload = cipher
        .encrypt_for_object("cloud_credential", "cred_cold_start", b"hello-cloudpilot")
        .expect("encrypt");
    let plaintext = cipher
        .decrypt_for_object("cloud_credential", "cred_cold_start", &payload)
        .expect("decrypt");
    assert_eq!(plaintext.as_slice(), b"hello-cloudpilot");
}

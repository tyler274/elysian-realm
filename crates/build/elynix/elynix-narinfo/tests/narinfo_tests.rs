//! Integration tests for `elynix-narinfo` and pure-Rust Ed25519.

use elynix_compat::{decode_hex, encode_base64};
use elynix_narinfo::{NarInfoError, parse_narinfo, parse_trusted_key, verify_ed25519};

#[test]
fn ed25519_rfc8032_section_7_1_vectors() {
    // Vector 1: empty message.
    let pk1: [u8; 32] =
        decode_hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
            .unwrap()
            .try_into()
            .unwrap();
    let sig1: [u8; 64] = decode_hex(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
         5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    )
    .unwrap()
    .try_into()
    .unwrap();
    assert!(verify_ed25519(&pk1, b"", &sig1));
    assert!(!verify_ed25519(&pk1, b"x", &sig1));

    let mut bad_sig = sig1;
    bad_sig[0] ^= 1;
    assert!(!verify_ed25519(&pk1, b"", &bad_sig));

    // Vector 2: 1-byte message 0x72.
    let pk2: [u8; 32] =
        decode_hex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
            .unwrap()
            .try_into()
            .unwrap();
    let sig2: [u8; 64] = decode_hex(
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
         085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    )
    .unwrap()
    .try_into()
    .unwrap();
    assert!(verify_ed25519(&pk2, &[0x72], &sig2));

    // Vector 3: 2-byte message 0xaf82.
    let pk3: [u8; 32] =
        decode_hex("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025")
            .unwrap()
            .try_into()
            .unwrap();
    let sig3: [u8; 64] = decode_hex(
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac\
         18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
    )
    .unwrap()
    .try_into()
    .unwrap();
    assert!(verify_ed25519(&pk3, &[0xaf, 0x82], &sig3));

    // Non-canonical S == L must be rejected.
    let mut non_canon = sig1;
    let l: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x10,
    ];
    non_canon[32..64].copy_from_slice(&l);
    assert!(!verify_ed25519(&pk1, b"", &non_canon));
}

#[test]
fn narinfo_parse_fingerprint_and_fail_closed_verify() {
    let pk1 =
        decode_hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a").unwrap();
    let key = parse_trusted_key(&format!("cache-1:{}", encode_base64(&pk1))).unwrap();

    let text = concat!(
        "StorePath: /nix/store/00000000000000000000000000000000-foo\n",
        "URL: nar/foo.nar.zst\n",
        "Compression: zstd\n",
        "NarHash: sha256:0000000000000000000000000000000000000000000000000000\n",
        "NarSize: 42\n",
        "References: 11111111111111111111111111111111-bar\n",
    );
    let ni = parse_narinfo(text).unwrap();
    assert_eq!(
        ni.fingerprint(),
        "1;/nix/store/00000000000000000000000000000000-foo;\
         sha256:0000000000000000000000000000000000000000000000000000;\
         42;/nix/store/11111111111111111111111111111111-bar"
    );
    assert_eq!(
        ni.verify_signature(&[key]),
        Err(NarInfoError::UntrustedOrInvalidSignature)
    );
}

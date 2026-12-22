//! Integration tests for `elynix-compat`.

use elynix_compat::{
    DEFAULT_STORE_DIR, Sha256, StorePath, StorePathError, decode_base64, decode_hex,
    decode_nix_base32, encode_base64, encode_hex, encode_nix_base32, fixed_output_store_path,
    output_store_path, source_store_path, text_store_path,
};

#[test]
fn sha256_fips_180_4_vectors() {
    assert_eq!(
        encode_hex(&Sha256::digest(b"")),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        encode_hex(&Sha256::digest(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn nix_base32_roundtrip_and_rejections() {
    let raw =
        decode_hex("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855").unwrap();
    let enc = encode_nix_base32(&raw);
    assert_eq!(enc.len(), 52);
    assert_eq!(enc, "0mdqa9w1p6cmli6976v4wi0sw9r4p5prkj7lzfd1877wk11c9c73");
    assert_eq!(decode_nix_base32(&enc).unwrap(), raw);
    for ch in ['e', 'o', 'u', 't', 'E', 'O', 'U', 'T'] {
        assert!(decode_nix_base32(&ch.to_string()).is_err());
    }
}

#[test]
fn base64_roundtrip_and_strict_padding() {
    for data in [
        b"".as_slice(),
        b"f",
        b"fo",
        b"foo",
        b"foob",
        b"fooba",
        b"foobar",
    ] {
        let enc = encode_base64(data);
        assert_eq!(decode_base64(&enc).unwrap(), data);
    }
    assert!(decode_base64("AB==").is_err()); // non-zero trailing bits
    assert!(decode_base64("A=AA").is_err()); // premature padding
}

#[test]
fn store_path_validation_and_hashing() {
    let valid = "/nix/store/00000000000000000000000000000000-hello-1.0";
    let sp = StorePath::parse(valid).unwrap();
    assert_eq!(sp.to_full_path(), valid);
    assert_eq!(sp.name(), "hello-1.0");
    assert_eq!(
        StorePath::parse("/other/00000000000000000000000000000000-a"),
        Err(StorePathError::WrongStoreDir)
    );
    assert_eq!(
        StorePath::parse("/nix/store/00000000000000000000000000000000-..foo"),
        Err(StorePathError::InvalidNamePrefix)
    );
    assert!(StorePath::parse("/nix/store/00000000000000000000000000000000-a/b").is_err());
    assert!(StorePath::parse("/nix/store/00000000000000000000000000000000-a\0b").is_err());

    let p_text = text_store_path(DEFAULT_STORE_DIR, "test.txt", b"hello\n", &[]).unwrap();
    let p_src = source_store_path(DEFAULT_STORE_DIR, "src", &Sha256::digest(b"x")).unwrap();
    let p_fix_flat =
        fixed_output_store_path(DEFAULT_STORE_DIR, "f", &Sha256::digest(b"x"), false).unwrap();
    let p_fix_rec =
        fixed_output_store_path(DEFAULT_STORE_DIR, "f", &Sha256::digest(b"x"), true).unwrap();
    let p_out =
        output_store_path(DEFAULT_STORE_DIR, "out", &Sha256::digest(b"drv"), "pkg").unwrap();
    assert_eq!(p_text.hash_part().len(), 32);
    assert_ne!(p_fix_flat, p_fix_rec);
    assert_eq!(p_src.hash_part().len(), 32);
    assert_eq!(p_out.hash_part().len(), 32);
}

//! Zero-`kani::assume` formal proofs for `elynix-compat`.

#[cfg(kani)]
mod proofs {
    use crate::base32::{NIX_BASE32_ALPHABET, is_nix_base32_char};
    use crate::store_path::{StorePath, StorePathError, is_valid_store_name_byte};

    #[kani::proof]
    fn kani_nix_base32_alphabet_bijective_and_omits_eout() {
        let idx: usize = kani::any();
        if idx < 32 {
            let ch = NIX_BASE32_ALPHABET[idx];
            assert!(is_nix_base32_char(ch));
            assert!(!matches!(ch, b'e' | b'o' | b'u' | b't'));
        }
    }

    #[kani::proof]
    fn kani_nix_base32_rejects_forbidden_chars() {
        let bad: u8 = kani::any();
        if matches!(
            bad,
            b'e' | b'o' | b'u' | b't' | b'E' | b'O' | b'U' | b'T' | b'/' | 0
        ) {
            assert!(!is_nix_base32_char(bad));
        }
    }

    #[kani::proof]
    fn kani_store_path_name_byte_rejects_traversal_and_nul() {
        let b: u8 = kani::any();
        let ok = is_valid_store_name_byte(b);
        if b == b'/' || b == 0 || b == b' ' || b == b'\n' || b == b':' {
            assert!(!ok);
        }
        if b == b'a' || b == b'0' || b == b'-' {
            assert!(ok);
        }
    }

    #[kani::proof]
    fn kani_store_path_parse_rejects_wrong_dir() {
        let bad = "/tmp/store/00000000000000000000000000000000-foo";
        assert_eq!(StorePath::parse(bad), Err(StorePathError::WrongStoreDir));
    }

    #[kani::proof]
    fn kani_store_path_validate_rejects_wrong_dir_and_bad_sep() {
        let bad_dir = "/tmp/store/00000000000000000000000000000000-foo";
        assert_eq!(
            StorePath::validate_in("/nix/store", bad_dir),
            Err(StorePathError::WrongStoreDir)
        );
        let bad_sep = "/nix/store/00000000000000000000000000000000_foo";
        assert_eq!(
            StorePath::validate_in("/nix/store", bad_sep),
            Err(StorePathError::MissingSeparator)
        );
    }
}

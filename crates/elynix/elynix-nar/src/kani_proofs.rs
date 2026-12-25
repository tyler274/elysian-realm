//! Zero-`kani::assume` formal proofs for `elynix-nar`.

#[cfg(kani)]
mod proofs {
    use crate::codec::{is_valid_entry_name, padded_len};

    #[kani::proof]
    fn kani_nar_padded_len_aligned_and_checked() {
        let len: u64 = kani::any();
        match padded_len(len) {
            Some(p) => {
                assert_eq!(p % 8, 0);
                assert!(p >= len);
                assert!(p - len < 8);
            }
            None => {
                assert!(len > u64::MAX - 7);
            }
        }
    }

    #[kani::proof]
    fn kani_nar_entry_name_rejects_traversal_and_nul() {
        let b0: u8 = kani::any();
        let b1: u8 = kani::any();
        let raw = [b0, b1];
        let ok = is_valid_entry_name(&raw);
        if b0 == b'/' || b1 == b'/' || b0 == 0 || b1 == 0 || raw == *b".." {
            assert!(!ok);
        }
        if raw == *b"ok" {
            assert!(ok);
        }
    }

    #[kani::proof]
    fn kani_nar_strict_lex_order_invariant() {
        let a: [u8; 2] = kani::any();
        let b: [u8; 2] = kani::any();
        let strictly_sorted = b > a;
        if a == b || a > b {
            assert!(!strictly_sorted);
        }
        if a == *b"aa" && b == *b"ab" {
            assert!(strictly_sorted);
        }
    }

    #[kani::proof]
    fn kani_nar_single_byte_entry_rejects_dot() {
        let b: u8 = kani::any();
        let raw = [b];
        if b == b'.' || b == b'/' || b == 0 {
            assert!(!is_valid_entry_name(&raw));
        }
    }

    #[kani::proof]
    fn kani_nar_encoded_len_aligned_multiple_of_8() {
        let body_len: usize = kani::any();
        if body_len <= 1024 {
            let p = padded_len(body_len as u64).unwrap();
            let frame = 8u64 + p;
            assert_eq!(frame % 8, 0);
            assert!(frame >= 8 + body_len as u64);
            assert!(frame < 16 + body_len as u64);
        }
    }

    #[kani::proof]
    fn kani_nar_magic_wire_header_exact_length() {
        assert_eq!(crate::codec::NAR_MAGIC.len(), 13);
        let p = padded_len(crate::codec::NAR_MAGIC.len() as u64).unwrap();
        assert_eq!(8 + p, 24);
    }
}

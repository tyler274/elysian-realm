//! Zero-`kani::assume` formal proofs for `elynix-narinfo`.

#[cfg(kani)]
mod proofs {
    use crate::ed25519::is_canonical_scalar;

    #[kani::proof]
    fn kani_ed25519_canonical_scalar_rejects_high_order() {
        let mut s: [u8; 32] = [
            0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9,
            0xde, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x10,
        ];
        let low: u8 = kani::any();
        s[0] = low;
        if low >= 0xed {
            assert!(!is_canonical_scalar(&s));
        } else {
            assert!(is_canonical_scalar(&s));
        }
    }

    #[kani::proof]
    fn kani_ed25519_zero_and_all_ff_scalars() {
        let zero = [0u8; 32];
        assert!(is_canonical_scalar(&zero));
        let max_s = [0xffu8; 32];
        assert!(!is_canonical_scalar(&max_s));
    }
}

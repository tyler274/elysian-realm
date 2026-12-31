//! Bounded Kani model-checking harnesses for `elysian-machine-cert`
//! (zero `kani::assume`).

#[cfg(kani)]
mod proofs {
    use crate::{
        ALL_DOMAINS_MASK, CertDomain, MAX_LABEL_BYTES, ct_eq_32, hex_encode_32,
        is_complete_domain_mask, is_valid_entry_bounds,
    };

    #[kani::proof]
    #[kani::unwind(8)]
    fn kani_domain_mask_completeness() {
        let mut combined = 0u8;
        for domain in CertDomain::ALL {
            let bit = domain.bit();
            assert_eq!(bit.count_ones(), 1);
            assert_eq!(combined & bit, 0);
            combined |= bit;
        }
        assert_eq!(combined, ALL_DOMAINS_MASK);
        assert!(is_complete_domain_mask(combined));

        let mask: u8 = kani::any();
        assert_eq!(is_complete_domain_mask(mask), mask == ALL_DOMAINS_MASK);
    }

    #[kani::proof]
    #[kani::unwind(34)]
    fn kani_ct_eq_32_exact() {
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        let idx: usize = kani::any();
        let val_a: u8 = kani::any();
        let val_b: u8 = kani::any();
        let slot = idx & 31;
        a[slot] = val_a;
        b[slot] = val_b;
        assert_eq!(ct_eq_32(&a, &b), a == b);
    }

    #[kani::proof]
    fn kani_entry_bounds_rejects_zero_or_oversized() {
        let schema_version: u32 = kani::any();
        let check_count: u32 = kani::any();
        let label_len: usize = kani::any();
        let lead_byte: u8 = kani::any();
        let mut digest = [0u8; 32];
        digest[0] = lead_byte;

        let ok = is_valid_entry_bounds(schema_version, check_count, &digest, label_len);
        let expected = schema_version >= 1
            && check_count >= 1
            && lead_byte != 0
            && (1..=MAX_LABEL_BYTES).contains(&label_len);
        assert_eq!(ok, expected);
    }

    #[kani::proof]
    #[kani::unwind(66)]
    fn kani_hex_encode_32_len_and_lowercase() {
        let fill: u8 = kani::any();
        let bytes = [fill; 32];
        let hex = hex_encode_32(&bytes);
        assert_eq!(hex.len(), 64);
        for &c in hex.as_bytes() {
            assert!(c.is_ascii_digit() || (b'a'..=b'f').contains(&c));
        }
    }
}

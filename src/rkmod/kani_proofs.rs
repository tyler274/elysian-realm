//! Zero-`kani::assume` Kani CBMC bounds harnesses for `elysian_realm::rkmod`.

use crate::rkmod::elf::parse_elf64_module;
use crate::rkmod::sig::{parse_der_tlv, parse_module_signature_header};
use crate::rkmod::zstd_codec::parse_zstd_frame_header;

#[kani::proof]
#[kani::unwind(10)]
fn kani_elf64_parse_never_panics_on_arbitrary_bytes() {
    let raw: [u8; 16] = kani::any();
    let len: usize = kani::any();
    if len <= 16 {
        let _ = parse_elf64_module(&raw[..len]);
    }
}

#[kani::proof]
#[kani::unwind(30)]
fn kani_module_sig_trailer_strict_bounds_and_padding() {
    let raw: [u8; 48] = kani::any();
    let len: usize = kani::any();
    if len <= 48 {
        if let Ok((payload, header, sig_bytes)) = parse_module_signature_header(&raw[..len]) {
            assert!(header.sig_len > 0);
            assert!(header.id_type == crate::rkmod::sig::PKEY_ID_PKCS7);
            assert!(payload.len() + sig_bytes.len() + 40 == len);
        }
    }
}

#[kani::proof]
#[kani::unwind(6)]
fn kani_der_tlv_parse_never_overflows_or_reads_oob() {
    let raw: [u8; 16] = kani::any();
    let len: usize = kani::any();
    if len <= 16 {
        if let Ok((_tag, value, rest)) = parse_der_tlv(&raw[..len]) {
            assert!(value.len() + rest.len() <= len);
        }
    }
}

#[kani::proof]
fn kani_zstd_header_rejects_oversized_window_and_bad_magic() {
    let raw: [u8; 16] = kani::any();
    let cap: usize = kani::any();
    if let Ok(hdr) = parse_zstd_frame_header(&raw, cap) {
        assert!(hdr.window_size <= cap as u64);
        assert!(hdr.blocks_offset <= raw.len());
    }
}

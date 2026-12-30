//! Zero-`kani::assume` bounded model checking proofs for `elysian-sass-lifter`.

use super::*;

#[kani::proof]
#[kani::unwind(3)]
fn kani_fatbin_parse_never_panics_and_bounded() {
    let raw: [u8; 24] = kani::any();
    let mut entries = [FatbinEntry {
        kind: 0,
        arch_sm: 0,
        flags: 0,
        is_compressed: false,
        payload_offset: 0,
        payload_len: 0,
    }; 2];
    if let Ok(count) = parse_fatbin(&raw, &mut entries) {
        assert!(count <= entries.len());
        assert!(count <= MAX_FATBIN_ENTRIES);
        for i in 0..count {
            let e = entries[i];
            let end = e.payload_offset.checked_add(e.payload_len).unwrap();
            assert!(end <= raw.len());
        }
    }
}

#[kani::proof]
fn kani_cubin_header_bounds_sound() {
    let raw: [u8; 64] = kani::any();
    if let Ok(hdr) = parse_cubin_header(&raw) {
        assert!(hdr.shnum >= 1 && hdr.shnum <= MAX_ELF_SECTIONS);
        assert!(hdr.shstrndx < hdr.shnum);
        assert!(hdr.shoff >= ELF64_EHDR_SIZE);
        assert!(hdr.arch_sm <= 0xff);
    }
}

#[kani::proof]
fn kani_sass_control_word_fields_bounded() {
    let hi: u64 = kani::any();
    let ctrl = decode_control_word(hi);
    assert!(ctrl.stall <= 15);
    assert!(ctrl.write_barrier <= 7);
    assert!(ctrl.read_barrier <= 7);
    assert!(ctrl.wait_barrier_mask <= 63);
    assert!(ctrl.reuse_mask <= 15);
}

#[kani::proof]
fn kani_spirv_lift_header_and_bounds_sound() {
    let dst: u8 = kani::any();
    let src: u8 = kani::any();
    let insns = [
        SassInsn {
            arch: SmArch::Sm89,
            control: decode_control_word(kani::any()),
            predicate: SassPredicate {
                reg: 7,
                negated: false,
            },
            op: SassOpcode::Mov { dst, src },
        },
        SassInsn {
            arch: SmArch::Sm89,
            control: decode_control_word(0),
            predicate: SassPredicate {
                reg: 7,
                negated: false,
            },
            op: SassOpcode::Exit,
        },
    ];
    let mut out = [0u32; 24];
    let written = lift_sass_to_spirv(SmArch::Sm89, &insns, &mut out).unwrap();
    assert!(written >= SPIRV_HEADER_WORDS && written <= out.len());
    assert!(is_valid_spirv_header(&out[..written]));
}

#[kani::proof]
fn kani_nv_info_parse_terminates_bounded() {
    let raw: [u8; 8] = kani::any();
    let mut attrs = [NvInfoAttr {
        format: 0,
        attr: 0,
        value_or_len: 0,
        payload_offset: 0,
    }; 4];
    if let Ok(n) = parse_nv_info(&raw, &mut attrs) {
        assert!(n <= attrs.len());
        assert!(n <= MAX_NVINFO_ATTRS);
    }
}

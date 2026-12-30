//! Clean-room pure-safe `#![no_std]` NVIDIA fatbin (`0xBA55ED50`) and ELF64
//! cubin inspector, `sm_75`/`sm_80`/`sm_89`/`sm_90` SASS control-word and core
//! opcode decoder, and deterministic IR-to-SPIR-V 1.5 lifter prototype
//! (`DAB-801`, `[52G]`).

#![cfg_attr(not(any(test, kani)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod cubin;
pub mod fatbin;
pub mod lift;
pub mod sass;

#[cfg(kani)]
mod kani_proofs;

pub use cubin::{
    CubinError, CubinHeader, CubinSection, ELF64_EHDR_SIZE, ELF64_SHDR_SIZE, EM_CUDA,
    MAX_ELF_SECTIONS, MAX_NVINFO_ATTRS, NvInfoAttr, extract_sm_version, find_section_by_prefix,
    parse_cubin_header, parse_nv_info,
};
pub use fatbin::{
    FATBIN_ENTRY_HEADER_LEN, FATBIN_HEADER_LEN, FatbinEntry, FatbinError, MAX_FATBIN_ENTRIES,
    NV_FATBIN_KIND_ELF, NV_FATBIN_KIND_PTX, NV_FATBIN_MAGIC, entry_payload, parse_fatbin,
};
pub use lift::{
    ELYSIAN_SPIRV_GENERATOR_ID, LiftError, SPIRV_HEADER_WORDS, SPIRV_MAGIC, SPIRV_VERSION_1_5,
    is_valid_spirv_header, lift_sass_to_spirv,
};
pub use sass::{
    SASS_INSN_BYTES, SASS_OPCODE_MASK, SassControlWord, SassError, SassInsn, SassOpcode,
    SassPredicate, SmArch, SpecialReg, decode_control_word, decode_sass_insn, decode_sass_stream,
    encode_sass_word,
};

#[cfg(test)]
mod tests {
    use super::*;

    fn build_synthetic_cubin(sm: u32, text: &[u8], nv_info: &[u8]) -> Vec<u8> {
        let shstrtab = b"\0.shstrtab\0.text.vec_add\0.nv.info\0";
        let ehdr_len = 64usize;
        let shstr_off = ehdr_len;
        let text_off = (shstr_off + shstrtab.len()).next_multiple_of(16);
        let nvinfo_off = text_off + text.len();
        let shoff = (nvinfo_off + nv_info.len()).next_multiple_of(16);
        let shnum = 4usize;
        let mut buf = vec![0u8; shoff + shnum * 64];

        buf[0..4].copy_from_slice(&cubin::ELF_MAGIC);
        buf[4] = cubin::ELF_CLASS_64;
        buf[5] = cubin::ELF_DATA_LSB;
        buf[18..20].copy_from_slice(&EM_CUDA.to_le_bytes());
        buf[40..48].copy_from_slice(&(shoff as u64).to_le_bytes());
        buf[48..52].copy_from_slice(&sm.to_le_bytes());
        buf[52..54].copy_from_slice(&(64u16).to_le_bytes());
        buf[58..60].copy_from_slice(&(64u16).to_le_bytes());
        buf[60..62].copy_from_slice(&(shnum as u16).to_le_bytes());
        buf[62..64].copy_from_slice(&(1u16).to_le_bytes());

        buf[shstr_off..shstr_off + shstrtab.len()].copy_from_slice(shstrtab);
        buf[text_off..text_off + text.len()].copy_from_slice(text);
        buf[nvinfo_off..nvinfo_off + nv_info.len()].copy_from_slice(nv_info);

        let write_shdr = |b: &mut [u8], idx: usize, name: u32, ty: u32, off: usize, len: usize| {
            let base = shoff + idx * 64;
            b[base..base + 4].copy_from_slice(&name.to_le_bytes());
            b[base + 4..base + 8].copy_from_slice(&ty.to_le_bytes());
            b[base + 24..base + 32].copy_from_slice(&(off as u64).to_le_bytes());
            b[base + 32..base + 40].copy_from_slice(&(len as u64).to_le_bytes());
        };
        write_shdr(&mut buf, 1, 1, 3, shstr_off, shstrtab.len());
        write_shdr(&mut buf, 2, 11, 1, text_off, text.len());
        write_shdr(&mut buf, 3, 25, 0x7000_0000, nvinfo_off, nv_info.len());
        buf
    }

    fn build_synthetic_fatbin(cubin: &[u8], sm: u32) -> Vec<u8> {
        let mut buf = vec![0u8; 16 + 64 + cubin.len()];
        buf[0..4].copy_from_slice(&NV_FATBIN_MAGIC.to_le_bytes());
        buf[6..8].copy_from_slice(&(16u16).to_le_bytes());
        buf[8..16].copy_from_slice(&((64 + cubin.len()) as u64).to_le_bytes());
        buf[16..18].copy_from_slice(&NV_FATBIN_KIND_ELF.to_le_bytes());
        buf[20..24].copy_from_slice(&(64u32).to_le_bytes());
        buf[24..32].copy_from_slice(&(cubin.len() as u64).to_le_bytes());
        buf[44..48].copy_from_slice(&sm.to_le_bytes());
        buf[80..].copy_from_slice(cubin);
        buf
    }

    #[test]
    fn end_to_end_fatbin_cubin_sass_to_spirv_sm89() {
        let ctrl = SassControlWord {
            stall: 5,
            yield_flag: true,
            write_barrier: 2,
            read_barrier: 1,
            wait_barrier_mask: 0b00_1010,
            reuse_mask: 0b0011,
        };
        let pt = SassPredicate {
            reg: 7,
            negated: false,
        };
        let ops = [
            SassOpcode::S2r {
                dst: 1,
                sr: SpecialReg::TidX,
            },
            SassOpcode::Ldg {
                dst: 2,
                addr: 4,
                width_bytes: 4,
            },
            SassOpcode::Mov { dst: 3, src: 2 },
            SassOpcode::IAdd3 {
                dst: 5,
                src0: 1,
                src1: 2,
                src2: 3,
            },
            SassOpcode::FFma {
                dst: 6,
                src0: 2,
                src1: 3,
                src2: 5,
            },
            SassOpcode::Stg {
                addr: 4,
                src: 6,
                width_bytes: 4,
            },
            SassOpcode::Exit,
        ];
        let mut text = Vec::new();
        for op in ops {
            let (lo, hi) = encode_sass_word(op, pt, ctrl);
            text.extend_from_slice(&lo.to_le_bytes());
            text.extend_from_slice(&hi.to_le_bytes());
        }
        let nv_info = [0x03u8, 0x17, 0x40, 0x00, 0x04, 0x0a, 0x02, 0x00, 0xaa, 0xbb];
        let cubin = build_synthetic_cubin(89, &text, &nv_info);
        let fatbin = build_synthetic_fatbin(&cubin, 89);

        let mut entries = [FatbinEntry {
            kind: 0,
            arch_sm: 0,
            flags: 0,
            is_compressed: false,
            payload_offset: 0,
            payload_len: 0,
        }; 4];
        let n_entries = parse_fatbin(&fatbin, &mut entries).unwrap();
        assert_eq!(n_entries, 1);
        assert_eq!(entries[0].kind, NV_FATBIN_KIND_ELF);
        assert_eq!(entries[0].arch_sm, 89);
        assert!(!entries[0].is_compressed);

        let payload = entry_payload(&fatbin, &entries[0]).unwrap();
        let hdr = parse_cubin_header(payload).unwrap();
        assert_eq!(hdr.arch_sm, 89);
        assert_eq!(SmArch::from_sm(hdr.arch_sm), Some(SmArch::Sm89));

        let text_sec = find_section_by_prefix(payload, &hdr, b".text.")
            .unwrap()
            .unwrap();
        assert_eq!(text_sec.name, b".text.vec_add");
        let info_sec = find_section_by_prefix(payload, &hdr, b".nv.info")
            .unwrap()
            .unwrap();
        let mut attrs = [NvInfoAttr {
            format: 0,
            attr: 0,
            value_or_len: 0,
            payload_offset: 0,
        }; 8];
        assert_eq!(parse_nv_info(info_sec.data, &mut attrs).unwrap(), 2);
        assert_eq!(attrs[0].value_or_len, 0x0040);
        assert_eq!(attrs[1].value_or_len, 2);

        let mut decoded = [SassInsn {
            arch: SmArch::Sm89,
            control: ctrl,
            predicate: pt,
            op: SassOpcode::Exit,
        }; 16];
        let n_insns = decode_sass_stream(SmArch::Sm89, text_sec.data, &mut decoded).unwrap();
        assert_eq!(n_insns, ops.len());
        for i in 0..n_insns {
            assert_eq!(decoded[i].op, ops[i]);
            assert_eq!(decoded[i].control, ctrl);
            assert_eq!(decoded[i].predicate, pt);
        }

        let mut spirv_a = [0u32; 128];
        let mut spirv_b = [0u32; 128];
        let len_a = lift_sass_to_spirv(SmArch::Sm89, &decoded[..n_insns], &mut spirv_a).unwrap();
        let len_b = lift_sass_to_spirv(SmArch::Sm89, &decoded[..n_insns], &mut spirv_b).unwrap();
        assert_eq!(len_a, len_b);
        assert_eq!(&spirv_a[..len_a], &spirv_b[..len_b]);
        assert!(is_valid_spirv_header(&spirv_a[..len_a]));
    }

    #[test]
    fn rejects_malformed_containers_and_unsupported_opcodes() {
        let mut entries = [FatbinEntry {
            kind: 0,
            arch_sm: 0,
            flags: 0,
            is_compressed: false,
            payload_offset: 0,
            payload_len: 0,
        }; 2];
        assert_eq!(parse_fatbin(&[], &mut entries), Err(FatbinError::Truncated));
        let mut bad_magic = [0u8; 16];
        bad_magic[0..4].copy_from_slice(&0xdead_beefu32.to_le_bytes());
        assert_eq!(
            parse_fatbin(&bad_magic, &mut entries),
            Err(FatbinError::BadMagic)
        );
        // Header size < 16 rejected.
        let mut tiny_hdr = [0u8; 16];
        tiny_hdr[0..4].copy_from_slice(&NV_FATBIN_MAGIC.to_le_bytes());
        tiny_hdr[6..8].copy_from_slice(&4u16.to_le_bytes());
        assert_eq!(
            parse_fatbin(&tiny_hdr, &mut entries),
            Err(FatbinError::OutOfBounds)
        );

        let unknown_word = [0xffu8; 16];
        assert_eq!(
            decode_sass_insn(SmArch::Sm89, &unknown_word, 0),
            Err(SassError::UnsupportedSassOpcode {
                arch: SmArch::Sm89,
                opcode_raw: 0x0fff,
                offset: 0,
            })
        );
        assert_eq!(
            decode_sass_insn(SmArch::Sm75, &[0u8; 8], 0),
            Err(SassError::InvalidLength)
        );

        let bad_nv = [0x04u8, 0x01, 0xff, 0x00];
        let mut attrs = [NvInfoAttr {
            format: 0,
            attr: 0,
            value_or_len: 0,
            payload_offset: 0,
        }; 4];
        assert_eq!(
            parse_nv_info(&bad_nv, &mut attrs),
            Err(CubinError::Truncated)
        );
    }
}

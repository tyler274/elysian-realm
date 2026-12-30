//! Bounded Kani model-checking harnesses (zero `kani::assume`).

#[cfg(kani)]
mod proofs {
    use crate::cross_isa::{CrossIsaTrace, ModelCheckKind, ModelDomain, TraceEvent};
    use crate::latch::{pack_rattle_latch, unpack_rattle_latch};
    use crate::layout::{
        FieldLayout, PackedStructContract, ReprCEnumContract, ReprCEnumVariant,
        validate_packed_struct, validate_repr_c_enum,
    };
    use crate::pilots::{ScrubIsa, ScrubKernelSpec, SlabQuarantineState, validate_scrub_kernel};
    use crate::target::{TargetArch, riscv64_elysia_target};

    #[kani::proof]
    fn kani_latch_pack_unpack_roundtrip() {
        let faulted: bool = kani::any();
        let raw_epoch: u32 = kani::any();
        let epoch = raw_epoch & 0x7FFF_FFFF;
        let verified: u32 = kani::any();
        let packed = pack_rattle_latch(faulted, epoch, verified);
        let (f2, e2, v2) = unpack_rattle_latch(packed);
        assert_eq!(f2, faulted);
        assert_eq!(e2, epoch);
        assert_eq!(v2, verified);
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn kani_slab_quarantine_conservation_and_no_double_free() {
        let mut slab = SlabQuarantineState::new(64, 4, 2).expect("valid slab");
        let t1 = slab.alloc().expect("alloc 1");
        let t2 = slab.alloc().expect("alloc 2");
        assert_ne!(t1.slot, t2.slot);
        assert!(slab.invariants_hold());

        slab.free(t1).expect("free 1");
        assert!(slab.free(t1).is_err());
        assert!(slab.invariants_hold());

        let t3 = slab.alloc().expect("alloc 3");
        assert_ne!(t3.slot, t1.slot);
        slab.free(t2).expect("free 2");
        slab.free(t3).expect("free 3 evicts t1");
        assert!(slab.invariants_hold());
        assert!(slab.free(t1).is_err());
    }

    #[kani::proof]
    fn kani_scrub_kernel_rejects_misaligned_or_overflow() {
        let offset: u8 = kani::any();
        let base = if offset == 0 {
            0x1000u64
        } else {
            0x1000u64 + u64::from(offset % 63) + 1
        };
        let spec = ScrubKernelSpec {
            arch: TargetArch::X86_64,
            isa: ScrubIsa::Avx512,
            base_addr: base,
            len_bytes: 128,
            vector_bytes: 64,
            requires_fence: true,
            dma_direction: None,
            aarch64_sp_sample: 0,
            aarch64_mte: None,
            declares_sve_predicates: false,
        };
        if offset == 0 {
            let plan = validate_scrub_kernel(&spec).expect("aligned valid");
            assert_eq!(plan.vector_iters, 2);
            assert_eq!(plan.scrubbed_bytes, 128);
        } else {
            assert!(validate_scrub_kernel(&spec).is_err());
        }
    }

    #[kani::proof]
    fn kani_packed_struct_and_enum_bounds() {
        let bad_align: bool = kani::any();
        let s = PackedStructContract {
            name: String::from("HwHdr"),
            fields: vec![FieldLayout {
                name: String::from("f0"),
                offset: 1,
                size: 4,
                align: 4,
                forbids_direct_ref: !bad_align,
            }],
            declared_size: 8,
            declared_align: 1,
        };
        assert_eq!(validate_packed_struct(&s).is_ok(), !bad_align);

        let tag_byte: u8 = kani::any();
        let e = ReprCEnumContract {
            name: String::from("OpCode"),
            tag_size: 1,
            signed: false,
            variants: vec![ReprCEnumVariant {
                name: String::from("Zero"),
                discriminant: i128::from(tag_byte),
            }],
            exhaustive_match: true,
        };
        assert!(validate_repr_c_enum(&e).is_ok());
    }

    #[kani::proof]
    #[kani::unwind(24)]
    fn kani_model_domain_totality_and_trace_isolation() {
        let d_idx: u8 = kani::any();
        let a_idx: u8 = kani::any();
        let domain = ModelDomain::ALL[usize::from(d_idx & 3)];
        let arch = match a_idx % 3 {
            0 => TargetArch::X86_64,
            1 => TargetArch::AArch64,
            _ => TargetArch::RiscV64,
        };
        assert!(!domain.as_str().is_empty());
        assert!(!domain.simpipe_arch_label().is_empty());
        if domain == ModelDomain::Uefi && arch == TargetArch::RiscV64 {
            assert!(!domain.matches_target_arch(arch));
        }
        if domain == ModelDomain::Uefi {
            assert!(domain.expected_triple().is_none());
        } else {
            assert!(domain.expected_triple().is_some());
        }

        let rv64 = riscv64_elysia_target();
        assert!(rv64.arch.try_uefi_arch().is_none());
        assert_eq!(rv64.stack_align, 16);

        let mut trace = CrossIsaTrace::new(ModelDomain::RiscV64, "riscv64-elysia-none")
            .expect("valid rv64 trace");
        let seq: u32 = kani::any();
        let ev_idx: u8 = kani::any();
        let ev_domain = ModelDomain::ALL[usize::from(ev_idx & 3)];
        let ev = TraceEvent {
            seq,
            domain: ev_domain,
            kind: ModelCheckKind::Sv39Translate,
            input: 0x1000,
            output: 0x2000,
            ok: true,
            detail: String::new(),
        };
        let accepted = trace.record_event(ev).is_ok();
        assert_eq!(accepted, seq == 0 && ev_domain == ModelDomain::RiscV64);
    }
}

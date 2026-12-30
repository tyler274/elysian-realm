//! Integration tests validating `elysian-sass-lift` parity against
//! `elysian-cuda-vk-core::spirv` and validating emitted SPIR-V 1.6 binaries
//! with Khronos `spirv-val --target-env vulkan1.3`.

use std::path::PathBuf;
use std::process::Command;

use elysian_sass_decode::encode_container;
use elysian_sass_ir::{
    ControlWord, PredGuard, SassArch, SassInstruction, SassOpcode, SassOperand, SpecialReg,
};
use elysian_sass_lift::{
    DEFAULT_LOCAL_SIZE, LiftError, LiftOptions, MAX_STRUCTURED_CFG_DEPTH, SPIRV_GENERATOR_ELYSIA,
    SPIRV_MAGIC, SPIRV_VERSION_1_6, lift_instructions, lift_stream,
};

fn mk(
    guard: PredGuard,
    opcode: SassOpcode,
    dst: Option<SassOperand>,
    src: [Option<SassOperand>; 3],
) -> SassInstruction {
    SassInstruction {
        arch: SassArch::Sm89,
        guard,
        opcode,
        dst,
        src,
        ctrl: ControlWord::default(),
    }
}

fn find_spirv_val() -> Option<PathBuf> {
    if let Ok(output) = Command::new("which").arg("spirv-val").output()
        && output.status.success()
    {
        let p = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if !p.is_empty() {
            return Some(PathBuf::from(p));
        }
    }
    if let Ok(entries) = std::fs::read_dir("/nix/store") {
        let mut matches: Vec<PathBuf> = entries
            .flatten()
            .filter_map(|e| {
                let name = e.file_name();
                let name_s = name.to_string_lossy();
                if name_s.contains("spirv-tools-") {
                    let cand = e.path().join("bin").join("spirv-val");
                    if cand.is_file() {
                        return Some(cand);
                    }
                }
                None
            })
            .collect();
        matches.sort();
        matches.reverse();
        return matches.into_iter().next();
    }
    None
}

fn assert_spirv_val(name: &str, spirv_bytes: &[u8]) {
    let spirv_val = find_spirv_val().expect("spirv-val must be available for Vulkan 1.3 gate");
    let pid = std::process::id();
    let base = std::env::var_os("TMPDIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/agents/elysian/host/tmp"));
    let _ = std::fs::create_dir_all(&base);
    let path = base.join(format!("obn-w90d-{name}-{pid}.spv"));
    std::fs::write(&path, spirv_bytes).expect("write spv");
    let status = Command::new(&spirv_val)
        .arg("--target-env")
        .arg("vulkan1.3")
        .arg(&path)
        .output()
        .expect("run spirv-val");
    let _ = std::fs::remove_file(&path);
    assert!(
        status.status.success(),
        "spirv-val failed for {name}:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&status.stdout),
        String::from_utf8_lossy(&status.stderr)
    );
}

#[test]
fn constants_match_elysian_cuda_vk_core() {
    assert_eq!(SPIRV_MAGIC, elysian_cuda_vk_core::spirv::SPIRV_MAGIC);
    assert_eq!(
        SPIRV_VERSION_1_6,
        elysian_cuda_vk_core::spirv::SPIRV_VERSION_1_6
    );
    assert_eq!(
        SPIRV_GENERATOR_ELYSIA,
        elysian_cuda_vk_core::spirv::SPIRV_GENERATOR_ELYSIA
    );
    assert_eq!(
        MAX_STRUCTURED_CFG_DEPTH,
        elysian_cuda_vk_core::spirv::MAX_STRUCTURED_CFG_DEPTH
    );
    assert_eq!(
        DEFAULT_LOCAL_SIZE,
        elysian_cuda_vk_core::spirv::DEFAULT_LOCAL_SIZE
    );
}

#[test]
fn spirv_val_bssy_bsync_diamond_with_ssa_and_pred_phis() {
    let p0 = PredGuard {
        index: 0,
        negated: false,
        uniform: false,
    };
    let insts = [
        // 0: MOV R0, SR_TID.X
        mk(
            PredGuard::ALWAYS,
            SassOpcode::Mov,
            Some(SassOperand::Gpr(0)),
            [Some(SassOperand::Special(SpecialReg::TidX)), None, None],
        ),
        // 1: ISETP P0, R0, 32
        mk(
            PredGuard::ALWAYS,
            SassOpcode::Isetp,
            Some(SassOperand::Pred(0)),
            [
                Some(SassOperand::Gpr(0)),
                Some(SassOperand::Imm32(32)),
                None,
            ],
        ),
        // 2: BSSY R7, +96 (reconverge at pc 8)
        mk(
            PredGuard::ALWAYS,
            SassOpcode::Bssy,
            Some(SassOperand::Gpr(7)),
            [Some(SassOperand::RelOffset(96)), None, None],
        ),
        // 3: @P0 BRA +48 (then -> pc 6)
        mk(
            p0,
            SassOpcode::Bra,
            None,
            [Some(SassOperand::RelOffset(48)), None, None],
        ),
        // 4: MOV R1, 10 (else arm)
        mk(
            PredGuard::ALWAYS,
            SassOpcode::Mov,
            Some(SassOperand::Gpr(1)),
            [Some(SassOperand::Imm32(10)), None, None],
        ),
        // 5: ISETP P1, R0, 8 (else arm predicate write -> predicate phi at merge)
        mk(
            PredGuard::ALWAYS,
            SassOpcode::Isetp,
            Some(SassOperand::Pred(1)),
            [Some(SassOperand::Gpr(0)), Some(SassOperand::Imm32(8)), None],
        ),
        // 6: MOV R2, 20 (merge)
        mk(
            PredGuard::ALWAYS,
            SassOpcode::Mov,
            Some(SassOperand::Gpr(2)),
            [Some(SassOperand::Imm32(20)), None, None],
        ),
        // 7: SEL R4, R1, R2, P1
        mk(
            PredGuard::ALWAYS,
            SassOpcode::Sel,
            Some(SassOperand::Gpr(4)),
            [
                Some(SassOperand::Gpr(1)),
                Some(SassOperand::Gpr(2)),
                Some(SassOperand::Pred(1)),
            ],
        ),
        // 8: BSYNC R7
        mk(
            PredGuard::ALWAYS,
            SassOpcode::Bsync,
            None,
            [Some(SassOperand::Gpr(7)), None, None],
        ),
        // 9: IADD3 R3, R4, R2, R0
        mk(
            PredGuard::ALWAYS,
            SassOpcode::Iadd3,
            Some(SassOperand::Gpr(3)),
            [
                Some(SassOperand::Gpr(4)),
                Some(SassOperand::Gpr(2)),
                Some(SassOperand::Gpr(0)),
            ],
        ),
        // 10: EXIT
        mk(
            PredGuard::ALWAYS,
            SassOpcode::Exit,
            None,
            [None, None, None],
        ),
    ];

    let mut raw = Vec::new();
    for inst in &insts {
        raw.extend_from_slice(&encode_container(inst));
    }
    let lifted = lift_stream(SassArch::Sm89, &raw, LiftOptions::default()).expect("lift diamond");
    assert!(lifted.has_valid_spirv_1_6_header());
    assert_eq!(lifted.cfg.reconvergence.len(), 1);
    assert!(lifted.ssa.phi_count >= 2);
    assert!(lifted.ssa.pred_phi_count >= 1);
    assert_spirv_val("diamond", &lifted.spirv_bytes());
}

#[test]
fn spirv_val_checked_bda_and_workgroup_and_subgroup() {
    let insts = [
        // 0: MOV R0, SR_TID.X
        mk(
            PredGuard::ALWAYS,
            SassOpcode::Mov,
            Some(SassOperand::Gpr(0)),
            [Some(SassOperand::Special(SpecialReg::TidX)), None, None],
        ),
        // 1: SHF R1, R0, 2 (byte offset)
        mk(
            PredGuard::ALWAYS,
            SassOpcode::Shf,
            Some(SassOperand::Gpr(1)),
            [Some(SassOperand::Gpr(0)), Some(SassOperand::Imm32(2)), None],
        ),
        // 2: LDG R2, R1
        mk(
            PredGuard::ALWAYS,
            SassOpcode::Ldg,
            Some(SassOperand::Gpr(2)),
            [Some(SassOperand::Gpr(1)), None, None],
        ),
        // 3: STS R1, R2
        mk(
            PredGuard::ALWAYS,
            SassOpcode::Sts,
            None,
            [Some(SassOperand::Gpr(1)), Some(SassOperand::Gpr(2)), None],
        ),
        // 4: BAR
        mk(PredGuard::ALWAYS, SassOpcode::Bar, None, [None, None, None]),
        // 5: LDS R3, R1
        mk(
            PredGuard::ALWAYS,
            SassOpcode::Lds,
            Some(SassOperand::Gpr(3)),
            [Some(SassOperand::Gpr(1)), None, None],
        ),
        // 6: SHFL R4, R3, 0
        mk(
            PredGuard::ALWAYS,
            SassOpcode::Shfl,
            Some(SassOperand::Gpr(4)),
            [Some(SassOperand::Gpr(3)), Some(SassOperand::Imm32(0)), None],
        ),
        // 7: ISETP P0, R4, 42
        mk(
            PredGuard::ALWAYS,
            SassOpcode::Isetp,
            Some(SassOperand::Pred(0)),
            [
                Some(SassOperand::Gpr(4)),
                Some(SassOperand::Imm32(42)),
                None,
            ],
        ),
        // 8: VOTE R5, P0
        mk(
            PredGuard::ALWAYS,
            SassOpcode::Vote,
            Some(SassOperand::Gpr(5)),
            [Some(SassOperand::Pred(0)), None, None],
        ),
        // 9: STG R1, R5
        mk(
            PredGuard::ALWAYS,
            SassOpcode::Stg,
            None,
            [Some(SassOperand::Gpr(1)), Some(SassOperand::Gpr(5)), None],
        ),
        // 10: ATOM R6, R1, 1
        mk(
            PredGuard::ALWAYS,
            SassOpcode::Atom,
            Some(SassOperand::Gpr(6)),
            [Some(SassOperand::Gpr(1)), Some(SassOperand::Imm32(1)), None],
        ),
        // 11: EXIT
        mk(
            PredGuard::ALWAYS,
            SassOpcode::Exit,
            None,
            [None, None, None],
        ),
    ];

    let opts_bda = LiftOptions {
        local_size: [64, 1, 1],
        shared_bytes: 256,
        use_bda: true,
    };
    let lifted_bda = lift_instructions(SassArch::Sm90, &insts, opts_bda).expect("lift BDA");
    assert_eq!(lifted_bda.ssa.bda_access_count, 3);
    assert_eq!(lifted_bda.ssa.workgroup_access_count, 2);
    assert_spirv_val("bda_wg_subgroup", &lifted_bda.spirv_bytes());

    let opts_logical = LiftOptions {
        local_size: [64, 1, 1],
        shared_bytes: 256,
        use_bda: false,
    };
    let lifted_logical =
        lift_instructions(SassArch::Sm80, &insts, opts_logical).expect("lift logical");
    assert_eq!(lifted_logical.ssa.bda_access_count, 0);
    assert_spirv_val("logical_wg_subgroup", &lifted_logical.spirv_bytes());
}

#[test]
fn detects_irreducible_cfg_with_explicit_diagnostic() {
    let p0 = PredGuard {
        index: 0,
        negated: false,
        uniform: false,
    };
    // Two-entry cycle between blocks B1 (pc 2) and B2 (pc 3):
    // pc 0: @P0 BRA -> pc 3 (enters B2 directly)
    // pc 1: MOV R0, 1       (falls into B1 at pc 2)
    // pc 2: @P0 BRA -> pc 3 (B1 -> B2)
    // pc 3: @P0 BRA -> pc 2 (B2 -> B1; neither dominates the other)
    // pc 4: EXIT
    let insts = [
        mk(
            p0,
            SassOpcode::Bra,
            None,
            [Some(SassOperand::RelOffset(48)), None, None],
        ),
        mk(
            PredGuard::ALWAYS,
            SassOpcode::Mov,
            Some(SassOperand::Gpr(0)),
            [Some(SassOperand::Imm32(1)), None, None],
        ),
        mk(
            p0,
            SassOpcode::Bra,
            None,
            [Some(SassOperand::RelOffset(16)), None, None],
        ),
        mk(
            p0,
            SassOpcode::Bra,
            None,
            [Some(SassOperand::RelOffset(-16)), None, None],
        ),
        mk(
            PredGuard::ALWAYS,
            SassOpcode::Exit,
            None,
            [None, None, None],
        ),
    ];

    let err = lift_instructions(SassArch::Sm89, &insts, LiftOptions::default())
        .expect_err("must reject irreducible CFG");
    assert!(
        matches!(err, LiftError::IrreducibleCfg { .. }),
        "got {err:?}"
    );
}

#[test]
fn spirv_val_natural_loop() {
    // 0: MOV R0, 0
    // 1 (header): ISETP P0, R0, 4
    let not_p0 = PredGuard {
        index: 0,
        negated: true,
        uniform: false,
    };
    let insts = [
        mk(
            PredGuard::ALWAYS,
            SassOpcode::Mov,
            Some(SassOperand::Gpr(0)),
            [Some(SassOperand::Imm32(0)), None, None],
        ),
        // 1: loop header
        mk(
            PredGuard::ALWAYS,
            SassOpcode::Isetp,
            Some(SassOperand::Pred(0)),
            [Some(SassOperand::Gpr(0)), Some(SassOperand::Imm32(4)), None],
        ),
        // 2: @!P0 BRA +48 -> pc 5 (exit)
        mk(
            not_p0,
            SassOpcode::Bra,
            None,
            [Some(SassOperand::RelOffset(48)), None, None],
        ),
        // 3: body: IADD3 R0, R0, 1, 0
        mk(
            PredGuard::ALWAYS,
            SassOpcode::Iadd3,
            Some(SassOperand::Gpr(0)),
            [
                Some(SassOperand::Gpr(0)),
                Some(SassOperand::Imm32(1)),
                Some(SassOperand::Imm32(0)),
            ],
        ),
        // 4: latch: BRA -48 -> pc 1
        mk(
            PredGuard::ALWAYS,
            SassOpcode::Bra,
            None,
            [Some(SassOperand::RelOffset(-48)), None, None],
        ),
        // 5: exit
        mk(
            PredGuard::ALWAYS,
            SassOpcode::Exit,
            None,
            [None, None, None],
        ),
    ];

    let lifted =
        lift_instructions(SassArch::Sm89, &insts, LiftOptions::default()).expect("lift loop");
    assert!(lifted.ssa.phi_count >= 1);
    assert_spirv_val("natural_loop", &lifted.spirv_bytes());
}

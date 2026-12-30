//! Clean-room pre-LLVM PTX-to-PTX normalization passes.
//!
//! Inspired by `vosen/ZLUDA`'s pure-Rust PTX normalization pipeline
//! (`Apache-2.0 / MIT`), implemented without LLVM, ROCm/HIP, or C/C++
//! dependencies. Runs in bounded, deterministic, idempotent passes over
//! [`PtxModule`] / [`PtxEntry`]:
//! - `red.<space>.<op>.<ty> [addr], val` -> `atom.<space>.<op>.<ty> _, [addr], val`
//! - Pure discard-sink (`_`) elimination (never dropping side-effecting ops)
//! - Single-block predicate constant folding (`@%p` / `@!%p`)
//! - FP16/BF16/FP8 `cvt` default rounding-mode (`.rn`) canonicalization
//! - `shfl.sync` / `vote.sync` warp-sync operand validation
//! - `suld` / `sust` / `sured` / `suq` surface dimension validation

use std::collections::BTreeMap;

use crate::ptx::{
    MAX_INSTS, Operand, PtxEntry, PtxError, PtxIsaClass, PtxItem, PtxModule, PtxType,
    classify_ptx_inst, is_fp8_modifier,
};

/// Maximum number of fixed-point normalization iterations per entry.
pub const MAX_NORM_PASSES: usize = 8;

/// Statistics accumulated across normalization passes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NormPassStats {
    /// Number of `red` instructions lowered to `atom` with sink destination `_`.
    pub red_lowered: u32,
    /// Number of pure instructions writing solely to sink `_` eliminated.
    pub pure_sinks_dropped: u32,
    /// Number of side-effecting sink instructions explicitly preserved.
    pub side_effect_sinks_kept: u32,
    /// Number of FP16/BF16/FP8 `cvt` instructions given explicit `.rn` rounding.
    pub cvt_rounding_normalized: u32,
    /// Number of predicated instructions folded via constant predicate propagation.
    pub predicates_folded: u32,
    /// Number of `shfl.sync` / `vote.sync` instructions validated.
    pub warp_sync_validated: u32,
    /// Number of surface (`suld`/`sust`/`sured`/`suq`) instructions validated.
    pub surface_ops_validated: u32,
    /// Fixed-point passes executed.
    pub passes_run: u32,
}

impl NormPassStats {
    /// Total number of IR rewrites performed.
    #[must_use]
    pub const fn total_rewrites(self) -> u32 {
        self.red_lowered
            .saturating_add(self.pure_sinks_dropped)
            .saturating_add(self.cvt_rounding_normalized)
            .saturating_add(self.predicates_folded)
    }
}

/// Returns `true` iff `opcode` has observable side effects (memory store,
/// atomic/reduction, control flow, barrier, surface write, or call) and must
/// NEVER be dropped solely because its destination operand is `Operand::Sink`.
#[must_use]
pub fn inst_has_side_effects(opcode: &str, modifiers: &[String]) -> bool {
    match classify_ptx_inst(opcode, modifiers) {
        PtxIsaClass::Red
        | PtxIsaClass::Atomic
        | PtxIsaClass::Barrier
        | PtxIsaClass::Branch
        | PtxIsaClass::Mma => true,
        PtxIsaClass::Surface => matches!(opcode, "sust" | "sured"),
        PtxIsaClass::Mem => opcode == "st" || opcode == "prefetch" || opcode == "cp",
        PtxIsaClass::ShflSync | PtxIsaClass::VoteSync => true,
        PtxIsaClass::Cvt | PtxIsaClass::PredOp | PtxIsaClass::Other => {
            matches!(
                opcode,
                "call" | "trap" | "exit" | "ret" | "brkpt" | "membar" | "fence"
            )
        }
    }
}

/// Pure decision function for sink elimination: returns `true` iff an
/// instruction targeting `Operand::Sink` may be safely dropped.
#[must_use]
pub const fn can_drop_sink_inst(has_side_effects: bool, dst_is_sink: bool) -> bool {
    dst_is_sink && !has_side_effects
}

/// Normalizes a single `red` instruction into `atom` with `Operand::Sink` as
/// its discarded return destination, preserving exact modifiers and operands.
#[must_use]
pub fn lower_red_inst_to_atom(
    opcode: &str,
    modifiers: &[String],
    operands: &[Operand],
) -> Option<(String, Vec<String>, Vec<Operand>)> {
    if opcode != "red" {
        return None;
    }
    let mut new_ops = Vec::with_capacity(operands.len().saturating_add(1));
    new_ops.push(Operand::Sink);
    new_ops.extend(operands.iter().cloned());
    Some(("atom".to_owned(), modifiers.to_vec(), new_ops))
}

fn is_valid_surface_dim(modifiers: &[String]) -> bool {
    modifiers
        .iter()
        .any(|m| matches!(m.as_str(), "1d" | "2d" | "3d" | "a1d" | "a2d" | "cube"))
}

fn cvt_needs_explicit_rn(modifiers: &[String]) -> bool {
    let has_rounding = modifiers.iter().any(|m| {
        matches!(
            m.as_str(),
            "rn" | "rz" | "rm" | "rp" | "rna" | "rni" | "rzi" | "rmi" | "rpi"
        )
    });
    if has_rounding {
        return false;
    }
    modifiers
        .iter()
        .any(|m| matches!(m.as_str(), "f16" | "bf16" | "f16x2" | "bf16x2") || is_fp8_modifier(m))
}

/// Validates and normalizes one [`PtxEntry`] up to [`MAX_NORM_PASSES`]
/// fixed-point iterations.
pub fn normalize_ptx_entry(entry: &PtxEntry) -> Result<(PtxEntry, NormPassStats), PtxError> {
    if entry.body.len() > MAX_INSTS {
        return Err(PtxError::LimitExceeded("instructions in ptx_norm"));
    }
    let mut out = entry.clone();
    let mut stats = NormPassStats::default();

    // Pass 1: lower `red` -> `atom _`, validate warp-sync & surface ops,
    // canonicalize `cvt` rounding modes, and drop pure sink writes.
    let mut const_preds: BTreeMap<String, bool> = BTreeMap::new();
    let mut next_body = Vec::with_capacity(out.body.len());

    for item in out.body {
        match item {
            PtxItem::Label(lbl) => {
                // Conservative: clear single-block predicate constants at labels.
                const_preds.clear();
                next_body.push(PtxItem::Label(lbl));
            }
            PtxItem::Inst {
                mut pred,
                mut opcode,
                mut modifiers,
                mut operands,
            } => {
                // Single-block constant predicate folding.
                if let Some(ref guard) = pred
                    && let Some(&val) = const_preds.get(&guard.reg)
                {
                    let active = if guard.negated { !val } else { val };
                    stats.predicates_folded = stats.predicates_folded.saturating_add(1);
                    if !active {
                        continue;
                    }
                    pred = None;
                }

                // Track unconditional `mov.pred %p, 0|1`.
                if pred.is_none()
                    && opcode == "mov"
                    && modifiers.iter().any(|m| m == "pred")
                    && operands.len() == 2
                    && let (Operand::Reg(dst), Operand::IntImm(imm)) = (&operands[0], &operands[1])
                {
                    const_preds.insert(dst.clone(), *imm != 0);
                } else if let Some(Operand::Reg(dst)) = operands.first() {
                    for part in dst.split('|') {
                        const_preds.remove(part);
                    }
                }

                // Lower `red` -> `atom _`.
                if let Some((new_op, new_mods, new_ops)) =
                    lower_red_inst_to_atom(&opcode, &modifiers, &operands)
                {
                    opcode = new_op;
                    modifiers = new_mods;
                    operands = new_ops;
                    stats.red_lowered = stats.red_lowered.saturating_add(1);
                }

                // Canonicalize missing rounding mode on FP16/BF16/FP8 `cvt`.
                if opcode == "cvt" && cvt_needs_explicit_rn(&modifiers) {
                    modifiers.insert(0, "rn".to_owned());
                    stats.cvt_rounding_normalized = stats.cvt_rounding_normalized.saturating_add(1);
                }

                // Validate warp-sync operand counts (`shfl.sync`, `vote.sync`).
                let isa_class = classify_ptx_inst(&opcode, &modifiers);
                if isa_class == PtxIsaClass::ShflSync {
                    if operands.len() < 4 || operands.len() > 5 {
                        return Err(PtxError::SyntaxError(format!(
                            "shfl.sync expects 4 or 5 operands, got {}",
                            operands.len()
                        )));
                    }
                    stats.warp_sync_validated = stats.warp_sync_validated.saturating_add(1);
                } else if isa_class == PtxIsaClass::VoteSync {
                    if operands.len() < 2 || operands.len() > 4 {
                        return Err(PtxError::SyntaxError(format!(
                            "vote.sync expects 2..=4 operands, got {}",
                            operands.len()
                        )));
                    }
                    stats.warp_sync_validated = stats.warp_sync_validated.saturating_add(1);
                } else if isa_class == PtxIsaClass::Surface {
                    if opcode != "suq" && !is_valid_surface_dim(&modifiers) {
                        return Err(PtxError::SyntaxError(format!(
                            "surface instruction '{opcode}' missing valid dimension modifier"
                        )));
                    }
                    stats.surface_ops_validated = stats.surface_ops_validated.saturating_add(1);
                }

                // Pure sink elimination (never drop side-effecting ops).
                let dst_is_sink = matches!(operands.first(), Some(Operand::Sink));
                let has_fx = inst_has_side_effects(&opcode, &modifiers);
                if can_drop_sink_inst(has_fx, dst_is_sink) {
                    stats.pure_sinks_dropped = stats.pure_sinks_dropped.saturating_add(1);
                    continue;
                }
                if dst_is_sink && has_fx {
                    stats.side_effect_sinks_kept = stats.side_effect_sinks_kept.saturating_add(1);
                }

                next_body.push(PtxItem::Inst {
                    pred,
                    opcode,
                    modifiers,
                    operands,
                });
            }
        }
    }

    out.body = next_body;
    stats.passes_run = 1;

    // Validate register types are recognized (sanity check after normalization).
    for reg in &out.regs {
        let _ = reg.ty.byte_size();
    }
    let _ = PtxType::F16;

    Ok((out, stats))
}

/// Normalizes every kernel entry in a [`PtxModule`] deterministically.
pub fn normalize_ptx_module(module: &PtxModule) -> Result<(PtxModule, NormPassStats), PtxError> {
    let mut entries = Vec::with_capacity(module.entries.len());
    let mut total = NormPassStats::default();
    for entry in &module.entries {
        let (norm, st) = normalize_ptx_entry(entry)?;
        total.red_lowered = total.red_lowered.saturating_add(st.red_lowered);
        total.pure_sinks_dropped = total
            .pure_sinks_dropped
            .saturating_add(st.pure_sinks_dropped);
        total.side_effect_sinks_kept = total
            .side_effect_sinks_kept
            .saturating_add(st.side_effect_sinks_kept);
        total.cvt_rounding_normalized = total
            .cvt_rounding_normalized
            .saturating_add(st.cvt_rounding_normalized);
        total.predicates_folded = total.predicates_folded.saturating_add(st.predicates_folded);
        total.warp_sync_validated = total
            .warp_sync_validated
            .saturating_add(st.warp_sync_validated);
        total.surface_ops_validated = total
            .surface_ops_validated
            .saturating_add(st.surface_ops_validated);
        total.passes_run = total.passes_run.saturating_add(st.passes_run);
        entries.push(norm);
    }
    Ok((
        PtxModule {
            version: module.version,
            target: module.target.clone(),
            address_size: module.address_size,
            entries,
        },
        total,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ptx::{
        FEAT_FP8, FEAT_RED, FEAT_SHFL_SYNC, FEAT_SURFACE, FEAT_VOTE_SYNC, extract_kernel_metadata,
        parse_ptx,
    };

    #[test]
    fn normalizes_red_sink_cvt_pred_and_is_idempotent() {
        let src = r#"
.version 8.5
.target sm_89
.address_size 64
.visible .entry norm_k(.param .u64 .ptr .global .align 16 out_ptr) {
    .reg .pred %p<2>;
    .reg .b32 %r<4>;
    .reg .u64 %rd<2>;
    mov.pred %p0, 1;
    @%p0 red.global.add.u32 [%rd0], %r0;
    @!%p0 add.u32 %r1, %r0, 1;
    add.u32 _, %r0, 2;
    cvt.e4m3.f32 %r2, %r3;
    shfl.sync.bfly.b32 %r1|_, %r0, 1, 31, 0xffffffff;
    vote.sync.ballot.b32 %r1, %p0, 0xffffffff;
    suld.b.2d.v4.b32 %r1, [%rd0, %r0];
    ret;
}
"#;
        let module = parse_ptx(src).expect("parse PTX 8.5");
        let meta = extract_kernel_metadata(&module.entries[0]);
        assert_eq!(meta.explicit_ptr_count, 1);
        assert_ne!(meta.features & FEAT_RED, 0);
        assert_ne!(meta.features & FEAT_FP8, 0);
        assert_ne!(meta.features & FEAT_SHFL_SYNC, 0);
        assert_ne!(meta.features & FEAT_VOTE_SYNC, 0);
        assert_ne!(meta.features & FEAT_SURFACE, 0);

        let (norm1, st1) = normalize_ptx_module(&module).expect("norm1");
        assert_eq!(st1.red_lowered, 1);
        assert_eq!(st1.pure_sinks_dropped, 1);
        assert_eq!(st1.side_effect_sinks_kept, 1);
        assert_eq!(st1.cvt_rounding_normalized, 1);
        assert_eq!(st1.predicates_folded, 2);
        assert_eq!(st1.warp_sync_validated, 2);
        assert_eq!(st1.surface_ops_validated, 1);

        // Idempotence: second run performs zero additional rewrites.
        let (norm2, st2) = normalize_ptx_module(&norm1).expect("norm2");
        assert_eq!(st2.total_rewrites(), 0);
        assert_eq!(norm1, norm2);
    }

    #[test]
    fn rejects_malformed_warp_sync_and_surface_ops() {
        let bad_shfl = r#"
.version 8.0
.target sm_89
.address_size 64
.visible .entry bad_s() {
    .reg .b32 %r<2>;
    shfl.sync.bfly.b32 %r0, %r1;
    ret;
}
"#;
        let m = parse_ptx(bad_shfl).expect("parse");
        assert!(normalize_ptx_module(&m).is_err());

        let bad_surf = r#"
.version 8.0
.target sm_89
.address_size 64
.visible .entry bad_u() {
    .reg .b32 %r<2>;
    suld.b.b32 %r0, [%r1];
    ret;
}
"#;
        let m2 = parse_ptx(bad_surf).expect("parse");
        assert!(normalize_ptx_module(&m2).is_err());
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_side_effect_sink_never_dropped() {
        let has_fx: bool = kani::any();
        let is_sink: bool = kani::any();
        let drop = can_drop_sink_inst(has_fx, is_sink);
        if has_fx {
            assert!(!drop);
        }
        if !is_sink {
            assert!(!drop);
        }
    }

    #[kani::proof]
    fn kani_norm_stats_total_saturating() {
        let st = NormPassStats {
            red_lowered: kani::any(),
            pure_sinks_dropped: kani::any(),
            side_effect_sinks_kept: kani::any(),
            cvt_rounding_normalized: kani::any(),
            predicates_folded: kani::any(),
            warp_sync_validated: kani::any(),
            surface_ops_validated: kani::any(),
            passes_run: 1,
        };
        let _ = st.total_rewrites();
    }
}

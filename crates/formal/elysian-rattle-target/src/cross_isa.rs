//! Uniform clean-room cross-ISA bindings and deterministic trace export across
//! all four Elysian machine models (`elysian-x86-model-oracle`,
//! `elysian-aarch64-model`, `elysian-riscv64-model`, and `elysian-uefi-model`)
//! for differential black-box comparison (`DAB-3458`, Milestone `M56.1`).

use elysian_aarch64_model::{
    ExceptionLevel, MemAccess as AArch64MemAccess, Stage1Pte, TranslationConfig, translate_stage1,
};
use elysian_antt_bridge::json_escape;
use elysian_riscv64_model::pmp::check_pmp_access;
use elysian_riscv64_model::{
    HwprobeProfile, Lmul, MAX_HWPROBE_PAIRS, MemAccess as Rv64MemAccess, PageSize, PmpEntry,
    PrivilegeMode, RvvConfig, SatpMode, Sew, SvPte, TranslationContext, compute_vlmax,
    encode_vtype, evaluate_hwprobe_pair, translate_sv_leaf, validate_vlen_elen, vsetvl,
};
use elysian_uefi_model::{HandoverContract, Tpm2PcrBank, UefiBootState, validate_handover};
use elysian_x86_model_oracle::is_canonical_va as x86_is_canonical_va;

use crate::RattleTargetError;
use crate::target::{TargetArch, TargetSpec, validate_target_spec};
use crate::verdict::{VerdictBinding, VerifiedVerdict, bind_antt_verdict};

/// Canonical schema version for exported cross-ISA differential trace JSON.
pub const TRACE_SCHEMA_VERSION: u32 = 1;
/// Maximum number of events permitted in one deterministic cross-ISA trace.
pub const MAX_TRACE_EVENTS: usize = 64;
/// Maximum serialized byte size of one deterministic cross-ISA trace JSON payload.
pub const MAX_TRACE_JSON_BYTES: usize = 16 * 1024;

const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

/// Machine-model domain bridged by `elysian-rattle-target`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ModelDomain {
    /// `elysian-x86-model-oracle` (`x86_64-elysia-none`).
    X86_64,
    /// `elysian-aarch64-model` (`aarch64-elysia-none`).
    AArch64,
    /// `elysian-riscv64-model` (`riscv64-elysia-none`).
    RiscV64,
    /// `elysian-uefi-model` (pre-boot measured handover model).
    Uefi,
}

impl ModelDomain {
    /// All four supported Elysian machine-model domains in canonical order.
    pub const ALL: [Self; 4] = [Self::X86_64, Self::AArch64, Self::RiscV64, Self::Uefi];

    /// Stable domain identifier emitted in exported traces.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64",
            Self::AArch64 => "aarch64",
            Self::RiscV64 => "riscv64",
            Self::Uefi => "uefi",
        }
    }

    /// Expected freestanding target triple associated with this model domain.
    ///
    /// Returns `None` for [`Self::Uefi`], which validates pre-boot handover
    /// contracts shared by `x86_64-elysia-none` and `aarch64-elysia-none`.
    #[must_use]
    pub const fn expected_triple(self) -> Option<&'static str> {
        match self {
            Self::X86_64 => Some("x86_64-elysia-none"),
            Self::AArch64 => Some("aarch64-elysia-none"),
            Self::RiscV64 => Some("riscv64-elysia-none"),
            Self::Uefi => None,
        }
    }

    /// Normalized architecture label used for external black-box Mode 2 comparison.
    #[must_use]
    pub const fn simpipe_arch_label(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64",
            Self::AArch64 => "aarch64",
            Self::RiscV64 => "riscv64",
            Self::Uefi => "uefi_handover",
        }
    }

    /// Returns `true` when `arch` belongs to this model domain.
    #[must_use]
    pub const fn matches_target_arch(self, arch: TargetArch) -> bool {
        matches!(
            (self, arch),
            (Self::X86_64, TargetArch::X86_64)
                | (Self::AArch64, TargetArch::AArch64)
                | (Self::RiscV64, TargetArch::RiscV64)
                | (Self::Uefi, TargetArch::X86_64 | TargetArch::AArch64)
        )
    }
}

/// Classification of one recorded machine-model probe event.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ModelCheckKind {
    /// Virtual-address canonicality check (`x86_64` 4-level / 5-level LA57).
    CanonicalVa,
    /// Stage-1 page translation check (`aarch64`).
    Stage1Translate,
    /// `Sv39` leaf page translation check (`riscv64`).
    Sv39Translate,
    /// Physical memory protection check (`riscv64`).
    PmpCheck,
    /// RVV 1.0 `vsetvl`/`VLMAX` configuration check (`riscv64`).
    RvvConfig,
    /// `riscv_hwprobe` feature query check (`riscv64`).
    Hwprobe,
    /// UEFI measured-boot handover check (`uefi`).
    UefiHandover,
}

impl ModelCheckKind {
    /// Stable wire identifier emitted in exported traces.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CanonicalVa => "canonical_va",
            Self::Stage1Translate => "stage1_translate",
            Self::Sv39Translate => "sv39_translate",
            Self::PmpCheck => "pmp_check",
            Self::RvvConfig => "rvv_config",
            Self::Hwprobe => "hwprobe",
            Self::UefiHandover => "uefi_handover",
        }
    }
}

/// Single deterministic event emitted by a machine-model probe.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TraceEvent {
    /// Strictly contiguous sequence index starting at `0`.
    pub seq: u32,
    /// Machine-model domain that produced this event.
    pub domain: ModelDomain,
    /// Kind of model check executed.
    pub kind: ModelCheckKind,
    /// Primary input word (VA, PA, key, or packed contract parameter).
    pub input: u64,
    /// Primary output word (translated PA, `vl`, hwprobe value, or `0`/`1`).
    pub output: u64,
    /// Whether the probe accepted (`true`) or rejected (`false`) its input.
    pub ok: bool,
    /// Stable short reason/tag string (JSON-escaped during export).
    pub detail: String,
}

/// Bounded deterministic trace ready for Mode 2 differential comparison.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrossIsaTrace {
    /// Trace schema version (always [`TRACE_SCHEMA_VERSION`]).
    pub schema_version: u32,
    /// Owning model domain for every event in this trace.
    pub domain: ModelDomain,
    /// Target triple bound to this trace.
    pub target_triple: String,
    /// Optional SHA-256 artifact digest when bound to a verified verdict.
    pub artifact_digest: [u8; 32],
    /// Monotonically sequenced probe events (`len() <= MAX_TRACE_EVENTS`).
    pub events: Vec<TraceEvent>,
}

fn fnv1a_update(mut hash: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

fn hex_encode_bytes(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

impl CrossIsaTrace {
    /// Creates an empty deterministic trace bound to `(domain, target_triple)`.
    pub fn new(
        domain: ModelDomain,
        target_triple: impl Into<String>,
    ) -> Result<Self, RattleTargetError> {
        let target_triple = target_triple.into();
        if target_triple.is_empty() {
            return Err(RattleTargetError::TraceRejected(
                "trace target_triple must be non-empty",
            ));
        }
        if let Some(expected) = domain.expected_triple()
            && target_triple != expected
        {
            return Err(RattleTargetError::TraceRejected(
                "trace target_triple does not match model domain",
            ));
        }
        Ok(Self {
            schema_version: TRACE_SCHEMA_VERSION,
            domain,
            target_triple,
            artifact_digest: [0u8; 32],
            events: Vec::new(),
        })
    }

    /// Appends one validated event, enforcing domain isolation, contiguous
    /// sequence numbers starting at `0`, and [`MAX_TRACE_EVENTS`].
    pub fn record_event(&mut self, event: TraceEvent) -> Result<(), RattleTargetError> {
        if self.events.len() >= MAX_TRACE_EVENTS {
            return Err(RattleTargetError::TraceRejected(
                "trace event count exceeds MAX_TRACE_EVENTS",
            ));
        }
        if event.domain != self.domain {
            return Err(RattleTargetError::TraceRejected(
                "cross-domain trace event rejected",
            ));
        }
        let expected_seq = u32::try_from(self.events.len())
            .map_err(|_| RattleTargetError::TraceRejected("trace sequence overflow"))?;
        if event.seq != expected_seq {
            return Err(RattleTargetError::TraceRejected(
                "trace event sequence must be contiguous starting at 0",
            ));
        }
        self.events.push(event);
        Ok(())
    }

    /// Computes a deterministic 64-bit FNV-1a checksum over the entire trace
    /// header and event stream.
    #[must_use]
    pub fn trace_checksum(&self) -> u64 {
        let mut h = FNV_OFFSET_BASIS;
        h = fnv1a_update(h, &self.schema_version.to_le_bytes());
        h = fnv1a_update(h, self.domain.as_str().as_bytes());
        h = fnv1a_update(h, b"|");
        h = fnv1a_update(h, self.target_triple.as_bytes());
        h = fnv1a_update(h, b"|");
        h = fnv1a_update(h, &self.artifact_digest);
        for ev in &self.events {
            h = fnv1a_update(h, &ev.seq.to_le_bytes());
            h = fnv1a_update(h, ev.domain.as_str().as_bytes());
            h = fnv1a_update(h, b":");
            h = fnv1a_update(h, ev.kind.as_str().as_bytes());
            h = fnv1a_update(h, &ev.input.to_le_bytes());
            h = fnv1a_update(h, &ev.output.to_le_bytes());
            h = fnv1a_update(h, &[u8::from(ev.ok)]);
            h = fnv1a_update(h, ev.detail.as_bytes());
            h = fnv1a_update(h, b"\n");
        }
        h
    }

    /// Returns the lower-case 16-hex-character representation of [`Self::trace_checksum`].
    #[must_use]
    pub fn digest_hex(&self) -> String {
        format!("{:016x}", self.trace_checksum())
    }

    /// Serializes the trace into canonical deterministic JSON using
    /// `elysian_antt_bridge::json_escape` and enforces [`MAX_TRACE_JSON_BYTES`].
    pub fn to_deterministic_json(&self) -> Result<String, RattleTargetError> {
        if self.events.len() > MAX_TRACE_EVENTS {
            return Err(RattleTargetError::TraceRejected(
                "trace event count exceeds MAX_TRACE_EVENTS",
            ));
        }
        let mut out = String::new();
        out.push_str("{\"schema_version\":");
        out.push_str(&self.schema_version.to_string());
        out.push_str(",\"domain\":\"");
        out.push_str(&json_escape(self.domain.as_str()));
        out.push_str("\",\"simpipe_arch\":\"");
        out.push_str(&json_escape(self.domain.simpipe_arch_label()));
        out.push_str("\",\"target_triple\":\"");
        out.push_str(&json_escape(&self.target_triple));
        out.push_str("\",\"artifact_digest\":\"");
        out.push_str(&hex_encode_bytes(&self.artifact_digest));
        out.push_str("\",\"checksum\":\"");
        out.push_str(&self.digest_hex());
        out.push_str("\",\"events\":[");
        for (idx, ev) in self.events.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            out.push_str("{\"seq\":");
            out.push_str(&ev.seq.to_string());
            out.push_str(",\"domain\":\"");
            out.push_str(&json_escape(ev.domain.as_str()));
            out.push_str("\",\"kind\":\"");
            out.push_str(&json_escape(ev.kind.as_str()));
            out.push_str("\",\"input\":");
            out.push_str(&ev.input.to_string());
            out.push_str(",\"output\":");
            out.push_str(&ev.output.to_string());
            out.push_str(",\"ok\":");
            out.push_str(if ev.ok { "true" } else { "false" });
            out.push_str(",\"detail\":\"");
            out.push_str(&json_escape(&ev.detail));
            out.push_str("\"}");
            if out.len() > MAX_TRACE_JSON_BYTES {
                return Err(RattleTargetError::TraceRejected(
                    "serialized trace JSON exceeds MAX_TRACE_JSON_BYTES",
                ));
            }
        }
        out.push_str("]}");
        if out.len() > MAX_TRACE_JSON_BYTES {
            return Err(RattleTargetError::TraceRejected(
                "serialized trace JSON exceeds MAX_TRACE_JSON_BYTES",
            ));
        }
        Ok(out)
    }
}

/// Validates a target spec, binds its clean-cache `antt-core` verdict, and
/// produces a domain-isolated deterministic [`CrossIsaTrace`] rejecting spoofed
/// triples, out-of-order sequences, and cross-domain events.
pub fn bind_cross_isa_verdict_and_trace(
    domain: ModelDomain,
    spec: &TargetSpec,
    binding: &VerdictBinding,
    events: Vec<TraceEvent>,
) -> Result<(VerifiedVerdict, CrossIsaTrace), RattleTargetError> {
    validate_target_spec(spec)?;
    if !domain.matches_target_arch(spec.arch) {
        return Err(RattleTargetError::TraceRejected(
            "target spec architecture does not match model domain",
        ));
    }
    if let Some(expected) = domain.expected_triple()
        && spec.triple != expected
    {
        return Err(RattleTargetError::TraceRejected(
            "target spec triple does not match model domain",
        ));
    }
    let verdict = bind_antt_verdict(spec, binding)?;
    let mut trace = CrossIsaTrace::new(domain, spec.triple.clone())?;
    trace.artifact_digest = verdict.artifact_digest;
    for ev in events {
        trace.record_event(ev)?;
    }
    let _ = trace.to_deterministic_json()?;
    Ok((verdict, trace))
}

/// Probes `elysian-x86-model-oracle` canonical virtual address validation.
#[must_use]
pub fn probe_x86_canonical_va(seq: u32, va: u64, la57: bool) -> TraceEvent {
    let ok = x86_is_canonical_va(va, la57);
    TraceEvent {
        seq,
        domain: ModelDomain::X86_64,
        kind: ModelCheckKind::CanonicalVa,
        input: va,
        output: u64::from(ok),
        ok,
        detail: if la57 {
            "la57".to_string()
        } else {
            "la48".to_string()
        },
    }
}

/// Probes `elysian-aarch64-model` Stage-1 translation.
#[must_use]
pub fn probe_aarch64_stage1(
    seq: u32,
    cfg: &TranslationConfig,
    va: u64,
    el: ExceptionLevel,
    access: AArch64MemAccess,
    pte: &Stage1Pte,
) -> TraceEvent {
    match translate_stage1(cfg, va, el, access, pte) {
        Ok(pa) => TraceEvent {
            seq,
            domain: ModelDomain::AArch64,
            kind: ModelCheckKind::Stage1Translate,
            input: va,
            output: pa,
            ok: true,
            detail: "ok".to_string(),
        },
        Err(err) => TraceEvent {
            seq,
            domain: ModelDomain::AArch64,
            kind: ModelCheckKind::Stage1Translate,
            input: va,
            output: 0,
            ok: false,
            detail: format!("{err:?}"),
        },
    }
}

/// Probes `elysian-riscv64-model` `Sv39` leaf translation.
#[must_use]
pub fn probe_riscv64_sv39(
    seq: u32,
    ctx: TranslationContext,
    va: u64,
    pte_raw: u64,
    page_size: PageSize,
    access: Rv64MemAccess,
) -> TraceEvent {
    let sv_ctx = TranslationContext {
        mode: SatpMode::Sv39,
        ..ctx
    };
    match translate_sv_leaf(sv_ctx, va, SvPte::new(pte_raw), page_size, access) {
        Ok(pa) => TraceEvent {
            seq,
            domain: ModelDomain::RiscV64,
            kind: ModelCheckKind::Sv39Translate,
            input: va,
            output: pa,
            ok: true,
            detail: "ok".to_string(),
        },
        Err(err) => TraceEvent {
            seq,
            domain: ModelDomain::RiscV64,
            kind: ModelCheckKind::Sv39Translate,
            input: va,
            output: 0,
            ok: false,
            detail: format!("{err:?}"),
        },
    }
}

/// Probes `elysian-riscv64-model` physical memory protection (PMP) enforcement.
#[must_use]
pub fn probe_riscv64_pmp(
    seq: u32,
    entries: &[PmpEntry],
    pa: u64,
    size: u64,
    access: Rv64MemAccess,
    priv_mode: PrivilegeMode,
) -> TraceEvent {
    match check_pmp_access(entries, pa, size, access, priv_mode) {
        Ok(()) => TraceEvent {
            seq,
            domain: ModelDomain::RiscV64,
            kind: ModelCheckKind::PmpCheck,
            input: pa,
            output: size,
            ok: true,
            detail: "allowed".to_string(),
        },
        Err(err) => TraceEvent {
            seq,
            domain: ModelDomain::RiscV64,
            kind: ModelCheckKind::PmpCheck,
            input: pa,
            output: 0,
            ok: false,
            detail: format!("{err:?}"),
        },
    }
}

/// Probes `elysian-riscv64-model` RVV 1.0 `vsetvl` and `VLMAX` semantics.
#[must_use]
pub fn probe_riscv64_rvv(
    seq: u32,
    vlen_bits: u32,
    elen_bits: u32,
    avl: u64,
    sew: Sew,
    lmul: Lmul,
) -> TraceEvent {
    let cfg: RvvConfig = match validate_vlen_elen(vlen_bits, elen_bits) {
        Ok(c) => c,
        Err(err) => {
            return TraceEvent {
                seq,
                domain: ModelDomain::RiscV64,
                kind: ModelCheckKind::RvvConfig,
                input: avl,
                output: 0,
                ok: false,
                detail: format!("{err:?}"),
            };
        }
    };
    let vlmax = match compute_vlmax(cfg, sew, lmul) {
        Ok(v) => v,
        Err(err) => {
            return TraceEvent {
                seq,
                domain: ModelDomain::RiscV64,
                kind: ModelCheckKind::RvvConfig,
                input: avl,
                output: 0,
                ok: false,
                detail: format!("{err:?}"),
            };
        }
    };
    let vtype_raw = encode_vtype(elysian_riscv64_model::Vtype {
        vill: false,
        vma: true,
        vta: true,
        sew,
        lmul,
    });
    let (new_vl, new_vtype) = vsetvl(cfg, avl, vtype_raw);
    let ok = !new_vtype.vill && new_vl <= u64::from(vlmax);
    TraceEvent {
        seq,
        domain: ModelDomain::RiscV64,
        kind: ModelCheckKind::RvvConfig,
        input: avl,
        output: new_vl,
        ok,
        detail: if ok {
            format!("vlmax={vlmax}")
        } else {
            "vill".to_string()
        },
    }
}

/// Probes `elysian-riscv64-model` `riscv_hwprobe` evaluation.
#[must_use]
pub fn probe_riscv64_hwprobe(seq: u32, profile: HwprobeProfile, key: i64) -> TraceEvent {
    let pair = evaluate_hwprobe_pair(profile, key);
    let ok = pair.key >= 0 && key >= 0 && (key as usize) < MAX_HWPROBE_PAIRS;
    TraceEvent {
        seq,
        domain: ModelDomain::RiscV64,
        kind: ModelCheckKind::Hwprobe,
        input: key as u64,
        output: pair.value,
        ok,
        detail: if ok {
            "known".to_string()
        } else {
            "unknown".to_string()
        },
    }
}

/// Probes `elysian-uefi-model` measured-boot handover validation.
#[must_use]
pub fn probe_uefi_handover_event(
    seq: u32,
    boot: &UefiBootState,
    pcr_bank: &Tpm2PcrBank,
    contract: HandoverContract,
) -> TraceEvent {
    match validate_handover(boot, pcr_bank, contract) {
        Ok(()) => TraceEvent {
            seq,
            domain: ModelDomain::Uefi,
            kind: ModelCheckKind::UefiHandover,
            input: contract.map_key,
            output: 1,
            ok: true,
            detail: "ok".to_string(),
        },
        Err(err) => TraceEvent {
            seq,
            domain: ModelDomain::Uefi,
            kind: ModelCheckKind::UefiHandover,
            input: contract.map_key,
            output: 0,
            ok: false,
            detail: format!("{err:?}"),
        },
    }
}

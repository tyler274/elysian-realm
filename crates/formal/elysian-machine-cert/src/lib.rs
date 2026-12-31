//! Clean-room pure-safe unified end-to-end machine-model certificate
//! aggregator (`DAB-3466`, Milestone `M56.3`).
//!
//! Aggregates verified digests from:
//! - Rattle / AnTT clean-cache verdicts and zero-C swap blueprints
//!   (`elysian-rattle-target`, `elysian-antt-bridge`),
//! - UEFI measured-boot handover (`elysian-uefi-model`),
//! - `x86_64` canonical virtual-address oracle (`elysian-x86-model-oracle`),
//! - `aarch64` Stage-1 MMU model (`elysian-aarch64-model`),
//! - `riscv64` Sv39 / PMP / RVV 1.0 / `hwprobe` model (`elysian-riscv64-model`),
//! - `simpipe` differential parity checks (`elysian-simpipe-oracle`).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use elysian_aarch64_model::{
    ExceptionLevel, Granule, MemAccess as AArch64MemAccess, Stage1Pte, TranslationConfig,
};
use elysian_antt_bridge::{CacheConfig, SwapEntry, default_antt_swap_blueprint, json_escape};
use elysian_rattle_target::{
    CrossIsaTrace, ModelDomain, VerdictBinding, VerifiedVerdict, bind_antt_verdict,
    probe_aarch64_stage1, probe_riscv64_hwprobe, probe_riscv64_pmp, probe_riscv64_rvv,
    probe_riscv64_sv39, probe_uefi_handover_event, probe_x86_canonical_va, riscv64_elysia_target,
    verify_zero_c_swap_blueprint, x86_64_elysia_target,
};
use elysian_riscv64_model::{
    HWPROBE_KEY_IMA_EXT_0, HwprobeProfile, Lmul, MemAccess as Rv64MemAccess, PTE_A, PTE_D, PTE_R,
    PTE_V, PTE_W, PageSize as Rv64PageSize, PmpAddrMode, PmpCfg, PmpEntry, PrivilegeMode, SatpMode,
    Sew, TranslationContext, Vtype, encode_vtype, validate_vlen_elen, vsetvl,
};
use elysian_simpipe_oracle::{
    SCHEMA_VERSION as SIMPIPE_SCHEMA_VERSION, SimpipeMetrics, SimpipePreset, WorkloadArch,
    compute_ipc_milli, expected_hwprobe_ima_ext_0, verify_full_parity,
};
use elysian_uefi_model::{
    EFI_PAGE_SIZE, EfiMemoryType, HandoverContract, MemoryDescriptor, SystemTableHeader,
    Tpm2PcrBank, UefiArch, UefiBootState, sha256,
};
use elysian_x86_model_oracle::is_canonical_va;

#[cfg(kani)]
mod kani_proofs;

/// Canonical certificate schema version emitted by this crate.
pub const CERT_SCHEMA_VERSION: u32 = 1;
/// Number of mandatory machine-model and oracle domains per certificate.
pub const REQUIRED_DOMAINS_COUNT: usize = 6;
/// Bitmask with all six mandatory domain bits set (`0b0011_1111`).
pub const ALL_DOMAINS_MASK: u8 = 0b0011_1111;
/// Maximum serialized byte size for one certificate JSON document (32 KiB).
pub const MAX_CERT_JSON_BYTES: usize = 32 * 1024;
/// Maximum UTF-8 byte length permitted for a single domain entry label.
pub const MAX_LABEL_BYTES: usize = 128;

const DOMAIN_TAG_PREFIX: &[u8] = b"elysian-machine-cert:v1:domain:";
const ROOT_TAG_PREFIX: &[u8] = b"elysian-machine-cert:v1:root:";

/// Errors returned by certificate issuance, verification, and serialization.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MachineCertError {
    /// Input metadata or domain contract failed validation.
    InvalidInput(&'static str),
    /// A domain trace or verdict did not match expected identity or passed state.
    DomainRejected(String),
    /// Certificate structure, ordering, mask, or root digest verification failed.
    VerificationFailed(&'static str),
    /// Serialized JSON exceeded [`MAX_CERT_JSON_BYTES`].
    LimitExceeded(&'static str),
}

impl core::fmt::Display for MachineCertError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidInput(msg) => write!(f, "invalid machine-cert input: {msg}"),
            Self::DomainRejected(msg) => write!(f, "domain rejected: {msg}"),
            Self::VerificationFailed(msg) => write!(f, "certificate verification failed: {msg}"),
            Self::LimitExceeded(msg) => write!(f, "limit exceeded: {msg}"),
        }
    }
}

impl std::error::Error for MachineCertError {}

/// Canonical six-pillar domain identifier covered by a [`MachineCertificate`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CertDomain {
    /// Rattle target and clean-cache AnTT verdict plus zero-C swap blueprint.
    RattleAntt,
    /// UEFI 2.10+ pre-boot measured handover model.
    Uefi,
    /// `x86_64` canonical virtual-address and paging model.
    X86_64,
    /// `aarch64` Stage-1 MMU model.
    AArch64,
    /// `riscv64` Sv39, PMP, RVV 1.0, and `riscv_hwprobe` model.
    RiscV64,
    /// `simpipe` differential `riscv_hwprobe` / RVV 1.0 parity report.
    SimpipeDiff,
}

impl CertDomain {
    /// All six mandatory domains in canonical serialization and hashing order.
    pub const ALL: [Self; REQUIRED_DOMAINS_COUNT] = [
        Self::RattleAntt,
        Self::Uefi,
        Self::X86_64,
        Self::AArch64,
        Self::RiscV64,
        Self::SimpipeDiff,
    ];

    /// Stable wire identifier for this domain.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RattleAntt => "rattle_antt",
            Self::Uefi => "uefi",
            Self::X86_64 => "x86_64",
            Self::AArch64 => "aarch64",
            Self::RiscV64 => "riscv64",
            Self::SimpipeDiff => "simpipe_diff",
        }
    }

    /// Unique presence bit assigned to this domain inside `domain_mask`.
    #[must_use]
    pub const fn bit(self) -> u8 {
        match self {
            Self::RattleAntt => 1 << 0,
            Self::Uefi => 1 << 1,
            Self::X86_64 => 1 << 2,
            Self::AArch64 => 1 << 3,
            Self::RiscV64 => 1 << 4,
            Self::SimpipeDiff => 1 << 5,
        }
    }
}

/// Returns `true` when `mask` has all six mandatory domain bits set and no
/// unknown high bits set.
#[must_use]
pub const fn is_complete_domain_mask(mask: u8) -> bool {
    mask == ALL_DOMAINS_MASK
}

/// Constant-time equality check over two 32-byte digests.
#[must_use]
pub fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Lower-case hexadecimal encoding of a 32-byte SHA-256 digest.
#[must_use]
pub fn hex_encode_32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

/// Computes a domain-separated SHA-256 digest for one certificate pillar.
#[must_use]
pub fn compute_domain_digest(domain: CertDomain, payload: &[u8]) -> [u8; 32] {
    let name = domain.as_str().as_bytes();
    let mut buf = Vec::with_capacity(DOMAIN_TAG_PREFIX.len() + name.len() + 1 + 8 + payload.len());
    buf.extend_from_slice(DOMAIN_TAG_PREFIX);
    buf.extend_from_slice(name);
    buf.push(b':');
    buf.extend_from_slice(&(payload.len() as u64).to_le_bytes());
    buf.extend_from_slice(payload);
    sha256(&buf)
}

/// Single pillar digest entry embedded inside a [`MachineCertificate`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DomainDigestEntry {
    /// Pillar domain covered by this entry.
    pub domain: CertDomain,
    /// Schema version of the source domain payload (`>= 1`).
    pub schema_version: u32,
    /// Number of passing checks aggregated into `digest` (`>= 1`).
    pub check_count: u32,
    /// Non-zero domain-separated SHA-256 digest of the canonical payload.
    pub digest: [u8; 32],
    /// Short stable label describing the bound verdict, target, or preset.
    pub label: String,
}

/// Validates basic bounds of a single [`DomainDigestEntry`].
#[must_use]
pub fn is_valid_entry_bounds(
    schema_version: u32,
    check_count: u32,
    digest: &[u8; 32],
    label_len: usize,
) -> bool {
    schema_version >= 1
        && check_count >= 1
        && *digest != [0u8; 32]
        && (1..=MAX_LABEL_BYTES).contains(&label_len)
}

/// Computes the canonical domain-separated SHA-256 root digest over all
/// certificate header fields and length-prefixed pillar entries.
#[must_use]
pub fn compute_root_digest(
    schema_version: u32,
    epoch: u64,
    artifact_digest: &[u8; 32],
    entries: &[DomainDigestEntry],
) -> [u8; 32] {
    let mut buf = Vec::with_capacity(256 + entries.len() * 128);
    buf.extend_from_slice(ROOT_TAG_PREFIX);
    buf.extend_from_slice(&schema_version.to_le_bytes());
    buf.extend_from_slice(&epoch.to_le_bytes());
    buf.extend_from_slice(artifact_digest);
    buf.extend_from_slice(&(entries.len() as u64).to_le_bytes());
    for entry in entries {
        let dom = entry.domain.as_str().as_bytes();
        let lbl = entry.label.as_bytes();
        buf.extend_from_slice(&(dom.len() as u32).to_le_bytes());
        buf.extend_from_slice(dom);
        buf.extend_from_slice(&entry.schema_version.to_le_bytes());
        buf.extend_from_slice(&entry.check_count.to_le_bytes());
        buf.extend_from_slice(&entry.digest);
        buf.extend_from_slice(&(lbl.len() as u32).to_le_bytes());
        buf.extend_from_slice(lbl);
    }
    sha256(&buf)
}

/// Verified inputs required to issue a six-domain [`MachineCertificate`].
#[derive(Clone, Debug)]
pub struct MachineCertInput {
    /// Monotonic certificate epoch (`>= 1`).
    pub epoch: u64,
    /// Non-zero SHA-256 digest of the bound artifact bundle.
    pub artifact_digest: [u8; 32],
    /// Clean-cache Rattle / AnTT verdict binding output.
    pub rattle_verdict: VerifiedVerdict,
    /// Zero-C swap blueprint validated by `elysian-rattle-target`.
    pub swap_blueprint: Vec<SwapEntry>,
    /// Verified UEFI measured-boot handover trace.
    pub uefi_trace: CrossIsaTrace,
    /// Verified `x86_64` canonical VA / paging trace.
    pub x86_trace: CrossIsaTrace,
    /// Verified `aarch64` Stage-1 translation trace.
    pub aarch64_trace: CrossIsaTrace,
    /// Verified `riscv64` Sv39 / PMP / RVV / `hwprobe` trace.
    pub riscv64_trace: CrossIsaTrace,
    /// Parsed `simpipe` differential oracle metrics verified against `elysian-riscv64-model`.
    pub simpipe_metrics: SimpipeMetrics,
}

/// Unified end-to-end machine-model certificate spanning all six pillars.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MachineCertificate {
    /// Certificate schema version (always [`CERT_SCHEMA_VERSION`]).
    pub schema_version: u32,
    /// Monotonic certificate epoch (`>= 1`).
    pub epoch: u64,
    /// Non-zero SHA-256 digest of the certified artifact bundle.
    pub artifact_digest: [u8; 32],
    /// Domain presence bitmask (always [`ALL_DOMAINS_MASK`]).
    pub domain_mask: u8,
    /// Per-domain digest entries in canonical [`CertDomain::ALL`] order.
    pub entries: Vec<DomainDigestEntry>,
    /// Domain-separated SHA-256 root digest binding header and all entries.
    pub root_digest: [u8; 32],
}

fn validate_trace_for_domain(
    expected_domain: ModelDomain,
    trace: &CrossIsaTrace,
    artifact_digest: &[u8; 32],
) -> Result<(u32, String), MachineCertError> {
    if trace.domain != expected_domain {
        return Err(MachineCertError::DomainRejected(format!(
            "expected trace domain {}, got {}",
            expected_domain.as_str(),
            trace.domain.as_str()
        )));
    }
    if trace.events.is_empty() {
        return Err(MachineCertError::DomainRejected(format!(
            "trace {} contains zero events",
            expected_domain.as_str()
        )));
    }
    if trace.artifact_digest != [0u8; 32] && trace.artifact_digest != *artifact_digest {
        return Err(MachineCertError::DomainRejected(format!(
            "trace {} artifact_digest mismatch",
            expected_domain.as_str()
        )));
    }
    for (idx, ev) in trace.events.iter().enumerate() {
        if ev.domain != expected_domain {
            return Err(MachineCertError::DomainRejected(format!(
                "trace {} contains cross-domain event",
                expected_domain.as_str()
            )));
        }
        let expected_seq = u32::try_from(idx)
            .map_err(|_| MachineCertError::LimitExceeded("trace sequence overflow"))?;
        if ev.seq != expected_seq {
            return Err(MachineCertError::DomainRejected(format!(
                "trace {} has non-contiguous sequence at {idx}",
                expected_domain.as_str()
            )));
        }
        if !ev.ok {
            return Err(MachineCertError::DomainRejected(format!(
                "trace {} event {idx} failed ({})",
                expected_domain.as_str(),
                ev.detail
            )));
        }
    }
    let json = trace
        .to_deterministic_json()
        .map_err(|e| MachineCertError::DomainRejected(format!("trace export failed: {e}")))?;
    let count = u32::try_from(trace.events.len())
        .map_err(|_| MachineCertError::LimitExceeded("trace event count overflow"))?;
    Ok((count, json))
}

fn canonical_rattle_payload(verdict: &VerifiedVerdict, swap_blueprint: &[SwapEntry]) -> Vec<u8> {
    let mut out = String::new();
    out.push_str("module=");
    out.push_str(&verdict.module);
    out.push_str("|triple=");
    out.push_str(&verdict.target_triple);
    out.push_str("|verified_decls=");
    out.push_str(&verdict.verified_decls.to_string());
    out.push_str("|axioms=");
    out.push_str(&verdict.policy_axioms_count.to_string());
    out.push_str("|epoch=");
    out.push_str(&verdict.latch_epoch.to_string());
    out.push_str("|artifact=");
    out.push_str(&hex_encode_32(&verdict.artifact_digest));
    out.push_str("|swap_entries=");
    out.push_str(&swap_blueprint.len().to_string());
    out.into_bytes()
}

fn canonical_simpipe_payload(metrics: &SimpipeMetrics) -> Vec<u8> {
    let s = format!(
        "schema={}|preset={}|arch={}|cycles={}|insns={}|ipc_milli={}|hwprobe={:#x}|vlen={}|elen={}|sew={}|lmul={}|avl={}|vl={}",
        metrics.schema_version,
        metrics.preset.as_str(),
        metrics.arch.as_str(),
        metrics.cycles,
        metrics.instructions,
        metrics.ipc_milli,
        metrics.hwprobe_ima_ext_0,
        metrics.rvv_vlen_bits,
        metrics.rvv_elen_bits,
        metrics.rvv_sew_bits,
        metrics.rvv_lmul_code,
        metrics.rvv_avl,
        metrics.rvv_vl,
    );
    s.into_bytes()
}

/// Validates all six machine-model and oracle pillars and issues a signed-digest
/// [`MachineCertificate`].
pub fn issue_certificate(input: &MachineCertInput) -> Result<MachineCertificate, MachineCertError> {
    if input.epoch < 1 {
        return Err(MachineCertError::InvalidInput("epoch must be >= 1"));
    }
    if input.artifact_digest == [0u8; 32] {
        return Err(MachineCertError::InvalidInput(
            "artifact_digest must be non-zero",
        ));
    }

    // 1. Rattle / AnTT verdict + zero-C swap blueprint.
    verify_zero_c_swap_blueprint(&input.swap_blueprint)
        .map_err(|e| MachineCertError::DomainRejected(format!("swap blueprint rejected: {e}")))?;
    if input.rattle_verdict.module.is_empty()
        || input.rattle_verdict.target_triple.is_empty()
        || input.rattle_verdict.verified_decls == 0
    {
        return Err(MachineCertError::DomainRejected(
            "rattle verdict missing required fields".to_string(),
        ));
    }
    if input.rattle_verdict.artifact_digest != input.artifact_digest {
        return Err(MachineCertError::DomainRejected(
            "rattle verdict artifact_digest mismatch".to_string(),
        ));
    }
    let rattle_checks = u32::try_from(
        input
            .rattle_verdict
            .verified_decls
            .saturating_add(input.swap_blueprint.len() as u64),
    )
    .unwrap_or(u32::MAX);
    let rattle_payload = canonical_rattle_payload(&input.rattle_verdict, &input.swap_blueprint);
    let rattle_label = truncate_label(&input.rattle_verdict.module);

    // 2-5. Cross-ISA model traces (UEFI, x86_64, AArch64, RISC-V 64).
    let (uefi_checks, uefi_json) =
        validate_trace_for_domain(ModelDomain::Uefi, &input.uefi_trace, &input.artifact_digest)?;
    let (x86_checks, x86_json) = validate_trace_for_domain(
        ModelDomain::X86_64,
        &input.x86_trace,
        &input.artifact_digest,
    )?;
    let (a64_checks, a64_json) = validate_trace_for_domain(
        ModelDomain::AArch64,
        &input.aarch64_trace,
        &input.artifact_digest,
    )?;
    let (rv64_checks, rv64_json) = validate_trace_for_domain(
        ModelDomain::RiscV64,
        &input.riscv64_trace,
        &input.artifact_digest,
    )?;

    // 6. simpipe differential parity check.
    let m = &input.simpipe_metrics;
    if m.schema_version != SIMPIPE_SCHEMA_VERSION {
        return Err(MachineCertError::DomainRejected(
            "simpipe metrics schema_version mismatch".to_string(),
        ));
    }
    if m.cycles == 0 || m.instructions == 0 {
        return Err(MachineCertError::DomainRejected(
            "simpipe metrics cycles and instructions must be > 0".to_string(),
        ));
    }
    verify_full_parity(m)
        .map_err(|e| MachineCertError::DomainRejected(format!("simpipe parity failed: {e:?}")))?;
    let simpipe_payload = canonical_simpipe_payload(m);
    let simpipe_label = truncate_label(&format!("{}:{}", m.preset.as_str(), m.arch.as_str()));

    let entries = vec![
        DomainDigestEntry {
            domain: CertDomain::RattleAntt,
            schema_version: 1,
            check_count: rattle_checks,
            digest: compute_domain_digest(CertDomain::RattleAntt, &rattle_payload),
            label: rattle_label,
        },
        DomainDigestEntry {
            domain: CertDomain::Uefi,
            schema_version: input.uefi_trace.schema_version,
            check_count: uefi_checks,
            digest: compute_domain_digest(CertDomain::Uefi, uefi_json.as_bytes()),
            label: truncate_label(&input.uefi_trace.target_triple),
        },
        DomainDigestEntry {
            domain: CertDomain::X86_64,
            schema_version: input.x86_trace.schema_version,
            check_count: x86_checks,
            digest: compute_domain_digest(CertDomain::X86_64, x86_json.as_bytes()),
            label: truncate_label(&input.x86_trace.target_triple),
        },
        DomainDigestEntry {
            domain: CertDomain::AArch64,
            schema_version: input.aarch64_trace.schema_version,
            check_count: a64_checks,
            digest: compute_domain_digest(CertDomain::AArch64, a64_json.as_bytes()),
            label: truncate_label(&input.aarch64_trace.target_triple),
        },
        DomainDigestEntry {
            domain: CertDomain::RiscV64,
            schema_version: input.riscv64_trace.schema_version,
            check_count: rv64_checks,
            digest: compute_domain_digest(CertDomain::RiscV64, rv64_json.as_bytes()),
            label: truncate_label(&input.riscv64_trace.target_triple),
        },
        DomainDigestEntry {
            domain: CertDomain::SimpipeDiff,
            schema_version: m.schema_version,
            check_count: 2,
            digest: compute_domain_digest(CertDomain::SimpipeDiff, &simpipe_payload),
            label: simpipe_label,
        },
    ];

    let mut mask = 0u8;
    for entry in &entries {
        mask |= entry.domain.bit();
    }
    let root_digest = compute_root_digest(
        CERT_SCHEMA_VERSION,
        input.epoch,
        &input.artifact_digest,
        &entries,
    );

    let cert = MachineCertificate {
        schema_version: CERT_SCHEMA_VERSION,
        epoch: input.epoch,
        artifact_digest: input.artifact_digest,
        domain_mask: mask,
        entries,
        root_digest,
    };
    verify_certificate(&cert)?;
    Ok(cert)
}

fn truncate_label(s: &str) -> String {
    if s.len() <= MAX_LABEL_BYTES {
        return s.to_string();
    }
    let mut end = MAX_LABEL_BYTES;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

/// Verifies structural completeness, canonical domain ordering, non-zero
/// digests, and constant-time root digest equality for a [`MachineCertificate`].
pub fn verify_certificate(cert: &MachineCertificate) -> Result<(), MachineCertError> {
    if cert.schema_version != CERT_SCHEMA_VERSION {
        return Err(MachineCertError::VerificationFailed(
            "unsupported certificate schema_version",
        ));
    }
    if cert.epoch < 1 {
        return Err(MachineCertError::VerificationFailed("epoch must be >= 1"));
    }
    if cert.artifact_digest == [0u8; 32] {
        return Err(MachineCertError::VerificationFailed(
            "artifact_digest must be non-zero",
        ));
    }
    if cert.entries.len() != REQUIRED_DOMAINS_COUNT {
        return Err(MachineCertError::VerificationFailed(
            "certificate must contain exactly 6 domain entries",
        ));
    }
    if !is_complete_domain_mask(cert.domain_mask) {
        return Err(MachineCertError::VerificationFailed(
            "certificate domain_mask is incomplete or has unknown bits",
        ));
    }

    let mut seen_mask = 0u8;
    for (idx, entry) in cert.entries.iter().enumerate() {
        let expected_domain = CertDomain::ALL[idx];
        if entry.domain != expected_domain {
            return Err(MachineCertError::VerificationFailed(
                "domain entries must appear in canonical order",
            ));
        }
        seen_mask |= entry.domain.bit();
        if !is_valid_entry_bounds(
            entry.schema_version,
            entry.check_count,
            &entry.digest,
            entry.label.len(),
        ) {
            return Err(MachineCertError::VerificationFailed(
                "domain entry failed schema/count/digest/label bounds",
            ));
        }
    }
    if seen_mask != cert.domain_mask {
        return Err(MachineCertError::VerificationFailed(
            "domain_mask does not match entries",
        ));
    }

    let expected_root = compute_root_digest(
        cert.schema_version,
        cert.epoch,
        &cert.artifact_digest,
        &cert.entries,
    );
    if !ct_eq_32(&cert.root_digest, &expected_root) {
        return Err(MachineCertError::VerificationFailed("root_digest mismatch"));
    }
    Ok(())
}

impl MachineCertificate {
    /// Serializes this certificate to canonical deterministic JSON bounded by
    /// [`MAX_CERT_JSON_BYTES`].
    pub fn to_deterministic_json(&self) -> Result<String, MachineCertError> {
        let mut out = String::new();
        out.push_str("{\"schema_version\":");
        out.push_str(&self.schema_version.to_string());
        out.push_str(",\"epoch\":");
        out.push_str(&self.epoch.to_string());
        out.push_str(",\"domain_mask\":");
        out.push_str(&self.domain_mask.to_string());
        out.push_str(",\"artifact_digest\":\"");
        out.push_str(&hex_encode_32(&self.artifact_digest));
        out.push_str("\",\"root_digest\":\"");
        out.push_str(&hex_encode_32(&self.root_digest));
        out.push_str("\",\"domains\":[");
        for (idx, entry) in self.entries.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            out.push_str("{\"domain\":\"");
            out.push_str(&json_escape(entry.domain.as_str()));
            out.push_str("\",\"schema_version\":");
            out.push_str(&entry.schema_version.to_string());
            out.push_str(",\"check_count\":");
            out.push_str(&entry.check_count.to_string());
            out.push_str(",\"digest\":\"");
            out.push_str(&hex_encode_32(&entry.digest));
            out.push_str("\",\"label\":\"");
            out.push_str(&json_escape(&entry.label));
            out.push_str("\"}");
            if out.len() > MAX_CERT_JSON_BYTES {
                return Err(MachineCertError::LimitExceeded(
                    "certificate JSON exceeded MAX_CERT_JSON_BYTES",
                ));
            }
        }
        out.push_str("]}");
        if out.len() > MAX_CERT_JSON_BYTES {
            return Err(MachineCertError::LimitExceeded(
                "certificate JSON exceeded MAX_CERT_JSON_BYTES",
            ));
        }
        Ok(out)
    }
}

/// Builds a deterministic six-domain reference [`MachineCertInput`] exercising
/// all seven formal model and oracle crates.
pub fn build_reference_input() -> Result<MachineCertInput, MachineCertError> {
    let artifact_digest = sha256(b"elysian-machine-cert-reference-bundle-v1");

    // 1. Rattle / AnTT verdict + zero-C swap blueprint.
    let x86_spec = x86_64_elysia_target();
    let cache_config = CacheConfig {
        cache_dir: "/var/cache/elysian-antt".to_string(),
        max_cache_bytes: 1024 * 1024 * 1024,
        max_jobs: 4,
        offline_only: true,
    };
    let binding = VerdictBinding {
        target_triple: x86_spec.triple.clone(),
        cache_config,
        show_text: "module: Elysia.MachineCertRef\naxiom: propext\naxiom: Quot.sound\nverified: 12\nerrors: 0\n".to_string(),
        expected_module: "Elysia.MachineCertRef".to_string(),
        min_verified_decls: 10,
        artifact_digest,
        latch_epoch: 1,
    };
    let rattle_verdict = bind_antt_verdict(&x86_spec, &binding)
        .map_err(|e| MachineCertError::DomainRejected(format!("rattle verdict failed: {e}")))?;
    let swap_blueprint = default_antt_swap_blueprint();

    // 2. UEFI measured-boot handover trace.
    let mut boot = UefiBootState::new(SystemTableHeader::new_uefi_2_10())
        .map_err(|e| MachineCertError::DomainRejected(format!("uefi init failed: {e:?}")))?;
    boot.insert_region(MemoryDescriptor {
        phys_start: 0x10_0000,
        num_pages: 512,
        mem_type: EfiMemoryType::Conventional,
        attribute: 0,
    })
    .map_err(|e| MachineCertError::DomainRejected(format!("uefi memmap failed: {e:?}")))?;
    let map_key = boot
        .get_memory_map()
        .map_err(|e| MachineCertError::DomainRejected(format!("uefi map_key failed: {e:?}")))?;
    boot.exit_boot_services(map_key)
        .map_err(|e| MachineCertError::DomainRejected(format!("uefi ebs failed: {e:?}")))?;
    let mut pcr = Tpm2PcrBank::new();
    pcr.extend_pcr(7, sha256(b"philia093-measured-kernel"))
        .map_err(|e| MachineCertError::DomainRejected(format!("uefi pcr failed: {e:?}")))?;
    let uefi_contract = HandoverContract {
        arch: UefiArch::X86_64,
        map_key,
        acpi_rsdp: 0x8000_0000,
        dtb_addr: 0,
        kernel_heap_base: 0x2000_0000,
        kernel_heap_size: EFI_PAGE_SIZE * 64,
        framebuffer: None,
        require_measured_boot: true,
    };
    let mut uefi_trace = CrossIsaTrace::new(ModelDomain::Uefi, "x86_64-elysia-none")
        .map_err(|e| MachineCertError::DomainRejected(format!("uefi trace init failed: {e}")))?;
    uefi_trace.artifact_digest = artifact_digest;
    uefi_trace
        .record_event(probe_uefi_handover_event(0, &boot, &pcr, uefi_contract))
        .map_err(|e| MachineCertError::DomainRejected(format!("uefi trace event failed: {e}")))?;

    // 3. x86_64 canonical virtual address trace.
    let va_hi = 0xFFFF_8000_0000_0000u64;
    if !is_canonical_va(va_hi, false) {
        return Err(MachineCertError::DomainRejected(
            "reference x86_64 VA failed canonicality check".to_string(),
        ));
    }
    let mut x86_trace = CrossIsaTrace::new(ModelDomain::X86_64, "x86_64-elysia-none")
        .map_err(|e| MachineCertError::DomainRejected(format!("x86 trace init failed: {e}")))?;
    x86_trace.artifact_digest = artifact_digest;
    x86_trace
        .record_event(probe_x86_canonical_va(0, va_hi, false))
        .map_err(|e| MachineCertError::DomainRejected(format!("x86 trace event failed: {e}")))?;

    // 4. AArch64 Stage-1 translation trace.
    let a64_cfg = TranslationConfig {
        granule: Granule::G4K,
        t0sz: 16,
        t1sz: 16,
        pa_bits: 48,
        wxn: true,
        pan: true,
        asid: 1,
        vmid: 0,
        ttbr0_el1: 0x1000,
        ttbr1_el1: 0x2000,
        vttbr_el2: 0x3000,
    };
    let a64_pte = Stage1Pte {
        valid: true,
        af: true,
        writable: true,
        user: false,
        uxn: true,
        pxn: true,
        attr_idx: 0,
        output_addr: 0x4000_0000,
    };
    let mut aarch64_trace = CrossIsaTrace::new(ModelDomain::AArch64, "aarch64-elysia-none")
        .map_err(|e| MachineCertError::DomainRejected(format!("a64 trace init failed: {e}")))?;
    aarch64_trace.artifact_digest = artifact_digest;
    aarch64_trace
        .record_event(probe_aarch64_stage1(
            0,
            &a64_cfg,
            0x0000_0000_0000_1234,
            ExceptionLevel::El1,
            AArch64MemAccess::Write,
            &a64_pte,
        ))
        .map_err(|e| MachineCertError::DomainRejected(format!("a64 trace event failed: {e}")))?;

    // 5. RISC-V 64 Sv39 + PMP + RVV + hwprobe trace.
    let rv_spec = riscv64_elysia_target();
    let rv_ctx = TranslationContext {
        mode: SatpMode::Sv39,
        priv_mode: PrivilegeMode::Supervisor,
        sum: false,
        mxr: false,
        wxn_policy: true,
    };
    let ppn = 0x8020_0000u64 >> 12;
    let leaf_raw = (ppn << 10) | PTE_V | PTE_R | PTE_W | PTE_A | PTE_D;
    let pmp_entries = [PmpEntry {
        cfg: PmpCfg {
            r: true,
            w: true,
            x: false,
            mode: PmpAddrMode::Napot,
            locked: false,
        },
        pmpaddr: 0x1FFF_FFFF,
    }];
    let mut riscv64_trace = CrossIsaTrace::new(ModelDomain::RiscV64, &rv_spec.triple)
        .map_err(|e| MachineCertError::DomainRejected(format!("rv64 trace init failed: {e}")))?;
    riscv64_trace.artifact_digest = artifact_digest;
    riscv64_trace
        .record_event(probe_riscv64_sv39(
            0,
            rv_ctx,
            0x0000_0000_0040_0010,
            leaf_raw,
            Rv64PageSize::Size4K,
            Rv64MemAccess::Write,
        ))
        .map_err(|e| MachineCertError::DomainRejected(format!("rv64 sv39 failed: {e}")))?;
    riscv64_trace
        .record_event(probe_riscv64_pmp(
            1,
            &pmp_entries,
            0x0000_0000,
            8,
            Rv64MemAccess::Read,
            PrivilegeMode::Supervisor,
        ))
        .map_err(|e| MachineCertError::DomainRejected(format!("rv64 pmp failed: {e}")))?;
    riscv64_trace
        .record_event(probe_riscv64_rvv(2, 256, 64, 16, Sew::E64, Lmul::M1))
        .map_err(|e| MachineCertError::DomainRejected(format!("rv64 rvv failed: {e}")))?;
    riscv64_trace
        .record_event(probe_riscv64_hwprobe(
            3,
            HwprobeProfile::baseline_rv64gcv(),
            HWPROBE_KEY_IMA_EXT_0,
        ))
        .map_err(|e| MachineCertError::DomainRejected(format!("rv64 hwprobe failed: {e}")))?;

    // 6. simpipe differential parity metrics matching elysian-riscv64-model.
    let rvv_cfg = validate_vlen_elen(256, 64)
        .map_err(|e| MachineCertError::DomainRejected(format!("rvv cfg failed: {e:?}")))?;
    let vt = Vtype {
        vill: false,
        vma: false,
        vta: false,
        sew: Sew::E32,
        lmul: Lmul::M2,
    };
    let (expected_vl, _) = vsetvl(rvv_cfg, 20, encode_vtype(vt));
    let cycles = 1000u64;
    let instructions = 1500u64;
    let ipc_milli = compute_ipc_milli(instructions, cycles)
        .map_err(|e| MachineCertError::DomainRejected(format!("simpipe ipc failed: {e:?}")))?;
    let simpipe_metrics = SimpipeMetrics {
        schema_version: SIMPIPE_SCHEMA_VERSION,
        preset: SimpipePreset::EdgeDual,
        arch: WorkloadArch::Riscv64gcv,
        cycles,
        instructions,
        ipc_milli,
        l1d_misses: 120,
        l1i_misses: 40,
        branch_mispredicts: 15,
        coherence_invalidations: 8,
        hwprobe_ima_ext_0: expected_hwprobe_ima_ext_0(WorkloadArch::Riscv64gcv),
        rvv_vlen_bits: 256,
        rvv_elen_bits: 64,
        rvv_sew_bits: 32,
        rvv_lmul_code: 1,
        rvv_avl: 20,
        rvv_vl: expected_vl,
    };

    Ok(MachineCertInput {
        epoch: 1,
        artifact_digest,
        rattle_verdict,
        swap_blueprint,
        uefi_trace,
        x86_trace,
        aarch64_trace,
        riscv64_trace,
        simpipe_metrics,
    })
}

/// Re-export of JSON string escaping for CLI error formatting.
pub use elysian_antt_bridge::json_escape as escape_json_str;

/// Oracle hook that builds, issues, and verifies the canonical six-domain
/// machine certificate and returns `(domain_count, root_digest_hex)`.
pub fn verify_machine_cert_summary() -> Result<(usize, String), MachineCertError> {
    let input = build_reference_input()?;
    let cert = issue_certificate(&input)?;
    verify_certificate(&cert)?;
    Ok((cert.entries.len(), hex_encode_32(&cert.root_digest)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use elysian_rattle_target::{ModelCheckKind, TraceEvent};

    #[test]
    fn issue_verify_and_json_roundtrip_all_six_domains() {
        let input = build_reference_input().expect("reference input");
        let cert = issue_certificate(&input).expect("issue certificate");
        assert_eq!(cert.schema_version, CERT_SCHEMA_VERSION);
        assert_eq!(cert.domain_mask, ALL_DOMAINS_MASK);
        assert_eq!(cert.entries.len(), REQUIRED_DOMAINS_COUNT);
        verify_certificate(&cert).expect("verify certificate");

        let json = cert.to_deterministic_json().expect("json export");
        assert!(json.contains("\"schema_version\":1"));
        assert!(json.contains("\"domain_mask\":63"));
        for domain in CertDomain::ALL {
            assert!(
                json.contains(&format!("\"domain\":\"{}\"", domain.as_str())),
                "missing domain {}",
                domain.as_str()
            );
        }
        assert!(json.contains(&hex_encode_32(&cert.root_digest)));

        let cert2 = issue_certificate(&input).expect("re-issue");
        assert_eq!(cert, cert2);
        assert_eq!(json, cert2.to_deterministic_json().expect("json 2"));
    }

    #[test]
    fn verify_rejects_single_bit_mutations_and_structural_tampering() {
        let input = build_reference_input().expect("reference input");
        let base = issue_certificate(&input).expect("issue");

        let mut bad_root = base.clone();
        bad_root.root_digest[0] ^= 1;
        assert!(verify_certificate(&bad_root).is_err());

        let mut bad_art = base.clone();
        bad_art.artifact_digest[31] ^= 0x80;
        assert!(verify_certificate(&bad_art).is_err());

        let mut bad_epoch = base.clone();
        bad_epoch.epoch += 1;
        assert!(verify_certificate(&bad_epoch).is_err());

        let mut bad_entry_digest = base.clone();
        bad_entry_digest.entries[2].digest[4] ^= 1;
        assert!(verify_certificate(&bad_entry_digest).is_err());

        let mut bad_count = base.clone();
        bad_count.entries[4].check_count = 0;
        assert!(verify_certificate(&bad_count).is_err());

        let mut bad_label = base.clone();
        bad_label.entries[0].label.clear();
        assert!(verify_certificate(&bad_label).is_err());

        let mut missing = base.clone();
        missing.entries.pop();
        assert!(verify_certificate(&missing).is_err());

        let mut swapped = base.clone();
        swapped.entries.swap(1, 2);
        assert!(verify_certificate(&swapped).is_err());

        let mut bad_mask = base;
        bad_mask.domain_mask |= 1 << 7;
        assert!(verify_certificate(&bad_mask).is_err());
    }

    #[test]
    fn issue_rejects_bad_epoch_digest_trace_swap_and_simpipe() {
        let base = build_reference_input().expect("reference input");

        let mut zero_epoch = base.clone();
        zero_epoch.epoch = 0;
        assert!(issue_certificate(&zero_epoch).is_err());

        let mut mismatch_art = base.clone();
        mismatch_art.rattle_verdict.artifact_digest[0] ^= 1;
        assert!(issue_certificate(&mismatch_art).is_err());

        let mut trace_mismatch = base.clone();
        trace_mismatch.uefi_trace.artifact_digest[0] ^= 1;
        assert!(issue_certificate(&trace_mismatch).is_err());

        let mut failed_event = base.clone();
        failed_event.x86_trace.events[0].ok = false;
        assert!(issue_certificate(&failed_event).is_err());

        let mut spoofed_event = base.clone();
        spoofed_event.aarch64_trace.events[0] = TraceEvent {
            seq: 0,
            domain: ModelDomain::X86_64,
            kind: ModelCheckKind::CanonicalVa,
            input: 0,
            output: 1,
            ok: true,
            detail: "spoof".to_string(),
        };
        assert!(issue_certificate(&spoofed_event).is_err());

        let mut bad_swap = base.clone();
        bad_swap.swap_blueprint.clear();
        assert!(issue_certificate(&bad_swap).is_err());

        let mut bad_hwprobe = base.clone();
        bad_hwprobe.simpipe_metrics.hwprobe_ima_ext_0 ^= 1;
        assert!(issue_certificate(&bad_hwprobe).is_err());

        let mut bad_rvv = base;
        bad_rvv.simpipe_metrics.rvv_vl = bad_rvv.simpipe_metrics.rvv_vl.saturating_add(1);
        assert!(issue_certificate(&bad_rvv).is_err());
    }

    #[test]
    fn summary_hook_is_deterministic() {
        let (c1, d1) = verify_machine_cert_summary().expect("summary 1");
        let (c2, d2) = verify_machine_cert_summary().expect("summary 2");
        assert_eq!(c1, REQUIRED_DOMAINS_COUNT);
        assert_eq!(c1, c2);
        assert_eq!(d1.len(), 64);
        assert_eq!(d1, d2);
    }

    #[test]
    fn ct_eq_and_domain_mask_helpers() {
        let a = [0x5Au8; 32];
        let mut b = a;
        assert!(ct_eq_32(&a, &b));
        b[17] ^= 0x01;
        assert!(!ct_eq_32(&a, &b));
        assert!(is_complete_domain_mask(ALL_DOMAINS_MASK));
        for domain in CertDomain::ALL {
            assert!(!is_complete_domain_mask(ALL_DOMAINS_MASK & !domain.bit()));
        }
    }
}

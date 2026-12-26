// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Burst-sized idempotent crates.io publishing planner, full-stderr HTTP 429
//! `retry-after` parser, strictly in-memory `CARGO_REGISTRY_TOKEN` validator,
//! OIDC Trusted Publisher checklist builder, and lock-free burst ledger
//! (`DAB-1649`, `M35.3`).

use std::collections::BTreeSet;

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

/// Default burst size for crates.io publishing (matches rate-limit policy).
pub const DEFAULT_BURST_SIZE: usize = 5;

/// Hard maximum crates per burst.
pub const MAX_BURST_SIZE: usize = 5;

/// Default backoff delay in seconds when HTTP 429 omits an explicit integer.
pub const DEFAULT_RETRY_AFTER_SECS: u64 = 60;

/// Maximum clamped backoff delay in seconds.
pub const MAX_RETRY_AFTER_SECS: u64 = 3600;

/// Maximum stderr byte length scanned without truncation.
pub const MAX_STDERR_SCAN_BYTES: usize = 1_048_576;

/// Highest supported Elysia publish tier index (`0..=7`, 8 tiers total).
pub const MAX_TIER_INDEX: u8 = 7;

/// High-bit absorbing fault flag in [`AtomicBurstLedger`].
pub const LEDGER_FAULT_BIT: u64 = 0x8000_0000_0000_0000u64;

/// 21-bit counter mask per ledger slot (`published`, `skipped`, `rate_limited`).
pub const LEDGER_COUNT_MASK: u64 = 0x001F_FFFFu64;

/// Bit shift for `skipped` counter.
pub const LEDGER_SKIP_SHIFT: u32 = 21;

/// Bit shift for `published` counter.
pub const LEDGER_PUB_SHIFT: u32 = 42;

/// One of the 5 Elysian Realm stack repositories.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StackRepo {
    /// `tyler274/Elysia` (8-tier kernel & driver workspace).
    Elysia,
    /// `tyler274/elysian-realm`.
    ElysianRealm,
    /// `tyler274/PhiLia093`.
    PhiLia093,
    /// `tyler274/ElyLD`.
    ElyLd,
    /// `tyler274/ElyMalloc`.
    ElyMalloc,
}

impl StackRepo {
    /// Canonical `owner/repo` slug for crates.io Trusted Publisher binding.
    #[must_use]
    pub const fn repo_slug(self) -> &'static str {
        match self {
            Self::Elysia => "tyler274/Elysia",
            Self::ElysianRealm => "tyler274/elysian-realm",
            Self::PhiLia093 => "tyler274/PhiLia093",
            Self::ElyLd => "tyler274/ElyLD",
            Self::ElyMalloc => "tyler274/ElyMalloc",
        }
    }

    /// Canonical GitHub Actions release workflow filename.
    #[must_use]
    pub const fn workflow_file(self) -> &'static str {
        match self {
            Self::Elysia => "release.yml",
            Self::ElysianRealm => "release.yml",
            Self::PhiLia093 => "release.yml",
            Self::ElyLd => "release.yml",
            Self::ElyMalloc => "release.yml",
        }
    }
}

/// Fail-closed errors for burst planning, token hygiene, and ledger state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BurstError {
    /// Requested burst size was `0` or exceeded [`MAX_BURST_SIZE`].
    InvalidBurstSize,
    /// Crate name or version string was empty or contained invalid characters.
    InvalidCrateIdentity,
    /// Duplicate crate name appeared in the same burst plan.
    DuplicateCrate,
    /// Tier index exceeded [`MAX_TIER_INDEX`] (`7`).
    InvalidTier,
    /// `CARGO_REGISTRY_TOKEN` was empty, contained whitespace/control bytes, or exceeded bounds.
    TokenMissingOrInvalid,
    /// Ledger is in an absorbing fault state or a counter saturated.
    LedgerFaulted,
}

/// One scheduled crate publish step inside a bounded burst.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BurstPlanItem {
    /// Package name on crates.io.
    pub name: String,
    /// Exact SemVer version string.
    pub version: String,
    /// Owning stack repository.
    pub repo: StackRepo,
    /// Publish tier (`0..=7`).
    pub tier: u8,
    /// Zero-based burst batch number.
    pub burst_index: usize,
    /// Zero-based slot inside the burst (`0..burst_size`).
    pub position_in_burst: usize,
}

/// Deterministic OIDC Trusted Publisher registration entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcPublisherEntry {
    /// Package name on crates.io.
    pub crate_name: String,
    /// Owning GitHub repository slug.
    pub repository: &'static str,
    /// Workflow file name authorized to mint OIDC tokens.
    pub workflow: &'static str,
    /// Publish tier (`0..=7`).
    pub tier: u8,
    /// Whether this entry belongs to the Tier 0 bootstrap wave.
    pub tier_zero_bootstrap: bool,
}

/// Snapshot of [`AtomicBurstLedger`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BurstLedgerSnapshot {
    /// Absorbing fault state.
    pub faulted: bool,
    /// Count of newly published crates.
    pub published: u32,
    /// Count of idempotently skipped crates already on crates.io.
    pub skipped: u32,
    /// Count of HTTP 429 rate-limit retries observed.
    pub retries_429: u32,
}

/// Returns `true` when `burst_size` is in `1..=MAX_BURST_SIZE`.
#[inline]
#[must_use]
pub const fn is_valid_burst_size(burst_size: usize) -> bool {
    burst_size >= 1 && burst_size <= MAX_BURST_SIZE
}

/// Clamp an observed `retry-after` duration into `1..=MAX_RETRY_AFTER_SECS`.
#[inline]
#[must_use]
pub const fn clamp_retry_after_secs(raw: u64) -> u64 {
    if raw == 0 {
        DEFAULT_RETRY_AFTER_SECS
    } else if raw > MAX_RETRY_AFTER_SECS {
        MAX_RETRY_AFTER_SECS
    } else {
        raw
    }
}

fn is_valid_ident(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+'))
}

/// Validate a `CARGO_REGISTRY_TOKEN` strictly in memory (never returns token bytes).
pub fn validate_in_memory_token(token: &str) -> Result<(), BurstError> {
    if token.len() < 8 || token.len() > 256 {
        return Err(BurstError::TokenMissingOrInvalid);
    }
    if !token.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
        return Err(BurstError::TokenMissingOrInvalid);
    }
    Ok(())
}

/// Check whether `version` is already published on crates.io (idempotent skip).
#[must_use]
pub fn should_skip_already_published(version: &str, published_versions: &[&str]) -> bool {
    published_versions.contains(&version)
}

/// Group unique crates deterministically by `(tier, repo, name)` into bounded bursts.
pub fn plan_bursts(
    items: &[(&str, &str, StackRepo, u8)],
    burst_size: usize,
) -> Result<Vec<BurstPlanItem>, BurstError> {
    if !is_valid_burst_size(burst_size) {
        return Err(BurstError::InvalidBurstSize);
    }
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let mut ordered: Vec<(&str, &str, StackRepo, u8)> = Vec::with_capacity(items.len());
    for &(name, version, repo, tier) in items {
        if !is_valid_ident(name) || !is_valid_ident(version) {
            return Err(BurstError::InvalidCrateIdentity);
        }
        if tier > MAX_TIER_INDEX {
            return Err(BurstError::InvalidTier);
        }
        if !seen.insert(name) {
            return Err(BurstError::DuplicateCrate);
        }
        ordered.push((name, version, repo, tier));
    }
    ordered.sort_by_key(|&(name, _, repo, tier)| (tier, repo, name));

    let mut plan: Vec<BurstPlanItem> = Vec::with_capacity(ordered.len());
    for (idx, (name, version, repo, tier)) in ordered.into_iter().enumerate() {
        plan.push(BurstPlanItem {
            name: name.to_string(),
            version: version.to_string(),
            repo,
            tier,
            burst_index: idx / burst_size,
            position_in_burst: idx % burst_size,
        });
    }
    Ok(plan)
}

/// Build the deterministic OIDC Trusted Publisher registration checklist.
#[must_use]
pub fn build_oidc_publisher_checklist(plan: &[BurstPlanItem]) -> Vec<OidcPublisherEntry> {
    plan.iter()
        .map(|item| OidcPublisherEntry {
            crate_name: item.name.clone(),
            repository: item.repo.repo_slug(),
            workflow: item.repo.workflow_file(),
            tier: item.tier,
            tier_zero_bootstrap: item.tier == 0,
        })
        .collect()
}

fn parse_leading_u64(s: &str) -> Option<u64> {
    let trimmed = s.trim_start_matches(|c: char| c.is_ascii_whitespace() || c == ':' || c == '=');
    let end = trimmed
        .bytes()
        .position(|b| !b.is_ascii_digit())
        .unwrap_or(trimmed.len());
    if end == 0 {
        return None;
    }
    trimmed[..end].parse::<u64>().ok()
}

/// Scan the full stderr output (up to [`MAX_STDERR_SCAN_BYTES`], never truncating
/// earlier lines) for HTTP 429 rate-limiting and optional `retry-after` seconds.
#[must_use]
pub fn parse_http_429_retry_after(full_stderr: &str) -> Option<u64> {
    let scan = if full_stderr.len() > MAX_STDERR_SCAN_BYTES {
        &full_stderr[..MAX_STDERR_SCAN_BYTES]
    } else {
        full_stderr
    };
    let lower = scan.to_ascii_lowercase();
    let is_429 = lower.contains("429")
        || lower.contains("too many requests")
        || lower.contains("rate limit");
    if !is_429 {
        return None;
    }
    for marker in ["retry-after", "retry in"] {
        if let Some(pos) = lower.find(marker)
            && let Some(secs) = parse_leading_u64(&lower[pos + marker.len()..])
        {
            return Some(clamp_retry_after_secs(secs));
        }
    }
    Some(DEFAULT_RETRY_AFTER_SECS)
}

/// Pack `(faulted, published, skipped, retries_429)` into one 64-bit word.
#[inline]
#[must_use]
pub const fn pack_burst_ledger(
    faulted: bool,
    published: u32,
    skipped: u32,
    retries_429: u32,
) -> u64 {
    let mut w = ((published as u64 & LEDGER_COUNT_MASK) << LEDGER_PUB_SHIFT)
        | ((skipped as u64 & LEDGER_COUNT_MASK) << LEDGER_SKIP_SHIFT)
        | (retries_429 as u64 & LEDGER_COUNT_MASK);
    if faulted {
        w |= LEDGER_FAULT_BIT;
    }
    w
}

/// Unpack a 64-bit ledger word into `(faulted, published, skipped, retries_429)`.
#[inline]
#[must_use]
pub const fn unpack_burst_ledger(word: u64) -> (bool, u32, u32, u32) {
    (
        (word & LEDGER_FAULT_BIT) != 0,
        ((word >> LEDGER_PUB_SHIFT) & LEDGER_COUNT_MASK) as u32,
        ((word >> LEDGER_SKIP_SHIFT) & LEDGER_COUNT_MASK) as u32,
        (word & LEDGER_COUNT_MASK) as u32,
    )
}

/// Single-word lock-free burst publishing ledger with absorbing fault bit.
#[derive(Debug)]
pub struct AtomicBurstLedger {
    word: AtomicU64,
}

impl AtomicBurstLedger {
    /// Construct a fresh ledger at zero counts.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Construct a fresh ledger (Loom build).
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Read a consistent snapshot of the ledger.
    #[inline]
    #[must_use]
    pub fn snapshot(&self) -> BurstLedgerSnapshot {
        let (faulted, published, skipped, retries_429) =
            unpack_burst_ledger(self.word.load(Ordering::Acquire));
        BurstLedgerSnapshot {
            faulted,
            published,
            skipped,
            retries_429,
        }
    }

    fn bump_slot(&self, slot: u8) -> Result<(), BurstError> {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (faulted, mut p, mut s, mut r) = unpack_burst_ledger(cur);
            if faulted {
                return Err(BurstError::LedgerFaulted);
            }
            let max_c = LEDGER_COUNT_MASK as u32;
            match slot {
                0 => {
                    if p >= max_c {
                        return Err(BurstError::LedgerFaulted);
                    }
                    p += 1;
                }
                1 => {
                    if s >= max_c {
                        return Err(BurstError::LedgerFaulted);
                    }
                    s += 1;
                }
                _ => {
                    if r >= max_c {
                        return Err(BurstError::LedgerFaulted);
                    }
                    r += 1;
                }
            }
            let next = pack_burst_ledger(false, p, s, r);
            match self
                .word
                .compare_exchange(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(()),
                Err(obs) => cur = obs,
            }
        }
    }

    /// Record one newly published crate.
    pub fn record_published(&self) -> Result<(), BurstError> {
        self.bump_slot(0)
    }

    /// Record one idempotently skipped crate.
    pub fn record_skipped(&self) -> Result<(), BurstError> {
        self.bump_slot(1)
    }

    /// Record one HTTP 429 retry event.
    pub fn record_retry_429(&self) -> Result<(), BurstError> {
        self.bump_slot(2)
    }

    /// Trip the absorbing fault bit while preserving counters.
    pub fn trip_fault(&self) {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (_, p, s, r) = unpack_burst_ledger(cur);
            let next = pack_burst_ledger(true, p, s, r);
            match self
                .word
                .compare_exchange(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return,
                Err(obs) => cur = obs,
            }
        }
    }
}

impl Default for AtomicBurstLedger {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(kani)]
mod burst_kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_burst_size_bounds() {
        let sz: usize = kani::any();
        assert_eq!(is_valid_burst_size(sz), sz >= 1 && sz <= MAX_BURST_SIZE);
    }

    #[kani::proof]
    fn kani_retry_after_clamp_bounds() {
        let raw: u64 = kani::any();
        let clamped = clamp_retry_after_secs(raw);
        assert!(clamped >= 1 && clamped <= MAX_RETRY_AFTER_SECS);
    }

    #[kani::proof]
    fn kani_burst_ledger_pack_unpack_disjoint() {
        assert_eq!(
            LEDGER_FAULT_BIT & (LEDGER_COUNT_MASK << LEDGER_PUB_SHIFT),
            0
        );
        assert_eq!(
            LEDGER_FAULT_BIT & (LEDGER_COUNT_MASK << LEDGER_SKIP_SHIFT),
            0
        );
        assert_eq!(LEDGER_FAULT_BIT & LEDGER_COUNT_MASK, 0);

        let f: bool = kani::any();
        let p: u32 = kani::any();
        let s: u32 = kani::any();
        let r: u32 = kani::any();
        let w = pack_burst_ledger(f, p, s, r);
        let (f2, p2, s2, r2) = unpack_burst_ledger(w);
        assert_eq!(f2, f);
        assert_eq!(p2, p & (LEDGER_COUNT_MASK as u32));
        assert_eq!(s2, s & (LEDGER_COUNT_MASK as u32));
        assert_eq!(r2, r & (LEDGER_COUNT_MASK as u32));
    }

    #[kani::proof]
    #[kani::unwind(2)]
    fn kani_burst_ledger_fault_absorbing() {
        let ledger = AtomicBurstLedger::new();
        ledger.trip_fault();
        assert!(ledger.snapshot().faulted);
        assert_eq!(ledger.record_published(), Err(BurstError::LedgerFaulted));
        assert_eq!(ledger.record_skipped(), Err(BurstError::LedgerFaulted));
        assert_eq!(ledger.record_retry_429(), Err(BurstError::LedgerFaulted));
    }
}

#[cfg(all(test, loom))]
mod burst_loom_tests {
    use loom::sync::Arc;
    use loom::thread;

    use super::*;

    #[test]
    fn loom_burst_ledger_concurrent_counts() {
        loom::model(|| {
            let ledger = Arc::new(AtomicBurstLedger::new());
            let l1 = Arc::clone(&ledger);
            let l2 = Arc::clone(&ledger);
            let t1 = thread::spawn(move || l1.record_published().unwrap());
            let t2 = thread::spawn(move || l2.record_skipped().unwrap());
            t1.join().unwrap();
            t2.join().unwrap();
            let s = ledger.snapshot();
            assert!(!s.faulted);
            assert_eq!(s.published, 1);
            assert_eq!(s.skipped, 1);
            assert_eq!(s.retries_429, 0);
        });
    }

    #[test]
    fn loom_burst_ledger_fault_absorbing() {
        loom::model(|| {
            let ledger = Arc::new(AtomicBurstLedger::new());
            let l1 = Arc::clone(&ledger);
            let l2 = Arc::clone(&ledger);
            let t1 = thread::spawn(move || l1.trip_fault());
            let t2 = thread::spawn(move || {
                let _ = l2.record_retry_429();
            });
            t1.join().unwrap();
            t2.join().unwrap();
            assert!(ledger.snapshot().faulted);
            assert!(ledger.record_published().is_err());
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn burst_planning_and_oidc_checklist() {
        let items = [
            ("c-core", "0.1.0", StackRepo::Elysia, 0),
            ("b-abi", "0.1.0", StackRepo::Elysia, 0),
            ("a-util", "0.1.0", StackRepo::Elysia, 0),
            ("d-fs", "0.1.0", StackRepo::Elysia, 1),
            ("e-net", "0.1.0", StackRepo::Elysia, 1),
            ("f-boot", "0.1.0", StackRepo::PhiLia093, 0),
        ];
        let plan = plan_bursts(&items, 5).unwrap();
        assert_eq!(plan.len(), 6);
        assert_eq!(plan[0].burst_index, 0);
        assert_eq!(plan[5].burst_index, 1);
        assert_eq!(plan[5].position_in_burst, 0);

        let oidc = build_oidc_publisher_checklist(&plan);
        assert_eq!(oidc.len(), 6);
        assert_eq!(oidc.iter().filter(|e| e.tier_zero_bootstrap).count(), 4);
        assert_eq!(plan_bursts(&items, 0), Err(BurstError::InvalidBurstSize));
        assert_eq!(plan_bursts(&items, 6), Err(BurstError::InvalidBurstSize));
    }

    #[test]
    fn full_stderr_429_and_token_hygiene() {
        let padding = "x".repeat(4096);
        let stderr = format!("{padding}\nerror: 429 Too Many Requests\nretry-after: 120\n");
        assert_eq!(parse_http_429_retry_after(&stderr), Some(120));
        assert_eq!(parse_http_429_retry_after("HTTP 429 rate limit"), Some(60));
        assert_eq!(parse_http_429_retry_after("ok compiled"), None);
        assert!(should_skip_already_published("0.1.1", &["0.1.0", "0.1.1"]));
        assert!(!should_skip_already_published("0.1.2", &["0.1.0", "0.1.1"]));

        assert!(validate_in_memory_token("synthetic-token-value").is_ok());
        assert_eq!(
            validate_in_memory_token("bad\ntoken"),
            Err(BurstError::TokenMissingOrInvalid)
        );
        assert_eq!(
            validate_in_memory_token("short"),
            Err(BurstError::TokenMissingOrInvalid)
        );
    }
}

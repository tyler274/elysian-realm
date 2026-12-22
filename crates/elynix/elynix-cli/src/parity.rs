//! Bit-for-bit NixOS closure manifest parity oracle, `.narinfo` signature/cache
//! integrity verifier, and live LSP/cache probe gate (`DAB-746`, `DAB-764`).

use std::collections::{BTreeMap, BTreeSet};

use elynix_narinfo::{NarInfo, NarInfoError, TrustedKey, parse_narinfo};

/// Constant-time 32-byte SHA-256 digest equality check.
#[must_use]
pub const fn hashes_equal_const(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    let mut i = 0usize;
    while i < 32 {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    diff == 0
}

/// Exact cycle detector on a 3-node directed adjacency matrix (`self`, 2-cycle, 3-cycle).
#[must_use]
pub const fn has_cycle_3(adj: &[[bool; 3]; 3]) -> bool {
    let mut i = 0usize;
    while i < 3 {
        if adj[i][i] {
            return true;
        }
        let mut j = 0usize;
        while j < 3 {
            if adj[i][j] && adj[j][i] {
                return true;
            }
            let mut k = 0usize;
            while k < 3 {
                if adj[i][j] && adj[j][k] && adj[k][i] {
                    return true;
                }
                k += 1;
            }
            j += 1;
        }
        i += 1;
    }
    false
}

/// Single store-path entry inside a [`ClosureManifest`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClosureEntry {
    /// Canonical full store path (e.g. `/nix/store/<hash>-<name>`).
    pub store_path: String,
    /// Uncompressed NAR SHA-256 digest.
    pub nar_hash: [u8; 32],
    /// Uncompressed NAR byte size.
    pub nar_size: u64,
    /// Store paths referenced by this entry.
    pub references: Vec<String>,
}

/// Complete closure manifest comparing `elynix` output with a reference graph.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClosureManifest {
    /// Root store path of the closure.
    pub root: String,
    /// All store paths belonging to the closure.
    pub entries: Vec<ClosureEntry>,
}

/// Errors returned by closure parity, `.narinfo`, and cache/LSP probe checks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParityError {
    /// Manifest contained zero entries.
    EmptyManifest,
    /// Manifest root was not present in `entries`.
    MissingRoot(String),
    /// Manifest root differed between expected and actual closures.
    RootMismatch {
        /// Expected root store path.
        expected: String,
        /// Actual root store path.
        actual: String,
    },
    /// Duplicate store path appeared inside one manifest.
    DuplicateEntry(String),
    /// An entry referenced a store path absent from the manifest.
    MissingReference {
        /// Entry containing the dangling reference.
        from: String,
        /// Missing target store path.
        missing: String,
    },
    /// Reference graph contained a disallowed cycle.
    CycleDetected(String),
    /// Manifest entry counts differed.
    EntryCountMismatch {
        /// Expected entry count.
        expected: usize,
        /// Actual entry count.
        actual: usize,
    },
    /// Expected store path missing from actual manifest.
    MissingEntry(String),
    /// Actual store path absent from expected manifest.
    ExtraEntry(String),
    /// NAR SHA-256 digest mismatch for `store_path`.
    NarHashMismatch(String),
    /// NAR byte size mismatch for `store_path`.
    NarSizeMismatch {
        /// Store path whose size differed.
        store_path: String,
        /// Expected byte size.
        expected: u64,
        /// Actual byte size.
        actual: u64,
    },
    /// Reference sets differed for `store_path`.
    ReferenceMismatch(String),
    /// Underlying `.narinfo` parse error.
    NarInfoParse(NarInfoError),
    /// `.narinfo` signature was absent or untrusted.
    UntrustedSignature(String),
    /// Live cache or LSP readiness probe failed.
    CacheProbeFailed(&'static str),
}

/// Summary of a passing bit-for-bit closure parity comparison.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParityReport {
    /// Number of verified store-path entries.
    pub checked_entries: usize,
    /// Sum of uncompressed NAR sizes across the verified closure.
    pub total_nar_bytes: u64,
    /// Always `true` when returned via `Ok`.
    pub all_bit_exact: bool,
}

impl ClosureManifest {
    /// Validates structural closure integrity (non-empty, root present, unique
    /// entries, no dangling references, and optional cycle check).
    pub fn validate(&self, allow_self_ref: bool) -> Result<(), ParityError> {
        if self.entries.is_empty() {
            return Err(ParityError::EmptyManifest);
        }
        let mut by_path: BTreeMap<&str, &ClosureEntry> = BTreeMap::new();
        for entry in &self.entries {
            if by_path.insert(entry.store_path.as_str(), entry).is_some() {
                return Err(ParityError::DuplicateEntry(entry.store_path.clone()));
            }
        }
        if !by_path.contains_key(self.root.as_str()) {
            return Err(ParityError::MissingRoot(self.root.clone()));
        }
        for entry in &self.entries {
            for r in &entry.references {
                if !by_path.contains_key(r.as_str()) {
                    return Err(ParityError::MissingReference {
                        from: entry.store_path.clone(),
                        missing: r.clone(),
                    });
                }
            }
        }

        // 3-color DFS cycle detection: 0 = unvisited, 1 = visiting, 2 = done.
        let mut color: BTreeMap<&str, u8> = BTreeMap::new();
        for entry in &self.entries {
            if color.get(entry.store_path.as_str()).copied().unwrap_or(0) == 0 {
                dfs_check_cycles(
                    entry.store_path.as_str(),
                    &by_path,
                    &mut color,
                    allow_self_ref,
                )?;
            }
        }
        Ok(())
    }
}

fn dfs_check_cycles<'a>(
    node: &'a str,
    by_path: &BTreeMap<&'a str, &'a ClosureEntry>,
    color: &mut BTreeMap<&'a str, u8>,
    allow_self_ref: bool,
) -> Result<(), ParityError> {
    color.insert(node, 1);
    if let Some(entry) = by_path.get(node) {
        for next in &entry.references {
            let next_str = next.as_str();
            if allow_self_ref && next_str == node {
                continue;
            }
            match color.get(next_str).copied().unwrap_or(0) {
                1 => return Err(ParityError::CycleDetected(next.clone())),
                0 => dfs_check_cycles(next_str, by_path, color, allow_self_ref)?,
                _ => {}
            }
        }
    }
    color.insert(node, 2);
    Ok(())
}

/// Verifies bit-for-bit parity between an expected reference closure and an
/// actual `elynix` closure manifest. Fails closed on any graph, digest, size,
/// or reference discrepancy.
pub fn verify_closure_parity(
    expected: &ClosureManifest,
    actual: &ClosureManifest,
) -> Result<ParityReport, ParityError> {
    expected.validate(true)?;
    actual.validate(true)?;
    if expected.root != actual.root {
        return Err(ParityError::RootMismatch {
            expected: expected.root.clone(),
            actual: actual.root.clone(),
        });
    }
    if expected.entries.len() != actual.entries.len() {
        return Err(ParityError::EntryCountMismatch {
            expected: expected.entries.len(),
            actual: actual.entries.len(),
        });
    }

    let exp_map: BTreeMap<&str, &ClosureEntry> = expected
        .entries
        .iter()
        .map(|e| (e.store_path.as_str(), e))
        .collect();
    let act_map: BTreeMap<&str, &ClosureEntry> = actual
        .entries
        .iter()
        .map(|e| (e.store_path.as_str(), e))
        .collect();

    let mut total_bytes = 0u64;
    for (path, exp) in &exp_map {
        let Some(act) = act_map.get(path) else {
            return Err(ParityError::MissingEntry((*path).to_string()));
        };
        if !hashes_equal_const(&exp.nar_hash, &act.nar_hash) {
            return Err(ParityError::NarHashMismatch((*path).to_string()));
        }
        if exp.nar_size != act.nar_size {
            return Err(ParityError::NarSizeMismatch {
                store_path: (*path).to_string(),
                expected: exp.nar_size,
                actual: act.nar_size,
            });
        }
        let exp_refs: BTreeSet<&str> = exp.references.iter().map(String::as_str).collect();
        let act_refs: BTreeSet<&str> = act.references.iter().map(String::as_str).collect();
        if exp_refs != act_refs {
            return Err(ParityError::ReferenceMismatch((*path).to_string()));
        }
        total_bytes = total_bytes.saturating_add(exp.nar_size);
    }
    for path in act_map.keys() {
        if !exp_map.contains_key(path) {
            return Err(ParityError::ExtraEntry((*path).to_string()));
        }
    }

    Ok(ParityReport {
        checked_entries: exp_map.len(),
        total_nar_bytes: total_bytes,
        all_bit_exact: true,
    })
}

/// Parses and verifies a `.narinfo` cache record against trusted Ed25519 keys,
/// expected uncompressed NAR SHA-256 digest, and expected NAR byte size.
pub fn verify_narinfo_cache_entry(
    narinfo_text: &str,
    trusted_keys: &[TrustedKey],
    expected_hash: &[u8; 32],
    expected_size: u64,
) -> Result<NarInfo, ParityError> {
    let info = parse_narinfo(narinfo_text).map_err(ParityError::NarInfoParse)?;
    info.verify_signature(trusted_keys)
        .map_err(|_| ParityError::UntrustedSignature(info.store_path.to_full_path()))?;
    if !hashes_equal_const(&info.nar_hash, expected_hash) {
        return Err(ParityError::NarHashMismatch(info.store_path.to_full_path()));
    }
    if info.nar_size != expected_size {
        return Err(ParityError::NarSizeMismatch {
            store_path: info.store_path.to_full_path(),
            expected: expected_size,
            actual: info.nar_size,
        });
    }
    Ok(info)
}

/// Aggregated result of a live cache and LSP readiness probe.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CacheProbeResult {
    /// Whether the binary cache endpoint responded cleanly.
    pub endpoint_ok: bool,
    /// Whether the Nix/ElyNix LSP server responded cleanly.
    pub lsp_alive: bool,
    /// Whether at least one `.narinfo` signature and digest verified.
    pub narinfo_verified: bool,
    /// Whether the closure parity oracle passed bit-for-bit.
    pub closure_parity_ok: bool,
}

/// Fail-closed gate requiring every live cache/LSP/parity probe to succeed.
pub const fn evaluate_cache_probe(probe: &CacheProbeResult) -> Result<(), ParityError> {
    if !probe.endpoint_ok {
        return Err(ParityError::CacheProbeFailed("cache endpoint unavailable"));
    }
    if !probe.lsp_alive {
        return Err(ParityError::CacheProbeFailed("lsp server unavailable"));
    }
    if !probe.narinfo_verified {
        return Err(ParityError::CacheProbeFailed("narinfo verification failed"));
    }
    if !probe.closure_parity_ok {
        return Err(ParityError::CacheProbeFailed("closure parity mismatch"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_manifest() -> ClosureManifest {
        ClosureManifest {
            root: String::from("/nix/store/aaaa-sys"),
            entries: vec![
                ClosureEntry {
                    store_path: String::from("/nix/store/aaaa-sys"),
                    nar_hash: [0x11; 32],
                    nar_size: 4096,
                    references: vec![String::from("/nix/store/bbbb-libc")],
                },
                ClosureEntry {
                    store_path: String::from("/nix/store/bbbb-libc"),
                    nar_hash: [0x22; 32],
                    nar_size: 8192,
                    references: vec![String::from("/nix/store/bbbb-libc")],
                },
            ],
        }
    }

    #[test]
    fn closure_parity_accepts_exact_match_and_rejects_drift() {
        let exp = sample_manifest();
        let rep = verify_closure_parity(&exp, &exp).unwrap();
        assert_eq!(rep.checked_entries, 2);
        assert_eq!(rep.total_nar_bytes, 12_288);
        assert!(rep.all_bit_exact);

        // Hash mismatch fails closed.
        let mut bad_hash = exp.clone();
        bad_hash.entries[0].nar_hash[31] ^= 1;
        assert!(matches!(
            verify_closure_parity(&exp, &bad_hash),
            Err(ParityError::NarHashMismatch(_))
        ));

        // Dangling reference fails closed.
        let mut dangling = exp.clone();
        dangling.entries[0]
            .references
            .push(String::from("/nix/store/cccc-missing"));
        assert!(matches!(
            verify_closure_parity(&exp, &dangling),
            Err(ParityError::MissingReference { .. })
        ));

        // Multi-node cycle fails closed.
        let mut cycle = exp.clone();
        cycle.entries[1]
            .references
            .push(String::from("/nix/store/aaaa-sys"));
        assert!(matches!(
            cycle.validate(true),
            Err(ParityError::CycleDetected(_))
        ));

        // Untrusted narinfo signature rejected before returning record.
        let raw_ni = "\
StorePath: /nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-hello\n\
URL: nar/hello.nar.zst\n\
Compression: zstd\n\
NarHash: sha256:0000000000000000000000000000000000000000000000000000\n\
NarSize: 128\n";
        assert!(matches!(
            verify_narinfo_cache_entry(raw_ni, &[], &[0; 32], 128),
            Err(ParityError::UntrustedSignature(_))
        ));

        // Cache/LSP probe requires all 4 booleans.
        assert_eq!(
            evaluate_cache_probe(&CacheProbeResult {
                endpoint_ok: true,
                lsp_alive: true,
                narinfo_verified: true,
                closure_parity_ok: true,
            }),
            Ok(())
        );
        assert!(
            evaluate_cache_probe(&CacheProbeResult {
                endpoint_ok: true,
                lsp_alive: false,
                narinfo_verified: true,
                closure_parity_ok: true,
            })
            .is_err()
        );
    }
}

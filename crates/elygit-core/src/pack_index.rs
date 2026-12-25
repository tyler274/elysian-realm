// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Packfile delta-chain acyclicity / bounded-depth validator and Git Index
//! (v2/v3/v4) header, sorted-path, and conflict-stage (`0..=3`) validator.

use crate::GitError;
use crate::fsck::{EntryMode, validate_repo_path};
use crate::object::ObjectId;
use alloc::vec;
use core::cmp::Ordering;

/// Maximum permitted packfile delta-chain depth.
pub const MAX_DELTA_DEPTH: usize = 64;
/// Maximum permitted expanded delta object size (1 GiB).
pub const MAX_DELTA_EXPANDED_BYTES: u64 = 1024 * 1024 * 1024;
/// Git index magic header bytes (`"DIRC"`).
pub const INDEX_MAGIC: [u8; 4] = *b"DIRC";
/// Minimum Git index header size (`magic[4] + version[4] + entry_count[4]`).
pub const INDEX_HEADER_SIZE: usize = 12;
/// Maximum valid Git index conflict stage (`0..=3`).
pub const MAX_INDEX_STAGE: u8 = 3;

/// Packfile entry metadata used to verify delta-chain acyclicity and depth bounds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PackEntryKind {
    /// Undeltified base object with exact decoded byte length.
    Full {
        /// Decoded byte length.
        size: u64,
    },
    /// Delta object referencing `base_index` inside the same packfile entry table.
    Delta {
        /// Index of the base entry (`< entries.len()`).
        base_index: usize,
        /// Compressed/encoded delta instruction length.
        delta_size: u64,
        /// Resulting reconstructed object byte length.
        result_size: u64,
    },
}

/// Validates that every packfile delta chain terminates at a `Full` base object
/// within `max_depth` hops, contains zero cycles, references only in-bounds
/// bases, and never exceeds `max_expanded` bytes.
///
/// Uses iterative 3-color traversal (`0 = unvisited`, `1 = active`, `2 = done`)
/// so adversarial deep chains can never overflow the Rust call stack.
pub fn validate_pack_delta_chains(
    entries: &[PackEntryKind],
    max_depth: usize,
    max_expanded: u64,
) -> Result<(), GitError> {
    let mut color = vec![0u8; entries.len()];
    let mut depth = vec![0usize; entries.len()];
    let mut stack = vec![0usize; entries.len()];
    validate_pack_delta_chains_with_scratch(
        entries,
        max_depth,
        max_expanded,
        &mut color,
        &mut depth,
        &mut stack,
    )
}

/// Zero-allocation variant of [`validate_pack_delta_chains`] using caller-supplied
/// scratch slices of length `>= entries.len()`.
pub fn validate_pack_delta_chains_with_scratch(
    entries: &[PackEntryKind],
    max_depth: usize,
    max_expanded: u64,
    color: &mut [u8],
    depth: &mut [usize],
    stack: &mut [usize],
) -> Result<(), GitError> {
    if color.len() < entries.len() || depth.len() < entries.len() || stack.len() < entries.len() {
        return Err(GitError::DeltaDepthExceeded);
    }
    for slot in &mut color[..entries.len()] {
        *slot = 0;
    }
    for slot in &mut depth[..entries.len()] {
        *slot = 0;
    }

    for start in 0..entries.len() {
        if color[start] == 2 {
            continue;
        }
        let mut cur = start;
        let mut sp = 0usize;
        loop {
            match entries[cur] {
                PackEntryKind::Full { size } => {
                    if size > max_expanded {
                        return Err(GitError::DeltaSizeExceeded);
                    }
                    color[cur] = 2;
                    depth[cur] = 0;
                    break;
                }
                PackEntryKind::Delta {
                    base_index,
                    delta_size: _,
                    result_size,
                } => {
                    if result_size > max_expanded {
                        return Err(GitError::DeltaSizeExceeded);
                    }
                    if base_index >= entries.len() {
                        return Err(GitError::MissingDeltaBase);
                    }
                    if color[cur] == 1 {
                        return Err(GitError::DeltaCycle);
                    }
                    color[cur] = 1;
                    if sp >= stack.len() {
                        return Err(GitError::DeltaCycle);
                    }
                    stack[sp] = cur;
                    sp += 1;
                    if sp > max_depth {
                        return Err(GitError::DeltaDepthExceeded);
                    }
                    if color[base_index] == 2 {
                        break;
                    }
                    if color[base_index] == 1 {
                        return Err(GitError::DeltaCycle);
                    }
                    cur = base_index;
                }
            }
        }
        let mut base_depth = match entries[cur] {
            PackEntryKind::Delta { base_index, .. } if color[base_index] == 2 => depth[base_index],
            _ => depth[cur],
        };
        while sp > 0 {
            sp -= 1;
            let idx = stack[sp];
            let next_depth = base_depth
                .checked_add(1)
                .ok_or(GitError::DeltaDepthExceeded)?;
            if next_depth > max_depth {
                return Err(GitError::DeltaDepthExceeded);
            }
            depth[idx] = next_depth;
            color[idx] = 2;
            base_depth = next_depth;
        }
    }
    Ok(())
}

/// Decoded Git index header (`DIRC`, version `2..=4`, entry count).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IndexHeader {
    /// Index format version (`2`, `3`, or `4`).
    pub version: u32,
    /// Number of index entries following the header.
    pub entry_count: u32,
}

/// Parses and validates a 12-byte big-endian Git index header (`v2`, `v3`, or `v4`).
pub const fn parse_index_header(bytes: &[u8]) -> Result<IndexHeader, GitError> {
    if bytes.len() < INDEX_HEADER_SIZE {
        return Err(GitError::InvalidIndexHeader);
    }
    if bytes[0] != b'D' || bytes[1] != b'I' || bytes[2] != b'R' || bytes[3] != b'C' {
        return Err(GitError::InvalidIndexHeader);
    }
    let version = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    if version < 2 || version > 4 {
        return Err(GitError::InvalidIndexHeader);
    }
    let entry_count = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    Ok(IndexHeader {
        version,
        entry_count,
    })
}

/// Validated Git index entry (`stage` in `0..=3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IndexEntry<'a> {
    /// Repository-relative path bytes.
    pub path: &'a [u8],
    /// Conflict stage (`0` = normal, `1` = base, `2` = ours, `3` = theirs).
    pub stage: u8,
    /// Entry mode.
    pub mode: EntryMode,
    /// Referenced object ID.
    pub oid: ObjectId,
}

/// Validates Git index entries for safe paths, `stage <= 3`, strict ascending
/// `(path, stage)` order, and mutual exclusivity between stage `0` and
/// conflict stages `1..=3` for the same path.
pub fn validate_index_entries(entries: &[IndexEntry<'_>]) -> Result<(), GitError> {
    for (idx, entry) in entries.iter().enumerate() {
        validate_repo_path(entry.path)?;
        if entry.stage > MAX_INDEX_STAGE {
            return Err(GitError::InvalidIndexStage);
        }
        if idx > 0 {
            let prev = &entries[idx - 1];
            match prev.path.cmp(entry.path) {
                Ordering::Less => {}
                Ordering::Greater => return Err(GitError::UnsortedOrDuplicateIndex),
                Ordering::Equal => {
                    if prev.stage == 0 || entry.stage == 0 {
                        return Err(GitError::ConflictingIndexStages);
                    }
                    if prev.stage >= entry.stage {
                        return Err(GitError::UnsortedOrDuplicateIndex);
                    }
                }
            }
        }
    }
    Ok(())
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_parse_index_header_versions_exact() {
        let bytes: [u8; INDEX_HEADER_SIZE] = kani::any();
        match parse_index_header(&bytes) {
            Ok(hdr) => {
                assert_eq!(&bytes[0..4], b"DIRC");
                assert!((2..=4).contains(&hdr.version));
            }
            Err(err) => {
                assert_eq!(err, GitError::InvalidIndexHeader);
                let ver = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
                assert!(&bytes[0..4] != b"DIRC" || !(2..=4).contains(&ver));
            }
        }
    }

    #[kani::proof]
    #[kani::unwind(5)]
    fn kani_delta_cycle_two_node_always_rejected() {
        let s1: u64 = kani::any();
        let s2: u64 = kani::any();
        let entries = [
            PackEntryKind::Delta {
                base_index: 1,
                delta_size: 8,
                result_size: s1,
            },
            PackEntryKind::Delta {
                base_index: 0,
                delta_size: 8,
                result_size: s2,
            },
        ];
        let mut color = [0u8; 2];
        let mut depth = [0usize; 2];
        let mut stack = [0usize; 2];
        let res = validate_pack_delta_chains_with_scratch(
            &entries,
            MAX_DELTA_DEPTH,
            MAX_DELTA_EXPANDED_BYTES,
            &mut color,
            &mut depth,
            &mut stack,
        );
        assert!(res.is_err());
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use crate::object::HashAlgo;

    #[test]
    fn pack_delta_validator_rejects_cycles_oob_depth_and_size() {
        let ok = [
            PackEntryKind::Full { size: 100 },
            PackEntryKind::Delta {
                base_index: 0,
                delta_size: 10,
                result_size: 110,
            },
            PackEntryKind::Delta {
                base_index: 1,
                delta_size: 10,
                result_size: 120,
            },
        ];
        assert_eq!(validate_pack_delta_chains(&ok, 2, 1024), Ok(()));
        assert_eq!(
            validate_pack_delta_chains(&ok, 1, 1024),
            Err(GitError::DeltaDepthExceeded)
        );
        assert_eq!(
            validate_pack_delta_chains(&ok, 2, 115),
            Err(GitError::DeltaSizeExceeded)
        );

        let cycle = [
            PackEntryKind::Delta {
                base_index: 1,
                delta_size: 4,
                result_size: 16,
            },
            PackEntryKind::Delta {
                base_index: 0,
                delta_size: 4,
                result_size: 16,
            },
        ];
        assert_eq!(
            validate_pack_delta_chains(&cycle, 8, 1024),
            Err(GitError::DeltaCycle)
        );

        let missing = [PackEntryKind::Delta {
            base_index: 99,
            delta_size: 4,
            result_size: 16,
        }];
        assert_eq!(
            validate_pack_delta_chains(&missing, 8, 1024),
            Err(GitError::MissingDeltaBase)
        );
    }

    #[test]
    fn index_header_and_conflict_stage_validation() {
        let mut hdr = [0u8; 12];
        hdr[0..4].copy_from_slice(&INDEX_MAGIC);
        hdr[4..8].copy_from_slice(&3u32.to_be_bytes());
        hdr[8..12].copy_from_slice(&2u32.to_be_bytes());
        assert_eq!(
            parse_index_header(&hdr),
            Ok(IndexHeader {
                version: 3,
                entry_count: 2
            })
        );
        hdr[4..8].copy_from_slice(&5u32.to_be_bytes());
        assert_eq!(parse_index_header(&hdr), Err(GitError::InvalidIndexHeader));

        let oid = ObjectId::zero(HashAlgo::Sha1);
        let good = [
            IndexEntry {
                path: b"a.rs",
                stage: 0,
                mode: EntryMode::Blob,
                oid,
            },
            IndexEntry {
                path: b"b.rs",
                stage: 1,
                mode: EntryMode::Blob,
                oid,
            },
            IndexEntry {
                path: b"b.rs",
                stage: 2,
                mode: EntryMode::Blob,
                oid,
            },
            IndexEntry {
                path: b"b.rs",
                stage: 3,
                mode: EntryMode::Blob,
                oid,
            },
        ];
        assert_eq!(validate_index_entries(&good), Ok(()));

        // Mixing stage 0 with conflict stage 1 rejected.
        let mixed = [
            IndexEntry {
                path: b"b.rs",
                stage: 0,
                mode: EntryMode::Blob,
                oid,
            },
            IndexEntry {
                path: b"b.rs",
                stage: 1,
                mode: EntryMode::Blob,
                oid,
            },
        ];
        assert_eq!(
            validate_index_entries(&mixed),
            Err(GitError::ConflictingIndexStages)
        );

        // Stage 4 rejected.
        let bad_stage = [IndexEntry {
            path: b"b.rs",
            stage: 4,
            mode: EntryMode::Blob,
            oid,
        }];
        assert_eq!(
            validate_index_entries(&bad_stage),
            Err(GitError::InvalidIndexStage)
        );

        // Unsorted paths rejected.
        let unsorted = [good[1], good[0]];
        assert_eq!(
            validate_index_entries(&unsorted),
            Err(GitError::UnsortedOrDuplicateIndex)
        );
    }
}

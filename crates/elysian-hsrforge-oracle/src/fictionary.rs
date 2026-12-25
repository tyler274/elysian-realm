//! Iterative cycle-free fictionary cross-reference DAG and citation validator.
//!
//! Uses an explicit stack (zero recursion) to detect self-loops, 2-cycles, and
//! arbitrary N-cycles across both `parent_id` and `see_also_ids` edges, checks
//! dangling references and duplicate edges, and verifies citation locators and
//! SHA-256 digests.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::catalog::{is_valid_sha256_hex, is_valid_slug, is_valid_title};

/// Maximum permitted node count in a fictionary cross-reference DAG.
pub const MAX_DAG_NODES: usize = 4_096;
/// Maximum permitted directed edge count in a fictionary cross-reference DAG.
pub const MAX_DAG_EDGES: usize = 16_384;

/// Single fictionary entry node in the cross-reference DAG.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FictionaryEntry {
    /// Positive entry identifier.
    pub id: u32,
    /// Unique normalized slug.
    pub slug: String,
    /// Display title.
    pub title: String,
    /// Optional parent entry ID (`edge: parent -> child`).
    pub parent_id: Option<u32>,
    /// Directed cross-reference target IDs (`edge: self -> target`).
    pub see_also_ids: Vec<u32>,
}

/// Citation record anchoring a fictionary entry to an offline media asset.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CitationRecord {
    /// Positive citation identifier.
    pub id: u32,
    /// Foreign key into [`FictionaryEntry::id`].
    pub entry_id: u32,
    /// Foreign key into `media_assets.id`.
    pub source_asset_id: u32,
    /// Display-only locator (page/section/timestamp or `https://` reference).
    pub locator: String,
    /// Lowercase 64-character SHA-256 hex digest of the cited excerpt.
    pub excerpt_sha256_hex: String,
    /// Whether the citation has passed independent verification.
    pub verified: bool,
}

/// Validated summary of a fictionary DAG and its citations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FictionarySummary {
    /// Node count verified.
    pub node_count: usize,
    /// Directed edge count verified.
    pub edge_count: usize,
    /// Verified citation count.
    pub citation_count: usize,
    /// Deterministic topological order of entry IDs.
    pub topo_order: Vec<u32>,
}

/// Fail-closed fictionary DAG and citation validation error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FictionaryError {
    /// Graph exceeded [`MAX_DAG_NODES`] or [`MAX_DAG_EDGES`].
    GraphTooLarge,
    /// Entry or citation ID was zero.
    ZeroIdentifier,
    /// Duplicate entry ID or citation ID.
    DuplicateIdentifier,
    /// Invalid or duplicate slug.
    InvalidSlug,
    /// Empty or control-character-bearing title.
    InvalidTitle,
    /// Directed edge formed a self-loop (`src == dst`).
    SelfLoop,
    /// Directed edge pointed to a non-existent node.
    DanglingReference,
    /// Duplicate directed edge detected.
    DuplicateEdge,
    /// Cycle detected by iterative 3-color DFS / Kahn topological sort.
    CycleDetected,
    /// Citation referenced a missing entry or missing media asset.
    DanglingCitation,
    /// Citation locator was empty, contained control bytes, traversal, or an unsafe scheme.
    InvalidCitationLocator,
    /// Citation digest was malformed.
    InvalidCitationDigest,
    /// Strict validation encountered an unverified citation.
    UnverifiedCitation,
}

/// Pure scalar predicate verifying directed-edge preconditions for Verus and Kani.
#[must_use]
pub const fn dag_edge_valid_raw(
    src_id: u32,
    dst_id: u32,
    src_exists: bool,
    dst_exists: bool,
    edge_count: u32,
    max_edges: u32,
) -> bool {
    src_id != 0
        && dst_id != 0
        && src_id != dst_id
        && src_exists
        && dst_exists
        && edge_count < max_edges
}

/// Returns `true` if `locator` is safe, non-empty, free of control characters,
/// backslashes, traversal segments, and dangerous URI schemes (`javascript:`,
/// `data:`, `file:`, `vbscript:`).
#[must_use]
pub fn is_valid_citation_locator(locator: &str) -> bool {
    let trimmed = locator.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f || b == b'\\') {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    for bad_prefix in ["javascript:", "data:", "file:", "vbscript:"] {
        if lower.starts_with(bad_prefix) {
            return false;
        }
    }
    if lower.starts_with("http://") {
        return false;
    }
    if !lower.starts_with("https://") {
        for seg in trimmed.split('/') {
            if seg == ".." || seg == ".zfs" {
                return false;
            }
        }
    }
    true
}

/// Validates that `entries` form an acyclic cross-reference DAG and that every
/// citation in `citations` references valid entries and `asset_ids`.
pub fn validate_fictionary_dag(
    entries: &[FictionaryEntry],
    citations: &[CitationRecord],
    asset_ids: &BTreeSet<u32>,
    require_verified_citations: bool,
) -> Result<FictionarySummary, FictionaryError> {
    if entries.len() > MAX_DAG_NODES {
        return Err(FictionaryError::GraphTooLarge);
    }

    let mut id_to_idx: BTreeMap<u32, usize> = BTreeMap::new();
    let mut slugs: BTreeSet<&str> = BTreeSet::new();
    for (idx, entry) in entries.iter().enumerate() {
        if entry.id == 0 {
            return Err(FictionaryError::ZeroIdentifier);
        }
        if id_to_idx.insert(entry.id, idx).is_some() {
            return Err(FictionaryError::DuplicateIdentifier);
        }
        if !is_valid_slug(&entry.slug) || !slugs.insert(entry.slug.as_str()) {
            return Err(FictionaryError::InvalidSlug);
        }
        if !is_valid_title(&entry.title) {
            return Err(FictionaryError::InvalidTitle);
        }
    }

    let node_count = entries.len();
    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); node_count];
    let mut seen_edges: BTreeSet<(u32, u32)> = BTreeSet::new();
    let mut edge_count: usize = 0;

    let mut push_edge = |src_id: u32, dst_id: u32| -> Result<(), FictionaryError> {
        if src_id == 0 || dst_id == 0 {
            return Err(FictionaryError::ZeroIdentifier);
        }
        if src_id == dst_id {
            return Err(FictionaryError::SelfLoop);
        }
        let Some(&src_idx) = id_to_idx.get(&src_id) else {
            return Err(FictionaryError::DanglingReference);
        };
        let Some(&dst_idx) = id_to_idx.get(&dst_id) else {
            return Err(FictionaryError::DanglingReference);
        };
        if edge_count >= MAX_DAG_EDGES {
            return Err(FictionaryError::GraphTooLarge);
        }
        if !seen_edges.insert((src_id, dst_id)) {
            return Err(FictionaryError::DuplicateEdge);
        }
        debug_assert!(dag_edge_valid_raw(
            src_id,
            dst_id,
            true,
            true,
            edge_count as u32,
            MAX_DAG_EDGES as u32,
        ));
        adj[src_idx].push(dst_idx);
        edge_count += 1;
        Ok(())
    };

    for entry in entries {
        if let Some(parent_id) = entry.parent_id {
            push_edge(parent_id, entry.id)?;
        }
        for &target_id in &entry.see_also_ids {
            push_edge(entry.id, target_id)?;
        }
    }

    // Iterative three-color DFS: 0 = unvisited, 1 = active on stack, 2 = finished.
    let mut color = vec![0u8; node_count];
    let mut postorder = Vec::with_capacity(node_count);
    for start in 0..node_count {
        if color[start] != 0 {
            continue;
        }
        let mut stack: Vec<(usize, usize)> = vec![(start, 0)];
        color[start] = 1;
        while let Some((node, next_edge)) = stack.last_mut() {
            let cur = *node;
            if *next_edge < adj[cur].len() {
                let target = adj[cur][*next_edge];
                *next_edge += 1;
                match color[target] {
                    0 => {
                        color[target] = 1;
                        stack.push((target, 0));
                    }
                    1 => return Err(FictionaryError::CycleDetected),
                    _ => {}
                }
            } else {
                color[cur] = 2;
                postorder.push(entries[cur].id);
                stack.pop();
            }
        }
    }
    postorder.reverse();

    let mut citation_ids = BTreeSet::new();
    for citation in citations {
        if citation.id == 0 {
            return Err(FictionaryError::ZeroIdentifier);
        }
        if !citation_ids.insert(citation.id) {
            return Err(FictionaryError::DuplicateIdentifier);
        }
        if !id_to_idx.contains_key(&citation.entry_id)
            || !asset_ids.contains(&citation.source_asset_id)
        {
            return Err(FictionaryError::DanglingCitation);
        }
        if !is_valid_citation_locator(&citation.locator) {
            return Err(FictionaryError::InvalidCitationLocator);
        }
        if !is_valid_sha256_hex(&citation.excerpt_sha256_hex) {
            return Err(FictionaryError::InvalidCitationDigest);
        }
        if require_verified_citations && !citation.verified {
            return Err(FictionaryError::UnverifiedCitation);
        }
    }

    Ok(FictionarySummary {
        node_count,
        edge_count,
        citation_count: citations.len(),
        topo_order: postorder,
    })
}

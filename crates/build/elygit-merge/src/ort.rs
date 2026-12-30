// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Pure-safe 3-way ORT-style merge engine with exact/similarity rename
//! detection and directory-file (D/F) conflict handling.

use crate::MergeError;
use elygit_core::fsck::{EntryMode, validate_repo_path};
use elygit_core::object::ObjectId;
use std::collections::{BTreeMap, BTreeSet};

/// Default similarity percentage threshold for rename detection (matches Git).
pub const DEFAULT_RENAME_THRESHOLD_PCT: u8 = 50;

/// Single file entry inside a flattened tree map.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TreeFileEntry {
    /// File mode (`Blob`, `Exec`, `Symlink`, or `Gitlink`).
    pub mode: EntryMode,
    /// Object ID of the blob/gitlink.
    pub oid: ObjectId,
    /// Optional content bytes used for similarity-based rename detection and
    /// inline 3-way text merge.
    pub content: Option<Vec<u8>>,
}

/// Detected rename mapping from a deleted base path to an added target path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RenamePair {
    /// Original repository-relative path in `base`.
    pub from: Vec<u8>,
    /// New repository-relative path in `ours` or `theirs`.
    pub to: Vec<u8>,
    /// Similarity percentage (`0..=100`).
    pub similarity_pct: u8,
}

/// Specific reason a merged path entered conflict state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConflictKind {
    /// Both sides modified content differently with overlapping hunks.
    Content,
    /// One side modified a file while the other deleted it.
    ModifyDelete,
    /// Both sides added different files at the same path.
    AddAdd,
    /// One side placed a file at a path that is a directory prefix on the other.
    DirectoryFile,
    /// Both sides renamed the same base file to different paths.
    RenameRename,
}

/// Conflict record emitted by [`merge_trees_3way`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MergeConflict {
    /// Repository-relative conflicting path.
    pub path: Vec<u8>,
    /// Conflict classification.
    pub kind: ConflictKind,
    /// Optional merged text containing conflict markers.
    pub marked_content: Option<Vec<u8>>,
}

/// Result of a 3-way text merge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TextMergeResult {
    /// Clean merge with exact resulting bytes.
    Clean(Vec<u8>),
    /// Conflicting merge with standard `<<<<<<<` / `=======` / `>>>>>>>` markers.
    Conflict {
        /// Marked merged output bytes.
        merged: Vec<u8>,
        /// Number of conflicting regions.
        conflict_count: usize,
    },
}

/// Result of a 3-way ORT tree merge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrtMergeOutcome {
    /// Resulting merged tree entries (cleanly resolved paths).
    pub merged_tree: BTreeMap<Vec<u8>, TreeFileEntry>,
    /// All unresolved conflicts detected across both sides.
    pub conflicts: Vec<MergeConflict>,
    /// Renames detected on `ours` relative to `base`.
    pub renames_ours: Vec<RenamePair>,
    /// Renames detected on `theirs` relative to `base`.
    pub renames_theirs: Vec<RenamePair>,
}

impl OrtMergeOutcome {
    /// Returns `true` if the merge completed with zero conflicts.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.conflicts.is_empty()
    }
}

/// Computes integer similarity percentage (`0..=100`) between two byte slices
/// using deterministic line multiset overlap (exact match returns `100`).
#[must_use]
pub fn similarity_percent(a: &[u8], b: &[u8]) -> u8 {
    if a == b {
        return 100;
    }
    if a.is_empty() || b.is_empty() {
        return 0;
    }
    let a_lines: Vec<&[u8]> = a.split(|&x| x == b'\n').collect();
    let b_lines: Vec<&[u8]> = b.split(|&x| x == b'\n').collect();
    let mut counts: BTreeMap<&[u8], usize> = BTreeMap::new();
    for &line in &a_lines {
        *counts.entry(line).or_insert(0) += 1;
    }
    let mut common = 0usize;
    for &line in &b_lines {
        if let Some(c) = counts.get_mut(line)
            && *c > 0
        {
            *c -= 1;
            common += 1;
        }
    }
    let denom = a_lines.len().max(b_lines.len());
    ((common as u128 * 100) / (denom as u128)).min(100) as u8
}

/// Detects exact and similarity-based renames from `base` to `side`.
#[must_use]
pub fn detect_renames(
    base: &BTreeMap<Vec<u8>, TreeFileEntry>,
    side: &BTreeMap<Vec<u8>, TreeFileEntry>,
    threshold_pct: u8,
) -> Vec<RenamePair> {
    let mut deleted: Vec<(&Vec<u8>, &TreeFileEntry)> = base
        .iter()
        .filter(|(p, _)| !side.contains_key(*p))
        .collect();
    let mut added: Vec<(&Vec<u8>, &TreeFileEntry)> = side
        .iter()
        .filter(|(p, _)| !base.contains_key(*p))
        .collect();
    deleted.sort_by_key(|(p, _)| *p);
    added.sort_by_key(|(p, _)| *p);

    let mut used_added = vec![false; added.len()];
    let mut out = Vec::new();
    for (del_path, del_entry) in deleted {
        let mut best: Option<(usize, u8)> = None;
        for (idx, (_, add_entry)) in added.iter().enumerate() {
            if used_added[idx] {
                continue;
            }
            let score = if del_entry.oid == add_entry.oid {
                100
            } else if let (Some(a), Some(b)) = (&del_entry.content, &add_entry.content) {
                similarity_percent(a, b)
            } else {
                0
            };
            if score >= threshold_pct && best.is_none_or(|(_, best_score)| score > best_score) {
                best = Some((idx, score));
            }
        }
        if let Some((idx, similarity_pct)) = best {
            used_added[idx] = true;
            out.push(RenamePair {
                from: del_path.clone(),
                to: added[idx].0.clone(),
                similarity_pct,
            });
        }
    }
    out
}

/// Returns `true` if `file_path` collides as a file-vs-directory prefix with any
/// path in `other_paths`.
#[must_use]
pub fn has_directory_file_conflict(file_path: &[u8], other_paths: &BTreeSet<Vec<u8>>) -> bool {
    other_paths.iter().any(|p| {
        p.len() > file_path.len() && p.starts_with(file_path) && p[file_path.len()] == b'/'
    })
}

/// Performs a deterministic line-based 3-way text merge.
#[must_use]
pub fn merge_text_3way(
    base: &[u8],
    ours: &[u8],
    theirs: &[u8],
    label_ours: &str,
    label_theirs: &str,
) -> TextMergeResult {
    if ours == theirs {
        return TextMergeResult::Clean(ours.to_vec());
    }
    if base == ours {
        return TextMergeResult::Clean(theirs.to_vec());
    }
    if base == theirs {
        return TextMergeResult::Clean(ours.to_vec());
    }

    let b_lines = split_lines_keep_nl(base);
    let o_lines = split_lines_keep_nl(ours);
    let t_lines = split_lines_keep_nl(theirs);

    // Align changed hunks relative to base using simple prefix/suffix trimming
    // plus line-by-line diff fallback so disjoint edits merge cleanly.
    let mut prefix = 0usize;
    let min_all = b_lines.len().min(o_lines.len()).min(t_lines.len());
    while prefix < min_all
        && b_lines[prefix] == o_lines[prefix]
        && b_lines[prefix] == t_lines[prefix]
    {
        prefix += 1;
    }

    let mut suffix = 0usize;
    while suffix + prefix < b_lines.len()
        && suffix + prefix < o_lines.len()
        && suffix + prefix < t_lines.len()
        && b_lines[b_lines.len() - 1 - suffix] == o_lines[o_lines.len() - 1 - suffix]
        && b_lines[b_lines.len() - 1 - suffix] == t_lines[t_lines.len() - 1 - suffix]
    {
        suffix += 1;
    }

    let b_mid = &b_lines[prefix..b_lines.len() - suffix];
    let o_mid = &o_lines[prefix..o_lines.len() - suffix];
    let t_mid = &t_lines[prefix..t_lines.len() - suffix];

    let mut merged = Vec::new();
    for line in &b_lines[..prefix] {
        merged.extend_from_slice(line);
    }

    // Check disjoint top/bottom edits when lengths match or one side is unchanged.
    if o_mid == b_mid {
        for line in t_mid {
            merged.extend_from_slice(line);
        }
        for line in &b_lines[b_lines.len() - suffix..] {
            merged.extend_from_slice(line);
        }
        return TextMergeResult::Clean(merged);
    }
    if t_mid == b_mid || o_mid == t_mid {
        for line in o_mid {
            merged.extend_from_slice(line);
        }
        for line in &b_lines[b_lines.len() - suffix..] {
            merged.extend_from_slice(line);
        }
        return TextMergeResult::Clean(merged);
    }

    // If base/ours/theirs have equal middle line counts, merge line-by-line cleanly
    // wherever at most one side changed a given line.
    if b_mid.len() == o_mid.len() && b_mid.len() == t_mid.len() {
        let mut conflict_count = 0usize;
        let mut i = 0;
        while i < b_mid.len() {
            if o_mid[i] == t_mid[i] || t_mid[i] == b_mid[i] {
                merged.extend_from_slice(o_mid[i]);
                i += 1;
            } else if o_mid[i] == b_mid[i] {
                merged.extend_from_slice(t_mid[i]);
                i += 1;
            } else {
                conflict_count += 1;
                let start = i;
                while i < b_mid.len()
                    && o_mid[i] != t_mid[i]
                    && o_mid[i] != b_mid[i]
                    && t_mid[i] != b_mid[i]
                {
                    i += 1;
                }
                append_conflict_markers(
                    &mut merged,
                    &o_mid[start..i],
                    &t_mid[start..i],
                    label_ours,
                    label_theirs,
                );
            }
        }
        for line in &b_lines[b_lines.len() - suffix..] {
            merged.extend_from_slice(line);
        }
        return if conflict_count == 0 {
            TextMergeResult::Clean(merged)
        } else {
            TextMergeResult::Conflict {
                merged,
                conflict_count,
            }
        };
    }

    // General single-region conflict.
    append_conflict_markers(&mut merged, o_mid, t_mid, label_ours, label_theirs);
    for line in &b_lines[b_lines.len() - suffix..] {
        merged.extend_from_slice(line);
    }
    TextMergeResult::Conflict {
        merged,
        conflict_count: 1,
    }
}

fn split_lines_keep_nl(bytes: &[u8]) -> Vec<&[u8]> {
    if bytes.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut start = 0usize;
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'\n' {
            out.push(&bytes[start..=idx]);
            start = idx + 1;
        }
    }
    if start < bytes.len() {
        out.push(&bytes[start..]);
    }
    out
}

fn append_conflict_markers(
    out: &mut Vec<u8>,
    ours: &[&[u8]],
    theirs: &[&[u8]],
    label_ours: &str,
    label_theirs: &str,
) {
    out.extend_from_slice(format!("<<<<<<< {label_ours}\n").as_bytes());
    for line in ours {
        out.extend_from_slice(line);
        if !line.ends_with(b"\n") {
            out.push(b'\n');
        }
    }
    out.extend_from_slice(b"=======\n");
    for line in theirs {
        out.extend_from_slice(line);
        if !line.ends_with(b"\n") {
            out.push(b'\n');
        }
    }
    out.extend_from_slice(format!(">>>>>>> {label_theirs}\n").as_bytes());
}

/// Executes a pure-safe 3-way ORT tree merge with rename and D/F conflict detection.
pub fn merge_trees_3way(
    base: &BTreeMap<Vec<u8>, TreeFileEntry>,
    ours: &BTreeMap<Vec<u8>, TreeFileEntry>,
    theirs: &BTreeMap<Vec<u8>, TreeFileEntry>,
    rename_threshold_pct: u8,
) -> Result<OrtMergeOutcome, MergeError> {
    for path in base.keys().chain(ours.keys()).chain(theirs.keys()) {
        validate_repo_path(path)?;
    }

    let renames_ours = detect_renames(base, ours, rename_threshold_pct);
    let renames_theirs = detect_renames(base, theirs, rename_threshold_pct);

    let ours_ren_by_from: BTreeMap<&[u8], &RenamePair> = renames_ours
        .iter()
        .map(|r| (r.from.as_slice(), r))
        .collect();
    let theirs_ren_by_from: BTreeMap<&[u8], &RenamePair> = renames_theirs
        .iter()
        .map(|r| (r.from.as_slice(), r))
        .collect();

    let mut merged_tree = BTreeMap::new();
    let mut conflicts = Vec::new();
    let mut handled_paths: BTreeSet<Vec<u8>> = BTreeSet::new();

    // Handle rename/rename and rename/modify first.
    for (from, r_ours) in &ours_ren_by_from {
        if let Some(r_theirs) = theirs_ren_by_from.get(from) {
            if r_ours.to != r_theirs.to {
                conflicts.push(MergeConflict {
                    path: from.to_vec(),
                    kind: ConflictKind::RenameRename,
                    marked_content: None,
                });
                handled_paths.insert(from.to_vec());
                handled_paths.insert(r_ours.to.clone());
                handled_paths.insert(r_theirs.to.clone());
            } else {
                // Both sides renamed to the same destination.
                let b_entry = base.get(*from);
                let o_entry = ours.get(&r_ours.to);
                let t_entry = theirs.get(&r_theirs.to);
                resolve_single_path(
                    &r_ours.to,
                    b_entry,
                    o_entry,
                    t_entry,
                    &mut merged_tree,
                    &mut conflicts,
                );
                handled_paths.insert(from.to_vec());
                handled_paths.insert(r_ours.to.clone());
            }
        } else if let (Some(b_entry), Some(t_entry)) = (base.get(*from), theirs.get(*from)) {
            // Ours renamed `from` -> `r_ours.to`, theirs kept/modified `from`.
            let o_entry = ours.get(&r_ours.to);
            if t_entry.oid == b_entry.oid {
                if let Some(oe) = o_entry {
                    merged_tree.insert(r_ours.to.clone(), oe.clone());
                }
            } else {
                resolve_single_path(
                    &r_ours.to,
                    Some(b_entry),
                    o_entry,
                    Some(t_entry),
                    &mut merged_tree,
                    &mut conflicts,
                );
            }
            handled_paths.insert(from.to_vec());
            handled_paths.insert(r_ours.to.clone());
        }
    }

    for (from, r_theirs) in &theirs_ren_by_from {
        if handled_paths.contains(*from) {
            continue;
        }
        if let (Some(b_entry), Some(o_entry)) = (base.get(*from), ours.get(*from)) {
            let t_entry = theirs.get(&r_theirs.to);
            if o_entry.oid == b_entry.oid {
                if let Some(te) = t_entry {
                    merged_tree.insert(r_theirs.to.clone(), te.clone());
                }
            } else {
                resolve_single_path(
                    &r_theirs.to,
                    Some(b_entry),
                    Some(o_entry),
                    t_entry,
                    &mut merged_tree,
                    &mut conflicts,
                );
            }
            handled_paths.insert(from.to_vec());
            handled_paths.insert(r_theirs.to.clone());
        }
    }

    let mut all_paths: BTreeSet<Vec<u8>> = BTreeSet::new();
    all_paths.extend(base.keys().cloned());
    all_paths.extend(ours.keys().cloned());
    all_paths.extend(theirs.keys().cloned());

    let ours_paths: BTreeSet<Vec<u8>> = ours.keys().cloned().collect();
    let theirs_paths: BTreeSet<Vec<u8>> = theirs.keys().cloned().collect();

    for path in all_paths {
        if handled_paths.contains(&path) {
            continue;
        }
        let o_entry = ours.get(&path);
        let t_entry = theirs.get(&path);
        if (o_entry.is_some() && has_directory_file_conflict(&path, &theirs_paths))
            || (t_entry.is_some() && has_directory_file_conflict(&path, &ours_paths))
        {
            conflicts.push(MergeConflict {
                path,
                kind: ConflictKind::DirectoryFile,
                marked_content: None,
            });
            continue;
        }
        resolve_single_path(
            &path,
            base.get(&path),
            o_entry,
            t_entry,
            &mut merged_tree,
            &mut conflicts,
        );
    }

    conflicts.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(OrtMergeOutcome {
        merged_tree,
        conflicts,
        renames_ours,
        renames_theirs,
    })
}

fn resolve_single_path(
    path: &[u8],
    base: Option<&TreeFileEntry>,
    ours: Option<&TreeFileEntry>,
    theirs: Option<&TreeFileEntry>,
    merged_tree: &mut BTreeMap<Vec<u8>, TreeFileEntry>,
    conflicts: &mut Vec<MergeConflict>,
) {
    match (base, ours, theirs) {
        (None, None, None) => {}
        (Some(_), None, None) => {} // Both deleted.
        (Some(b), Some(o), None) => {
            if o.oid == b.oid {
                // Theirs cleanly deleted unmodified file.
            } else {
                conflicts.push(MergeConflict {
                    path: path.to_vec(),
                    kind: ConflictKind::ModifyDelete,
                    marked_content: o.content.clone(),
                });
            }
        }
        (Some(b), None, Some(t)) => {
            if t.oid == b.oid {
                // Ours cleanly deleted unmodified file.
            } else {
                conflicts.push(MergeConflict {
                    path: path.to_vec(),
                    kind: ConflictKind::ModifyDelete,
                    marked_content: t.content.clone(),
                });
            }
        }
        (None, Some(o), None) => {
            merged_tree.insert(path.to_vec(), o.clone());
        }
        (None, None, Some(t)) => {
            merged_tree.insert(path.to_vec(), t.clone());
        }
        (None, Some(o), Some(t)) => {
            if o.oid == t.oid && o.mode == t.mode {
                merged_tree.insert(path.to_vec(), o.clone());
            } else {
                let marked = match (&o.content, &t.content) {
                    (Some(oc), Some(tc)) => match merge_text_3way(b"", oc, tc, "ours", "theirs") {
                        TextMergeResult::Clean(c) => Some(c),
                        TextMergeResult::Conflict { merged, .. } => Some(merged),
                    },
                    _ => None,
                };
                conflicts.push(MergeConflict {
                    path: path.to_vec(),
                    kind: ConflictKind::AddAdd,
                    marked_content: marked,
                });
            }
        }
        (Some(b), Some(o), Some(t)) => {
            if o.oid == t.oid && o.mode == t.mode {
                merged_tree.insert(path.to_vec(), o.clone());
            } else if o.oid == b.oid && o.mode == b.mode {
                merged_tree.insert(path.to_vec(), t.clone());
            } else if t.oid == b.oid && t.mode == b.mode {
                merged_tree.insert(path.to_vec(), o.clone());
            } else if let (Some(bc), Some(oc), Some(tc)) = (&b.content, &o.content, &t.content) {
                match merge_text_3way(bc, oc, tc, "ours", "theirs") {
                    TextMergeResult::Clean(content) => {
                        merged_tree.insert(
                            path.to_vec(),
                            TreeFileEntry {
                                mode: o.mode,
                                oid: o.oid,
                                content: Some(content),
                            },
                        );
                    }
                    TextMergeResult::Conflict { merged, .. } => {
                        conflicts.push(MergeConflict {
                            path: path.to_vec(),
                            kind: ConflictKind::Content,
                            marked_content: Some(merged),
                        });
                    }
                }
            } else {
                conflicts.push(MergeConflict {
                    path: path.to_vec(),
                    kind: ConflictKind::Content,
                    marked_content: None,
                });
            }
        }
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_similarity_reflexive_and_bounded() {
        let a: [u8; 4] = kani::any();
        assert_eq!(similarity_percent(&a, &a), 100);
        assert_eq!(similarity_percent(&a, b""), 0);
        assert_eq!(similarity_percent(b"", &a), 0);
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn kani_merge_text_identical_sides_always_clean() {
        let base: [u8; 2] = kani::any();
        let side: [u8; 2] = kani::any();
        assert_eq!(
            merge_text_3way(&base, &side, &side, "ours", "theirs"),
            TextMergeResult::Clean(side.to_vec())
        );
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use elygit_core::object::HashAlgo;

    fn oid(tag: u8) -> ObjectId {
        let mut b = [0u8; 20];
        b[0] = tag;
        ObjectId::Sha1(b)
    }

    #[test]
    fn merge_text_clean_disjoint_and_conflict() {
        let base = b"line1\nline2\nline3\n";
        let ours = b"LINE1\nline2\nline3\n";
        let theirs = b"line1\nline2\nLINE3\n";
        assert_eq!(
            merge_text_3way(base, ours, theirs, "HEAD", "topic"),
            TextMergeResult::Clean(b"LINE1\nline2\nLINE3\n".to_vec())
        );

        let clash = b"line1\nTHEIRS\nline3\n";
        let ours2 = b"line1\nOURS\nline3\n";
        match merge_text_3way(base, ours2, clash, "HEAD", "topic") {
            TextMergeResult::Conflict {
                merged,
                conflict_count,
            } => {
                assert_eq!(conflict_count, 1);
                let s = String::from_utf8(merged).unwrap();
                assert!(s.contains("<<<<<<< HEAD\nOURS\n=======\nTHEIRS\n>>>>>>> topic\n"));
            }
            TextMergeResult::Clean(_) => panic!("expected conflict"),
        }
    }

    #[test]
    fn ort_handles_rename_modify_and_df_conflict() {
        let mut base = BTreeMap::new();
        base.insert(
            b"old.rs".to_vec(),
            TreeFileEntry {
                mode: EntryMode::Blob,
                oid: oid(1),
                content: Some(b"a\nb\nc\n".to_vec()),
            },
        );
        let mut ours = BTreeMap::new();
        ours.insert(
            b"new.rs".to_vec(),
            TreeFileEntry {
                mode: EntryMode::Blob,
                oid: oid(1),
                content: Some(b"a\nb\nc\n".to_vec()),
            },
        );
        ours.insert(
            b"df".to_vec(),
            TreeFileEntry {
                mode: EntryMode::Blob,
                oid: oid(2),
                content: Some(b"file".to_vec()),
            },
        );
        let mut theirs = BTreeMap::new();
        theirs.insert(
            b"old.rs".to_vec(),
            TreeFileEntry {
                mode: EntryMode::Blob,
                oid: oid(3),
                content: Some(b"a\nB\nc\n".to_vec()),
            },
        );
        theirs.insert(
            b"df/child".to_vec(),
            TreeFileEntry {
                mode: EntryMode::Blob,
                oid: oid(4),
                content: Some(b"child".to_vec()),
            },
        );

        let res = merge_trees_3way(&base, &ours, &theirs, DEFAULT_RENAME_THRESHOLD_PCT).unwrap();
        assert_eq!(res.renames_ours.len(), 1);
        assert_eq!(res.renames_ours[0].from, b"old.rs");
        assert_eq!(res.renames_ours[0].to, b"new.rs");
        assert_eq!(
            res.merged_tree.get(b"new.rs".as_slice()).unwrap().content,
            Some(b"a\nB\nc\n".to_vec())
        );
        assert_eq!(res.conflicts.len(), 1);
        assert_eq!(res.conflicts[0].kind, ConflictKind::DirectoryFile);
        assert_eq!(res.conflicts[0].path, b"df");
        assert_eq!(ObjectId::zero(HashAlgo::Sha1).as_bytes()[0], 0);
    }
}

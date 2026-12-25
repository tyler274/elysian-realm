// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Unified diff/patch parser and applier, `format-patch` / `am` mailbox codec,
//! and linear `blame` line-attribution engine.

use crate::MergeError;
use elygit_core::fsck::validate_repo_path;
use elygit_core::object::ObjectId;

/// Single line inside a unified diff hunk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DiffLine {
    /// Context line (`' '`).
    Context(String),
    /// Added line (`'+'`).
    Add(String),
    /// Removed line (`'-'`).
    Remove(String),
}

/// Parsed unified diff hunk (`@@ -old_start,old_len +new_start,new_len @@`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiffHunk {
    /// 1-based starting line in original file.
    pub old_start: usize,
    /// Number of lines consumed from original file.
    pub old_len: usize,
    /// 1-based starting line in target file.
    pub new_start: usize,
    /// Number of lines emitted into target file.
    pub new_len: usize,
    /// Ordered hunk operations.
    pub lines: Vec<DiffLine>,
}

/// Parsed single-file unified patch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilePatch {
    /// Repository-relative old path (without `a/` prefix).
    pub old_path: String,
    /// Repository-relative new path (without `b/` prefix).
    pub new_path: String,
    /// Ordered hunks for this file.
    pub hunks: Vec<DiffHunk>,
}

/// Parsed `git format-patch` mailbox message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AmPatch {
    /// Author line extracted from `From:`.
    pub author: String,
    /// Subject stripped of `[PATCH ...]` prefix.
    pub subject: String,
    /// Commit body prior to `---`.
    pub body: String,
    /// File patches parsed after `---`.
    pub files: Vec<FilePatch>,
}

/// Single blamed line returned by [`compute_blame`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlameLine {
    /// Commit that introduced this exact line content.
    pub commit: ObjectId,
    /// 1-based line number in the final file.
    pub line_no: usize,
    /// Exact line content without trailing newline.
    pub content: String,
}

fn strip_ab_prefix(p: &str) -> &str {
    p.strip_prefix("a/")
        .or_else(|| p.strip_prefix("b/"))
        .unwrap_or(p)
}

fn parse_hunk_header(line: &str) -> Result<(usize, usize, usize, usize), MergeError> {
    let rest = line
        .strip_prefix("@@ -")
        .ok_or_else(|| MergeError::PatchError(format!("bad hunk header: {line}")))?;
    let (ranges, _) = rest
        .split_once(" @@")
        .ok_or_else(|| MergeError::PatchError(format!("unterminated hunk header: {line}")))?;
    let (old_s, new_s) = ranges
        .split_once(" +")
        .ok_or_else(|| MergeError::PatchError(format!("malformed hunk ranges: {line}")))?;
    let parse_pair = |s: &str| -> Result<(usize, usize), MergeError> {
        if let Some((a, b)) = s.split_once(',') {
            Ok((
                a.parse::<usize>()
                    .map_err(|_| MergeError::PatchError(format!("bad line number: {s}")))?,
                b.parse::<usize>()
                    .map_err(|_| MergeError::PatchError(format!("bad line count: {s}")))?,
            ))
        } else {
            Ok((
                s.parse::<usize>()
                    .map_err(|_| MergeError::PatchError(format!("bad line number: {s}")))?,
                1,
            ))
        }
    };
    let (old_start, old_len) = parse_pair(old_s)?;
    let (new_start, new_len) = parse_pair(new_s)?;
    Ok((old_start, old_len, new_start, new_len))
}

/// Parses one or more file patches from a unified diff string, strictly
/// validating every target path via [`elygit_core::fsck::validate_repo_path`].
pub fn parse_unified_patch(text: &str) -> Result<Vec<FilePatch>, MergeError> {
    let mut files: Vec<FilePatch> = Vec::new();
    let mut cur_old: Option<String> = None;
    let mut cur_new: Option<String> = None;
    let mut cur_hunks: Vec<DiffHunk> = Vec::new();
    let mut cur_hunk: Option<DiffHunk> = None;

    let flush_hunk = |h: &mut Option<DiffHunk>, list: &mut Vec<DiffHunk>| {
        if let Some(hunk) = h.take() {
            list.push(hunk);
        }
    };
    let flush_file = |old_p: &mut Option<String>,
                      new_p: &mut Option<String>,
                      hunks: &mut Vec<DiffHunk>,
                      out: &mut Vec<FilePatch>|
     -> Result<(), MergeError> {
        if let (Some(o), Some(n)) = (old_p.take(), new_p.take()) {
            if n != "/dev/null" {
                validate_repo_path(n.as_bytes())?;
            }
            if o != "/dev/null" {
                validate_repo_path(o.as_bytes())?;
            }
            out.push(FilePatch {
                old_path: o,
                new_path: n,
                hunks: std::mem::take(hunks),
            });
        }
        Ok(())
    };

    for line in text.lines() {
        if line.starts_with("diff --git ") || line.starts_with("index ") {
            if line.starts_with("diff --git ") {
                flush_hunk(&mut cur_hunk, &mut cur_hunks);
                flush_file(&mut cur_old, &mut cur_new, &mut cur_hunks, &mut files)?;
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("--- ") {
            flush_hunk(&mut cur_hunk, &mut cur_hunks);
            flush_file(&mut cur_old, &mut cur_new, &mut cur_hunks, &mut files)?;
            cur_old = Some(strip_ab_prefix(rest.trim()).to_owned());
            continue;
        }
        if let Some(rest) = line.strip_prefix("+++ ") {
            cur_new = Some(strip_ab_prefix(rest.trim()).to_owned());
            continue;
        }
        if line.starts_with("@@ ") {
            flush_hunk(&mut cur_hunk, &mut cur_hunks);
            let (old_start, old_len, new_start, new_len) = parse_hunk_header(line)?;
            cur_hunk = Some(DiffHunk {
                old_start,
                old_len,
                new_start,
                new_len,
                lines: Vec::new(),
            });
            continue;
        }
        if let Some(h) = cur_hunk.as_mut() {
            if let Some(s) = line.strip_prefix(' ') {
                h.lines.push(DiffLine::Context(s.to_owned()));
            } else if let Some(s) = line.strip_prefix('+') {
                h.lines.push(DiffLine::Add(s.to_owned()));
            } else if let Some(s) = line.strip_prefix('-') {
                h.lines.push(DiffLine::Remove(s.to_owned()));
            }
        }
    }
    flush_hunk(&mut cur_hunk, &mut cur_hunks);
    flush_file(&mut cur_old, &mut cur_new, &mut cur_hunks, &mut files)?;
    Ok(files)
}

/// Applies a [`FilePatch`] strictly to `original`, failing closed on any
/// context mismatch or out-of-bounds hunk range.
pub fn apply_file_patch(original: &str, patch: &FilePatch) -> Result<String, MergeError> {
    let orig_lines: Vec<&str> = original.lines().collect();
    let had_trailing_nl = original.ends_with('\n');
    let mut out: Vec<String> = Vec::new();
    let mut cursor = 0usize;

    for hunk in &patch.hunks {
        let start_idx = if hunk.old_start == 0 {
            0
        } else {
            hunk.old_start - 1
        };
        if start_idx < cursor || start_idx > orig_lines.len() {
            return Err(MergeError::PatchError("hunk start out of range".into()));
        }
        while cursor < start_idx {
            out.push(orig_lines[cursor].to_owned());
            cursor += 1;
        }
        for dl in &hunk.lines {
            match dl {
                DiffLine::Context(expected) => {
                    let actual = orig_lines
                        .get(cursor)
                        .ok_or_else(|| MergeError::PatchError("context past EOF".into()))?;
                    if actual != expected {
                        return Err(MergeError::PatchError(format!(
                            "context mismatch: expected '{expected}', got '{actual}'"
                        )));
                    }
                    out.push((*actual).to_owned());
                    cursor += 1;
                }
                DiffLine::Remove(expected) => {
                    let actual = orig_lines
                        .get(cursor)
                        .ok_or_else(|| MergeError::PatchError("remove past EOF".into()))?;
                    if actual != expected {
                        return Err(MergeError::PatchError(format!(
                            "remove mismatch: expected '{expected}', got '{actual}'"
                        )));
                    }
                    cursor += 1;
                }
                DiffLine::Add(added) => {
                    out.push(added.clone());
                }
            }
        }
    }
    while cursor < orig_lines.len() {
        out.push(orig_lines[cursor].to_owned());
        cursor += 1;
    }

    let mut rendered = out.join("\n");
    if !rendered.is_empty() && (had_trailing_nl || !patch.hunks.is_empty()) {
        rendered.push('\n');
    }
    Ok(rendered)
}

/// Formats a `git format-patch`-compatible mailbox patch string.
#[must_use]
pub fn format_patch(
    commit_oid: ObjectId,
    author: &str,
    subject: &str,
    body: &str,
    unified_diff: &str,
) -> String {
    format!(
        "From {} Mon Sep 17 00:00:00 2001\n\
From: {author}\n\
Subject: [PATCH] {subject}\n\
\n\
{body}\n\
---\n\
{unified_diff}",
        commit_oid.to_hex_string()
    )
}

/// Parses a `git format-patch` mailbox patch for `git am`.
pub fn parse_am_mailbox(mbox: &str) -> Result<AmPatch, MergeError> {
    let (header_and_body, diff_section) = mbox
        .split_once("\n---\n")
        .ok_or_else(|| MergeError::PatchError("mailbox missing '---' separator".into()))?;
    let (headers, body) = header_and_body
        .split_once("\n\n")
        .ok_or_else(|| MergeError::PatchError("mailbox missing header/body split".into()))?;
    let mut author = String::new();
    let mut subject = String::new();
    for line in headers.lines() {
        if let Some(a) = line.strip_prefix("From: ") {
            author = a.trim().to_owned();
        } else if let Some(s) = line.strip_prefix("Subject: ") {
            let s = s.trim();
            subject = if s.starts_with('[')
                && let Some(end) = s.find("] ")
            {
                s[end + 2..].to_owned()
            } else {
                s.to_owned()
            };
        }
    }
    let files = parse_unified_patch(diff_section)?;
    Ok(AmPatch {
        author,
        subject,
        body: body.trim().to_owned(),
        files,
    })
}

/// Attributes each line in the final revision to the earliest commit in
/// `history` (ordered oldest -> newest) where that exact line appeared.
#[must_use]
pub fn compute_blame(history: &[(ObjectId, &str)]) -> Vec<BlameLine> {
    let Some((last_oid, last_text)) = history.last() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (idx, line) in last_text.lines().enumerate() {
        let mut culprit = *last_oid;
        for (oid, text) in history {
            if text.lines().any(|l| l == line) {
                culprit = *oid;
                break;
            }
        }
        out.push(BlameLine {
            commit: culprit,
            line_no: idx + 1,
            content: line.to_owned(),
        });
    }
    out
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn parse_apply_and_am_roundtrip() {
        let orig = "alpha\nbeta\ngamma\n";
        let diff = "diff --git a/demo.txt b/demo.txt\n--- a/demo.txt\n+++ b/demo.txt\n@@ -1,3 +1,3 @@\n alpha\n-beta\n+BETA\n gamma\n";
        let oid = ObjectId::Sha1([5u8; 20]);
        let mbox = format_patch(
            oid,
            "Alice <alice@example.org>",
            "fix beta",
            "Signed-off-by: Alice <alice@example.org>",
            diff,
        );
        let parsed = parse_am_mailbox(&mbox).unwrap();
        assert_eq!(parsed.subject, "fix beta");
        assert_eq!(parsed.files.len(), 1);
        let applied = apply_file_patch(orig, &parsed.files[0]).unwrap();
        assert_eq!(applied, "alpha\nBETA\ngamma\n");

        // Context mismatch must fail closed.
        assert!(apply_file_patch("alpha\nWRONG\ngamma\n", &parsed.files[0]).is_err());

        // Path traversal must fail closed.
        let evil = "--- a/../../etc/passwd\n+++ b/../../etc/passwd\n@@ -1,1 +1,1 @@\n-x\n+y\n";
        assert!(parse_unified_patch(evil).is_err());
    }

    #[test]
    fn blame_attributes_earliest_introducing_commit() {
        let c1 = ObjectId::Sha1([1u8; 20]);
        let c2 = ObjectId::Sha1([2u8; 20]);
        let blamed = compute_blame(&[(c1, "keep\nold\n"), (c2, "keep\nnew\n")]);
        assert_eq!(blamed[0].commit, c1);
        assert_eq!(blamed[1].commit, c2);
    }
}

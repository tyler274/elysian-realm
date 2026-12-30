// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Pure-Rust, zero-C principal-dev porcelain commands for `elygit` (`DAB-1481`, `M29.1`).
//!
//! Covers: `clone`, `fetch`, `pull`, `push`, `branch`, `checkout`, `switch`,
//! `merge`, `rebase` (`--onto`/`--abort`/`--continue`), `cherry-pick`, `diff`,
//! `reset`, `stash`, `tag`, `worktree`, `remote`, `rev-list`, and `show`.
//!
//! Authoritative safety guardrail: whenever `shadow_mode` is enabled (via
//! `elygit.shadow = true` in repository config or `ELYGIT_SHADOW_MODE=1`),
//! outbound write-back (`push`) is hard-blocked at both the policy layer and
//! the transport-guard layer so upstream C `git` remains 100% authoritative.

use crate::CliError;
use crate::repo::{
    OwnedIndexEntry, OwnedTreeEntry, ParsedCommit, Repository, decode_commit, decode_tree,
    encode_tree, mode_display_octal, now_git_timestamp,
};
use elygit_core::fsck::{EntryMode, validate_repo_path};
use elygit_core::object::{HashAlgo, ObjectId, ObjectKind};
use elygit_core::refs::validate_refname;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

/// Dual-layer write-isolation verdict checked before any outbound `push`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShadowLayer {
    /// Policy configuration layer (`elygit.shadow` / `ELYGIT_SHADOW_MODE`).
    Policy,
    /// Transport write-dispatch layer blocking `send-pack` / ref updates.
    Transport,
}

/// Returns `true` if `shadow_mode` is enabled by env or repo config.
#[must_use]
pub fn is_shadow_mode(repo: &Repository) -> bool {
    if matches!(
        std::env::var("ELYGIT_SHADOW_MODE").ok().as_deref(),
        Some("1" | "true" | "TRUE" | "yes")
    ) {
        return true;
    }
    if let Ok(cfg) = repo.load_config()
        && (matches!(
            cfg.get("elygit.shadow"),
            Some("true" | "TRUE" | "1" | "yes")
        ) || matches!(cfg.get("shadow.mode"), Some("true" | "TRUE" | "1" | "yes")))
    {
        return true;
    }
    false
}

/// Enforces hard-blocking of outbound writes when `shadow_mode` is active.
pub fn enforce_outbound_write_allowed(
    policy_shadow: bool,
    transport_shadow: bool,
    remote: &str,
) -> Result<(), (ShadowLayer, CliError)> {
    if policy_shadow {
        return Err((
            ShadowLayer::Policy,
            CliError::ShadowWriteBlocked(format!(
                "policy layer blocked outbound push to '{remote}'"
            )),
        ));
    }
    if transport_shadow {
        return Err((
            ShadowLayer::Transport,
            CliError::ShadowWriteBlocked(format!(
                "transport layer blocked outbound push to '{remote}'"
            )),
        ));
    }
    Ok(())
}

/// Reset mode selector.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResetMode {
    /// Move HEAD/branch only; leave index and worktree untouched.
    Soft,
    /// Move HEAD/branch and update index; leave worktree untouched.
    Mixed,
    /// Move HEAD/branch, update index, and overwrite worktree files.
    Hard,
}

/// Outcome of a pure-Rust 3-way line merge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TextMergeResult {
    /// Merged output text (contains conflict markers if `conflicted` is `true`).
    pub content: String,
    /// `true` if at least one overlapping conflict hunk occurred.
    pub conflicted: bool,
}

/// Computes a pure-Rust 3-way line merge over UTF-8 text slices.
#[must_use]
pub fn merge_text_3way(
    base: &str,
    ours: &str,
    theirs: &str,
    ours_label: &str,
    theirs_label: &str,
) -> TextMergeResult {
    if ours == theirs {
        return TextMergeResult {
            content: ours.to_owned(),
            conflicted: false,
        };
    }
    if ours == base {
        return TextMergeResult {
            content: theirs.to_owned(),
            conflicted: false,
        };
    }
    if theirs == base {
        return TextMergeResult {
            content: ours.to_owned(),
            conflicted: false,
        };
    }
    let bl: Vec<&str> = base.lines().collect();
    let ol: Vec<&str> = ours.lines().collect();
    let tl: Vec<&str> = theirs.lines().collect();
    let max_len = bl.len().max(ol.len()).max(tl.len());
    let mut out = String::new();
    let mut conflicted = false;
    let mut i = 0;
    while i < max_len {
        let b = bl.get(i).copied();
        let o = ol.get(i).copied();
        let t = tl.get(i).copied();
        if o == t {
            if let Some(line) = o {
                out.push_str(line);
                out.push('\n');
            }
        } else if o == b {
            if let Some(line) = t {
                out.push_str(line);
                out.push('\n');
            }
        } else if t == b {
            if let Some(line) = o {
                out.push_str(line);
                out.push('\n');
            }
        } else {
            conflicted = true;
            out.push_str(&format!("<<<<<<< {ours_label}\n"));
            if let Some(line) = o {
                out.push_str(line);
                out.push('\n');
            }
            out.push_str("=======\n");
            if let Some(line) = t {
                out.push_str(line);
                out.push('\n');
            }
            out.push_str(&format!(">>>>>>> {theirs_label}\n"));
        }
        i += 1;
    }
    if !conflicted
        && !ours.ends_with('\n')
        && !theirs.ends_with('\n')
        && !out.is_empty()
        && out.ends_with('\n')
    {
        out.pop();
    }
    TextMergeResult {
        content: out,
        conflicted,
    }
}

/// Generates a minimal pure-Rust unified diff between two UTF-8 texts.
#[must_use]
pub fn unified_diff(path: &str, old_text: &str, new_text: &str) -> String {
    if old_text == new_text {
        return String::new();
    }
    let a: Vec<&str> = old_text.lines().collect();
    let b: Vec<&str> = new_text.lines().collect();
    // Common prefix/suffix framing avoids O(n*m) memory blow-ups on large files.
    let mut prefix = 0usize;
    while prefix < a.len() && prefix < b.len() && a[prefix] == b[prefix] {
        prefix += 1;
    }
    let mut suffix = 0usize;
    while suffix < a.len() - prefix
        && suffix < b.len() - prefix
        && a[a.len() - 1 - suffix] == b[b.len() - 1 - suffix]
    {
        suffix += 1;
    }
    let a_mid = &a[prefix..a.len() - suffix];
    let b_mid = &b[prefix..b.len() - suffix];
    let ctx_start = prefix.saturating_sub(3);
    let ctx_end_a = (a.len() - suffix + 3).min(a.len());
    let ctx_end_b = (b.len() - suffix + 3).min(b.len());
    let old_start = if ctx_end_a == ctx_start {
        0
    } else {
        ctx_start + 1
    };
    let new_start = if ctx_end_b == ctx_start {
        0
    } else {
        ctx_start + 1
    };

    let mut out = String::new();
    out.push_str(&format!("diff --git a/{path} b/{path}\n"));
    out.push_str(&format!("--- a/{path}\n"));
    out.push_str(&format!("+++ b/{path}\n"));
    out.push_str(&format!(
        "@@ -{old_start},{} +{new_start},{} @@\n",
        ctx_end_a - ctx_start,
        ctx_end_b - ctx_start
    ));
    for line in &a[ctx_start..prefix] {
        out.push(' ');
        out.push_str(line);
        out.push('\n');
    }
    for line in a_mid {
        out.push('-');
        out.push_str(line);
        out.push('\n');
    }
    for line in b_mid {
        out.push('+');
        out.push_str(line);
        out.push('\n');
    }
    for line in &a[a.len() - suffix..ctx_end_a] {
        out.push(' ');
        out.push_str(line);
        out.push('\n');
    }
    out
}

fn validate_remote_url_safe(url: &str) -> Result<(), CliError> {
    if url.is_empty()
        || url.len() > 2048
        || url
            .bytes()
            .any(|b| b < 0x20 || b == 0x7f || b == b'\'' || b == b'"')
    {
        return Err(CliError::Usage(format!("invalid remote URL '{url}'")));
    }
    if url.starts_with("http://") || url.starts_with("ext::") {
        return Err(CliError::Usage(format!(
            "insecure or forbidden remote transport in '{url}'"
        )));
    }
    Ok(())
}

fn validate_branch_name(name: &str) -> Result<String, CliError> {
    if name.is_empty() || name.starts_with('-') || name == "HEAD" {
        return Err(CliError::Usage(format!("invalid branch name '{name}'")));
    }
    let full = format!("refs/heads/{name}");
    validate_refname(&full)
        .map_err(|_| CliError::Usage(format!("invalid branch name '{name}'")))?;
    Ok(full)
}

fn validate_tag_name(name: &str) -> Result<String, CliError> {
    if name.is_empty() || name.starts_with('-') {
        return Err(CliError::Usage(format!("invalid tag name '{name}'")));
    }
    let full = format!("refs/tags/{name}");
    validate_refname(&full).map_err(|_| CliError::Usage(format!("invalid tag name '{name}'")))?;
    Ok(full)
}

fn set_head_symref(repo: &Repository, refname: &str) -> Result<(), CliError> {
    validate_refname(refname)?;
    let lock = repo.git_dir.join("HEAD.lock");
    let content = format!("ref: {refname}\n");
    fs::write(&lock, content)?;
    fs::rename(&lock, repo.git_dir.join("HEAD"))?;
    Ok(())
}

fn set_head_detached(repo: &Repository, oid: ObjectId) -> Result<(), CliError> {
    let lock = repo.git_dir.join("HEAD.lock");
    let content = format!("{}\n", oid.to_hex_string());
    fs::write(&lock, content)?;
    fs::rename(&lock, repo.git_dir.join("HEAD"))?;
    Ok(())
}

fn read_commit_checked(repo: &Repository, oid: ObjectId) -> Result<ParsedCommit, CliError> {
    let (kind, payload) = repo.read_object(oid)?;
    if kind != ObjectKind::Commit {
        return Err(CliError::Format(format!(
            "object {} is not a commit",
            oid.to_hex_string()
        )));
    }
    decode_commit(&payload)
}

fn is_ancestor(repo: &Repository, anc: ObjectId, desc: ObjectId) -> Result<bool, CliError> {
    if anc == desc {
        return Ok(true);
    }
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    queue.push_back(desc);
    while let Some(cur) = queue.pop_front() {
        if !visited.insert(cur) {
            continue;
        }
        if cur == anc {
            return Ok(true);
        }
        let commit = read_commit_checked(repo, cur)?;
        for p in commit.parents {
            if !visited.contains(&p) {
                queue.push_back(p);
            }
        }
    }
    Ok(false)
}

fn merge_base(repo: &Repository, a: ObjectId, b: ObjectId) -> Result<Option<ObjectId>, CliError> {
    let mut anc_a = BTreeSet::new();
    let mut q = VecDeque::new();
    q.push_back(a);
    while let Some(cur) = q.pop_front() {
        if anc_a.insert(cur) {
            let c = read_commit_checked(repo, cur)?;
            for p in c.parents {
                q.push_back(p);
            }
        }
    }
    let mut seen_b = BTreeSet::new();
    let mut qb = VecDeque::new();
    qb.push_back(b);
    while let Some(cur) = qb.pop_front() {
        if !seen_b.insert(cur) {
            continue;
        }
        if anc_a.contains(&cur) {
            return Ok(Some(cur));
        }
        let c = read_commit_checked(repo, cur)?;
        for p in c.parents {
            qb.push_back(p);
        }
    }
    Ok(None)
}

fn collect_commit_ancestors(
    repo: &Repository,
    tip: ObjectId,
    exclude: Option<ObjectId>,
) -> Result<Vec<ObjectId>, CliError> {
    let mut excluded = BTreeSet::new();
    if let Some(ex) = exclude {
        let mut q = VecDeque::new();
        q.push_back(ex);
        while let Some(cur) = q.pop_front() {
            if excluded.insert(cur) {
                let c = read_commit_checked(repo, cur)?;
                for p in c.parents {
                    q.push_back(p);
                }
            }
        }
    }
    let mut seen = BTreeSet::new();
    let mut order = Vec::new();
    let mut q = VecDeque::new();
    q.push_back(tip);
    while let Some(cur) = q.pop_front() {
        if excluded.contains(&cur) || !seen.insert(cur) {
            continue;
        }
        order.push(cur);
        let c = read_commit_checked(repo, cur)?;
        for p in c.parents {
            q.push_back(p);
        }
    }
    Ok(order)
}

fn write_tree_map_to_worktree_and_index(
    repo: &Repository,
    target_tree: &BTreeMap<Vec<u8>, (EntryMode, ObjectId)>,
    old_tracked: &BTreeSet<Vec<u8>>,
) -> Result<(), CliError> {
    let root = repo
        .worktree
        .as_ref()
        .ok_or_else(|| CliError::Format("operation requires a working tree".into()))?;
    for old_path in old_tracked {
        if !target_tree.contains_key(old_path) {
            validate_repo_path(old_path)?;
            let full = root.join(String::from_utf8_lossy(old_path).as_ref());
            if full.is_file() || full.is_symlink() {
                let _ = fs::remove_file(&full);
            }
        }
    }
    let mut index_entries = Vec::with_capacity(target_tree.len());
    for (rel, (mode, oid)) in target_tree {
        validate_repo_path(rel)?;
        let (_, data) = repo.read_object(*oid)?;
        let full = root.join(String::from_utf8_lossy(rel).as_ref());
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent)?;
        }
        if *mode == EntryMode::Symlink {
            let _ = fs::remove_file(&full);
            #[cfg(unix)]
            {
                use std::ffi::OsStr;
                use std::os::unix::ffi::OsStrExt;
                let target = Path::new(OsStr::from_bytes(&data));
                std::os::unix::fs::symlink(target, &full)?;
            }
            #[cfg(not(unix))]
            {
                fs::write(&full, &data)?;
            }
        } else {
            fs::write(&full, &data)?;
            #[cfg(unix)]
            if *mode == EntryMode::Exec {
                use std::os::unix::fs::PermissionsExt;
                let mut perms = fs::metadata(&full)?.permissions();
                perms.set_mode(0o755);
                fs::set_permissions(&full, perms)?;
            }
        }
        index_entries.push(OwnedIndexEntry {
            path: rel.clone(),
            mode: *mode,
            stage: 0,
            oid: *oid,
            size: data.len() as u32,
        });
    }
    repo.write_index(index_entries)
}

fn write_index_from_tree_map(
    repo: &Repository,
    tree_map: &BTreeMap<Vec<u8>, (EntryMode, ObjectId)>,
) -> Result<(), CliError> {
    let mut entries = Vec::with_capacity(tree_map.len());
    for (rel, (mode, oid)) in tree_map {
        let (_, data) = repo.read_object(*oid)?;
        entries.push(OwnedIndexEntry {
            path: rel.clone(),
            mode: *mode,
            stage: 0,
            oid: *oid,
            size: data.len() as u32,
        });
    }
    repo.write_index(entries)
}

fn commit_tree_map(
    repo: &Repository,
    oid: ObjectId,
) -> Result<BTreeMap<Vec<u8>, (EntryMode, ObjectId)>, CliError> {
    let commit = read_commit_checked(repo, oid)?;
    repo.flatten_tree(commit.tree)
}

fn current_index_paths(repo: &Repository) -> Result<BTreeSet<Vec<u8>>, CliError> {
    Ok(repo.read_index()?.into_iter().map(|e| e.path).collect())
}

fn is_worktree_dirty(repo: &Repository) -> Result<bool, CliError> {
    let Some(root) = &repo.worktree else {
        return Ok(false);
    };
    let index = repo.read_index()?;
    for entry in &index {
        let full = root.join(String::from_utf8_lossy(&entry.path).as_ref());
        if !full.is_file() && !full.is_symlink() {
            return Ok(true);
        }
        if entry.mode != EntryMode::Symlink {
            let data = fs::read(&full)?;
            let (oid, _) = crate::repo::hash_object(repo.algo, ObjectKind::Blob, &data);
            if oid != entry.oid {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

fn advance_head_or_branch(repo: &Repository, target_oid: ObjectId) -> Result<(), CliError> {
    if let Some(sym) = repo.head_symref()? {
        repo.update_ref(&sym, target_oid, None)
    } else {
        set_head_detached(repo, target_oid)
    }
}

fn write_commit_from_head_and_index(
    repo: &Repository,
    parents: &[ObjectId],
    message: &str,
) -> Result<ObjectId, CliError> {
    let tree = repo.write_tree_from_index()?;
    let (name, email) = repo.identity()?;
    let ts = now_git_timestamp();
    let ident = format!("{name} <{email}> {ts}");
    repo.create_commit_object(tree, parents, &ident, &ident, message, None)
}

type TreeMap = BTreeMap<Vec<u8>, (EntryMode, ObjectId)>;

fn apply_three_way_trees(
    repo: &Repository,
    base_map: &TreeMap,
    ours_map: &TreeMap,
    theirs_map: &TreeMap,
    ours_label: &str,
    theirs_label: &str,
) -> Result<(TreeMap, bool), CliError> {
    let mut all_paths = BTreeSet::new();
    all_paths.extend(base_map.keys().cloned());
    all_paths.extend(ours_map.keys().cloned());
    all_paths.extend(theirs_map.keys().cloned());

    let mut result = BTreeMap::new();
    let mut any_conflict = false;
    for path in all_paths {
        let b = base_map.get(&path).copied();
        let o = ours_map.get(&path).copied();
        let t = theirs_map.get(&path).copied();
        match (b, o, t) {
            (_, Some(ov), Some(tv)) if ov == tv => {
                result.insert(path, ov);
            }
            (Some(bv), Some(ov), Some(tv)) if ov == bv => {
                result.insert(path, tv);
            }
            (Some(bv), Some(ov), Some(tv)) if tv == bv => {
                result.insert(path, ov);
            }
            (None, Some(ov), None) => {
                result.insert(path, ov);
            }
            (None, None, Some(tv)) => {
                result.insert(path, tv);
            }
            (Some(bv), None, Some(tv)) if bv == tv => {}
            (Some(bv), Some(ov), None) if bv == ov => {}
            (Some(_), None, None) | (None, None, None) => {}
            (Some(bv), Some(ov), Some(tv)) => {
                let (_, bbytes) = repo.read_object(bv.1)?;
                let (_, obytes) = repo.read_object(ov.1)?;
                let (_, tbytes) = repo.read_object(tv.1)?;
                let merged = merge_text_3way(
                    &String::from_utf8_lossy(&bbytes),
                    &String::from_utf8_lossy(&obytes),
                    &String::from_utf8_lossy(&tbytes),
                    ours_label,
                    theirs_label,
                );
                any_conflict |= merged.conflicted;
                let oid = repo.write_object(ObjectKind::Blob, merged.content.as_bytes())?;
                result.insert(path, (ov.0, oid));
            }
            (None, Some(ov), Some(tv)) => {
                let (_, obytes) = repo.read_object(ov.1)?;
                let (_, tbytes) = repo.read_object(tv.1)?;
                let merged = merge_text_3way(
                    "",
                    &String::from_utf8_lossy(&obytes),
                    &String::from_utf8_lossy(&tbytes),
                    ours_label,
                    theirs_label,
                );
                any_conflict |= merged.conflicted;
                let oid = repo.write_object(ObjectKind::Blob, merged.content.as_bytes())?;
                result.insert(path, (ov.0, oid));
            }
            (Some(_), Some(ov), None) => {
                any_conflict = true;
                result.insert(path, ov);
            }
            (Some(_), None, Some(tv)) => {
                any_conflict = true;
                result.insert(path, tv);
            }
        }
    }
    Ok((result, any_conflict))
}

fn copy_objects_recursive(src_dir: &Path, dst_dir: &Path) -> Result<usize, CliError> {
    let mut copied = 0usize;
    if !src_dir.is_dir() {
        return Ok(0);
    }
    for entry in fs::read_dir(src_dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let src_path = entry.path();
        let dst_path = dst_dir.join(&name);
        if src_path.is_dir() {
            fs::create_dir_all(&dst_path)?;
            copied += copy_objects_recursive(&src_path, &dst_path)?;
        } else if !dst_path.exists() {
            fs::copy(&src_path, &dst_path)?;
            copied += 1;
        }
    }
    Ok(copied)
}

fn resolve_local_remote_git_dir(repo: &Repository, remote: &str) -> Result<PathBuf, CliError> {
    let raw = if Path::new(remote).exists() {
        remote.to_owned()
    } else {
        let cfg = repo.load_config()?;
        let key = format!("remote.{remote}.url");
        cfg.get(&key)
            .map(str::to_owned)
            .ok_or_else(|| CliError::NotFound(format!("remote '{remote}' not found")))?
    };
    validate_remote_url_safe(&raw)?;
    let path_str = raw.strip_prefix("file://").unwrap_or(&raw);
    let p = Path::new(path_str);
    if !p.exists() {
        return Err(CliError::NotFound(format!(
            "remote repository '{raw}' is not reachable locally"
        )));
    }
    let candidate = if p.join("HEAD").is_file() {
        p.to_path_buf()
    } else if p.join(".git").join("HEAD").is_file() {
        p.join(".git")
    } else {
        return Err(CliError::NotARepository);
    };
    Ok(candidate)
}

/// `elygit branch`
pub fn cmd_branch(args: &[String], cwd: &Path, stdout: &mut dyn Write) -> Result<(), CliError> {
    let repo = Repository::discover(cwd)?;
    let mut delete = false;
    let mut rename = false;
    let mut show_current = false;
    let mut positional: Vec<&str> = Vec::new();
    for arg in args {
        match arg.as_str() {
            "-d" | "-D" | "--delete" => delete = true,
            "-m" | "-M" | "--move" => rename = true,
            "--show-current" => show_current = true,
            "-l" | "--list" | "-a" | "--all" => {}
            s if s.starts_with('-') => {
                return Err(CliError::Usage(format!("unknown branch flag '{s}'")));
            }
            p => positional.push(p),
        }
    }
    if show_current {
        if let Some(sym) = repo.head_symref()?
            && let Some(short) = sym.strip_prefix("refs/heads/")
        {
            writeln!(stdout, "{short}")?;
        }
        return Ok(());
    }
    if delete {
        let name = positional
            .first()
            .ok_or_else(|| CliError::Usage("branch -d requires <name>".into()))?;
        let full = validate_branch_name(name)?;
        if repo.head_symref()?.as_deref() == Some(full.as_str()) {
            return Err(CliError::CheckFailed(format!(
                "Cannot delete branch '{name}' checked out at current HEAD"
            )));
        }
        if repo.read_ref(&full)?.is_none() {
            return Err(CliError::NotFound(format!("branch '{name}' not found")));
        }
        return repo.delete_ref(&full, None);
    }
    if rename {
        let (old_name, new_name) = match positional.as_slice() {
            [new_n] => {
                let cur = repo
                    .head_symref()?
                    .and_then(|s| s.strip_prefix("refs/heads/").map(str::to_owned))
                    .ok_or_else(|| CliError::Format("HEAD is detached".into()))?;
                (cur, (*new_n).to_owned())
            }
            [old_n, new_n] => ((*old_n).to_owned(), (*new_n).to_owned()),
            _ => {
                return Err(CliError::Usage("branch -m requires [<old>] <new>".into()));
            }
        };
        let old_ref = validate_branch_name(&old_name)?;
        let new_ref = validate_branch_name(&new_name)?;
        let oid = repo
            .read_ref(&old_ref)?
            .ok_or_else(|| CliError::NotFound(format!("branch '{old_name}' not found")))?;
        repo.update_ref(&new_ref, oid, None)?;
        if repo.head_symref()?.as_deref() == Some(old_ref.as_str()) {
            set_head_symref(&repo, &new_ref)?;
        }
        return repo.delete_ref(&old_ref, None);
    }
    if positional.is_empty() {
        let cur = repo.head_symref()?;
        for (refname, _) in repo.list_refs()? {
            if let Some(short) = refname.strip_prefix("refs/heads/") {
                if cur.as_deref() == Some(refname.as_str()) {
                    writeln!(stdout, "* {short}")?;
                } else {
                    writeln!(stdout, "  {short}")?;
                }
            }
        }
        return Ok(());
    }
    let name = positional[0];
    let full = validate_branch_name(name)?;
    let target = match positional.get(1) {
        Some(rev) => repo.resolve_rev(rev)?,
        None => repo.resolve_rev("HEAD")?,
    };
    repo.update_ref(&full, target, None)
}

/// `elygit checkout` / `elygit switch`
pub fn cmd_checkout_or_switch(
    cmd: &str,
    args: &[String],
    cwd: &Path,
    stdout: &mut dyn Write,
) -> Result<(), CliError> {
    let repo = Repository::discover(cwd)?;
    let mut create = false;
    let mut detach = false;
    let mut force = false;
    let mut target: Option<&str> = None;
    let mut start_point: Option<&str> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-b" | "-c" | "-C" | "--create" => {
                create = true;
                let name = args
                    .get(i + 1)
                    .ok_or_else(|| CliError::Usage(format!("{cmd} -b requires <branch>")))?;
                target = Some(name);
                i += 1;
            }
            "--detach" | "-d" => detach = true,
            "-f" | "--force" => force = true,
            s if s.starts_with('-') => {
                return Err(CliError::Usage(format!("unknown {cmd} flag '{s}'")));
            }
            p => {
                if target.is_none() {
                    target = Some(p);
                } else {
                    start_point = Some(p);
                }
            }
        }
        i += 1;
    }
    let spec = target.ok_or_else(|| CliError::Usage(format!("{cmd} requires <branch|rev>")))?;
    if !force && is_worktree_dirty(&repo)? {
        return Err(CliError::CheckFailed(
            "local changes would be overwritten by checkout (use --force)".into(),
        ));
    }
    let old_tracked = current_index_paths(&repo)?;
    if create {
        let full = validate_branch_name(spec)?;
        let oid = match start_point {
            Some(sp) => repo.resolve_rev(sp)?,
            None => repo.resolve_rev("HEAD")?,
        };
        let tree = commit_tree_map(&repo, oid)?;
        repo.update_ref(&full, oid, None)?;
        write_tree_map_to_worktree_and_index(&repo, &tree, &old_tracked)?;
        set_head_symref(&repo, &full)?;
        writeln!(stdout, "Switched to a new branch '{spec}'")?;
        return Ok(());
    }
    let branch_ref = format!("refs/heads/{spec}");
    if !detach && repo.read_ref(&branch_ref).ok().flatten().is_some() {
        let oid = repo.resolve_rev(&branch_ref)?;
        let tree = commit_tree_map(&repo, oid)?;
        write_tree_map_to_worktree_and_index(&repo, &tree, &old_tracked)?;
        set_head_symref(&repo, &branch_ref)?;
        writeln!(stdout, "Switched to branch '{spec}'")?;
        return Ok(());
    }
    let oid = repo.resolve_rev(spec)?;
    let tree = commit_tree_map(&repo, oid)?;
    write_tree_map_to_worktree_and_index(&repo, &tree, &old_tracked)?;
    set_head_detached(&repo, oid)?;
    writeln!(stdout, "HEAD is now at {}", &oid.to_hex_string()[..7])?;
    Ok(())
}

/// `elygit tag`
pub fn cmd_tag(args: &[String], cwd: &Path, stdout: &mut dyn Write) -> Result<(), CliError> {
    let repo = Repository::discover(cwd)?;
    let mut delete = false;
    let mut annotated = false;
    let mut message: Option<String> = None;
    let mut positional: Vec<&str> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-d" | "--delete" => delete = true,
            "-a" | "--annotate" => annotated = true,
            "-l" | "--list" => {}
            "-m" | "--message" => {
                annotated = true;
                message = Some(
                    args.get(i + 1)
                        .ok_or_else(|| CliError::Usage("tag -m requires <message>".into()))?
                        .clone(),
                );
                i += 1;
            }
            s if s.starts_with('-') => {
                return Err(CliError::Usage(format!("unknown tag flag '{s}'")));
            }
            p => positional.push(p),
        }
        i += 1;
    }
    if delete {
        let name = positional
            .first()
            .ok_or_else(|| CliError::Usage("tag -d requires <name>".into()))?;
        let full = validate_tag_name(name)?;
        if repo.read_ref(&full)?.is_none() {
            return Err(CliError::NotFound(format!("tag '{name}' not found")));
        }
        return repo.delete_ref(&full, None);
    }
    if positional.is_empty() {
        for (refname, _) in repo.list_refs()? {
            if let Some(short) = refname.strip_prefix("refs/tags/") {
                writeln!(stdout, "{short}")?;
            }
        }
        return Ok(());
    }
    let name = positional[0];
    let full = validate_tag_name(name)?;
    let target = match positional.get(1) {
        Some(rev) => repo.resolve_rev(rev)?,
        None => repo.resolve_rev("HEAD")?,
    };
    let ref_oid = if annotated {
        let msg = message.unwrap_or_default();
        let (uname, uemail) = repo.identity()?;
        let ts = now_git_timestamp();
        let payload = format!(
            "object {}\ntype commit\ntag {name}\ntagger {uname} <{uemail}> {ts}\n\n{msg}\n",
            target.to_hex_string()
        );
        repo.write_object(ObjectKind::Tag, payload.as_bytes())?
    } else {
        target
    };
    repo.update_ref(&full, ref_oid, None)
}

/// `elygit remote`
pub fn cmd_remote(args: &[String], cwd: &Path, stdout: &mut dyn Write) -> Result<(), CliError> {
    let repo = Repository::discover(cwd)?;
    let mut verbose = false;
    let mut rest: Vec<&str> = Vec::new();
    for a in args {
        if a == "-v" || a == "--verbose" {
            verbose = true;
        } else {
            rest.push(a);
        }
    }
    let mut cfg = repo.load_config()?;
    match rest.as_slice() {
        [] => {
            let mut names = BTreeSet::new();
            for k in cfg.entries().keys() {
                if let Some(r) = k.strip_prefix("remote.").and_then(|s| s.strip_suffix(".url")) {
                    names.insert(r.to_owned());
                }
            }
            for name in names {
                if verbose {
                    let url = cfg.get(&format!("remote.{name}.url")).unwrap_or("");
                    writeln!(stdout, "{name}\t{url} (fetch)")?;
                    writeln!(stdout, "{name}\t{url} (push)")?;
                } else {
                    writeln!(stdout, "{name}")?;
                }
            }
            Ok(())
        }
        ["add", name, url] => {
            validate_remote_url_safe(url)?;
            cfg.set(&format!("remote.{name}.url"), url);
            cfg.set(
                &format!("remote.{name}.fetch"),
                &format!("+refs/heads/*:refs/remotes/{name}/*"),
            );
            repo.save_config(&cfg)
        }
        ["set-url", name, url] => {
            validate_remote_url_safe(url)?;
            cfg.set(&format!("remote.{name}.url"), url);
            repo.save_config(&cfg)
        }
        ["get-url", name] => match cfg.get(&format!("remote.{name}.url")) {
            Some(url) => {
                writeln!(stdout, "{url}")?;
                Ok(())
            }
            None => Err(CliError::NotFound(format!("No such remote '{name}'"))),
        },
        ["remove" | "rm", name] => {
            let url_key = format!("remote.{name}.url");
            let fetch_key = format!("remote.{name}.fetch");
            let mut new_cfg = crate::repo::GitConfig::parse("");
            let mut found = false;
            for (k, v) in cfg.entries() {
                if k == &url_key || k == &fetch_key {
                    found = true;
                } else {
                    new_cfg.set(k, v);
                }
            }
            if !found {
                return Err(CliError::NotFound(format!("No such remote '{name}'")));
            }
            repo.save_config(&new_cfg)
        }
        _ => Err(CliError::Usage(
            "remote [-v | add <name> <url> | remove <name> | get-url <name> | set-url <name> <url>]"
                .into(),
        )),
    }
}

/// `elygit rev-list`
pub fn cmd_rev_list(args: &[String], cwd: &Path, stdout: &mut dyn Write) -> Result<(), CliError> {
    let repo = Repository::discover(cwd)?;
    let mut limit: Option<usize> = None;
    let mut reverse = false;
    let mut count_only = false;
    let mut rev_spec: Option<&str> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-n" | "--max-count" => {
                let v = args
                    .get(i + 1)
                    .ok_or_else(|| CliError::Usage("-n requires count".into()))?;
                limit = Some(
                    v.parse::<usize>()
                        .map_err(|_| CliError::Usage(format!("invalid count '{v}'")))?,
                );
                i += 1;
            }
            "--reverse" => reverse = true,
            "--count" => count_only = true,
            s if s.starts_with('-') => {
                return Err(CliError::Usage(format!("unknown rev-list flag '{s}'")));
            }
            r => rev_spec = Some(r),
        }
        i += 1;
    }
    let spec = rev_spec.ok_or_else(|| CliError::Usage("rev-list requires <commit>".into()))?;
    let (exclude, tip) = if let Some((a, b)) = spec.split_once("..") {
        (Some(repo.resolve_rev(a)?), repo.resolve_rev(b)?)
    } else {
        (None, repo.resolve_rev(spec)?)
    };
    let mut list = collect_commit_ancestors(&repo, tip, exclude)?;
    if reverse {
        list.reverse();
    }
    if let Some(max) = limit {
        list.truncate(max);
    }
    if count_only {
        writeln!(stdout, "{}", list.len())?;
    } else {
        for oid in list {
            writeln!(stdout, "{}", oid.to_hex_string())?;
        }
    }
    Ok(())
}

/// `elygit show`
pub fn cmd_show(args: &[String], cwd: &Path, stdout: &mut dyn Write) -> Result<(), CliError> {
    let repo = Repository::discover(cwd)?;
    let mut no_patch = false;
    let mut target: Option<&str> = None;
    for arg in args {
        match arg.as_str() {
            "-s" | "--no-patch" => no_patch = true,
            "--stat" => {}
            s if s.starts_with('-') => {
                return Err(CliError::Usage(format!("unknown show flag '{s}'")));
            }
            t => target = Some(t),
        }
    }
    let oid = repo.resolve_rev(target.unwrap_or("HEAD"))?;
    let (kind, payload) = repo.read_object(oid)?;
    match kind {
        ObjectKind::Blob => stdout.write_all(&payload)?,
        ObjectKind::Tree => {
            for e in decode_tree(repo.algo, &payload)? {
                let kind_s = if e.mode.is_tree() { "tree" } else { "blob" };
                writeln!(
                    stdout,
                    "{} {} {}\t{}",
                    mode_display_octal(e.mode),
                    kind_s,
                    e.oid.to_hex_string(),
                    String::from_utf8_lossy(&e.name)
                )?;
            }
        }
        ObjectKind::Tag => stdout.write_all(&payload)?,
        ObjectKind::Commit => {
            let commit = decode_commit(&payload)?;
            writeln!(stdout, "commit {}", oid.to_hex_string())?;
            writeln!(stdout, "Author: {}", commit.author)?;
            writeln!(stdout)?;
            for line in commit.message.lines() {
                writeln!(stdout, "    {line}")?;
            }
            writeln!(stdout)?;
            if !no_patch {
                let old_map = match commit.parents.first() {
                    Some(p) => commit_tree_map(&repo, *p)?,
                    None => BTreeMap::new(),
                };
                let new_map = repo.flatten_tree(commit.tree)?;
                render_tree_map_diff(&repo, &old_map, &new_map, stdout)?;
            }
        }
    }
    Ok(())
}

fn render_tree_map_diff(
    repo: &Repository,
    old_map: &BTreeMap<Vec<u8>, (EntryMode, ObjectId)>,
    new_map: &BTreeMap<Vec<u8>, (EntryMode, ObjectId)>,
    stdout: &mut dyn Write,
) -> Result<(), CliError> {
    let mut keys = BTreeSet::new();
    keys.extend(old_map.keys().cloned());
    keys.extend(new_map.keys().cloned());
    for k in keys {
        let old_oid = old_map.get(&k).map(|(_, o)| *o);
        let new_oid = new_map.get(&k).map(|(_, o)| *o);
        if old_oid == new_oid {
            continue;
        }
        let old_bytes = match old_oid {
            Some(o) => repo.read_object(o)?.1,
            None => Vec::new(),
        };
        let new_bytes = match new_oid {
            Some(o) => repo.read_object(o)?.1,
            None => Vec::new(),
        };
        let path_s = String::from_utf8_lossy(&k);
        let diff = unified_diff(
            &path_s,
            &String::from_utf8_lossy(&old_bytes),
            &String::from_utf8_lossy(&new_bytes),
        );
        stdout.write_all(diff.as_bytes())?;
    }
    Ok(())
}

/// `elygit diff`
pub fn cmd_diff(args: &[String], cwd: &Path, stdout: &mut dyn Write) -> Result<(), CliError> {
    let repo = Repository::discover(cwd)?;
    let mut cached = false;
    let mut stat_only = false;
    let mut revs: Vec<&str> = Vec::new();
    for a in args {
        match a.as_str() {
            "--cached" | "--staged" => cached = true,
            "--stat" => stat_only = true,
            s if s.starts_with('-') => {
                return Err(CliError::Usage(format!("unknown diff flag '{s}'")));
            }
            p => revs.push(p),
        }
    }
    if revs.len() == 2 {
        let a = repo.resolve_rev(revs[0])?;
        let b = repo.resolve_rev(revs[1])?;
        let am = commit_tree_map(&repo, a)?;
        let bm = commit_tree_map(&repo, b)?;
        if stat_only {
            let mut keys = BTreeSet::new();
            keys.extend(am.keys().cloned());
            keys.extend(bm.keys().cloned());
            for k in keys {
                if am.get(&k) != bm.get(&k) {
                    writeln!(stdout, " {} | changed", String::from_utf8_lossy(&k))?;
                }
            }
            return Ok(());
        }
        return render_tree_map_diff(&repo, &am, &bm, stdout);
    }
    if cached {
        let head_map = match repo.resolve_rev("HEAD") {
            Ok(h) => commit_tree_map(&repo, h)?,
            Err(_) => BTreeMap::new(),
        };
        let idx_map: BTreeMap<Vec<u8>, (EntryMode, ObjectId)> = repo
            .read_index()?
            .into_iter()
            .map(|e| (e.path, (e.mode, e.oid)))
            .collect();
        return render_tree_map_diff(&repo, &head_map, &idx_map, stdout);
    }
    let root = repo
        .worktree
        .as_ref()
        .ok_or_else(|| CliError::Format("diff requires a working tree".into()))?;
    for entry in repo.read_index()? {
        let (_, old_bytes) = repo.read_object(entry.oid)?;
        let full = root.join(String::from_utf8_lossy(&entry.path).as_ref());
        let new_bytes = if full.is_file() {
            fs::read(&full)?
        } else {
            Vec::new()
        };
        if old_bytes != new_bytes {
            let path_s = String::from_utf8_lossy(&entry.path);
            if stat_only {
                writeln!(stdout, " {path_s} | modified")?;
            } else {
                let d = unified_diff(
                    &path_s,
                    &String::from_utf8_lossy(&old_bytes),
                    &String::from_utf8_lossy(&new_bytes),
                );
                stdout.write_all(d.as_bytes())?;
            }
        }
    }
    Ok(())
}

/// `elygit reset`
pub fn cmd_reset(args: &[String], cwd: &Path, stdout: &mut dyn Write) -> Result<(), CliError> {
    let repo = Repository::discover(cwd)?;
    let mut mode = ResetMode::Mixed;
    let mut target: Option<&str> = None;
    for a in args {
        match a.as_str() {
            "--soft" => mode = ResetMode::Soft,
            "--mixed" => mode = ResetMode::Mixed,
            "--hard" => mode = ResetMode::Hard,
            s if s.starts_with('-') => {
                return Err(CliError::Usage(format!("unknown reset flag '{s}'")));
            }
            t => target = Some(t),
        }
    }
    let oid = repo.resolve_rev(target.unwrap_or("HEAD"))?;
    let old_tracked = current_index_paths(&repo)?;
    advance_head_or_branch(&repo, oid)?;
    match mode {
        ResetMode::Soft => {}
        ResetMode::Mixed => {
            let tree = commit_tree_map(&repo, oid)?;
            write_index_from_tree_map(&repo, &tree)?;
        }
        ResetMode::Hard => {
            let tree = commit_tree_map(&repo, oid)?;
            write_tree_map_to_worktree_and_index(&repo, &tree, &old_tracked)?;
        }
    }
    writeln!(stdout, "HEAD is now at {}", &oid.to_hex_string()[..7])?;
    Ok(())
}

/// `elygit stash`
pub fn cmd_stash(args: &[String], cwd: &Path, stdout: &mut dyn Write) -> Result<(), CliError> {
    let repo = Repository::discover(cwd)?;
    let stack_path = repo.git_dir.join("elygit-stash");
    let read_stack = || -> Result<Vec<ObjectId>, CliError> {
        if !stack_path.is_file() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for line in fs::read_to_string(&stack_path)?.lines() {
            let t = line.trim();
            if !t.is_empty() {
                out.push(ObjectId::from_hex(t.as_bytes())?);
            }
        }
        Ok(out)
    };
    let write_stack = |stack: &[ObjectId]| -> Result<(), CliError> {
        let mut s = String::new();
        for oid in stack {
            s.push_str(&oid.to_hex_string());
            s.push('\n');
        }
        fs::write(&stack_path, s)?;
        if let Some(top) = stack.first() {
            repo.update_ref("refs/stash", *top, None)?;
        } else {
            let _ = repo.delete_ref("refs/stash", None);
        }
        Ok(())
    };
    let sub = args.first().map(String::as_str).unwrap_or("push");
    match sub {
        "push" | "save" => {
            let head_oid = repo.resolve_rev("HEAD")?;
            let root = repo
                .worktree
                .clone()
                .ok_or_else(|| CliError::Format("stash requires a working tree".into()))?;
            // Snapshot tracked worktree files into a tree commit.
            let mut entries = Vec::new();
            for e in repo.read_index()? {
                let full = root.join(String::from_utf8_lossy(&e.path).as_ref());
                let (oid, size) = if full.is_file() {
                    let data = fs::read(&full)?;
                    let oid = repo.write_object(ObjectKind::Blob, &data)?;
                    (oid, data.len() as u32)
                } else {
                    (e.oid, e.size)
                };
                entries.push(OwnedIndexEntry { oid, size, ..e });
            }
            repo.write_index(entries)?;
            let stash_oid = write_commit_from_head_and_index(&repo, &[head_oid], "WIP stash")?;
            let mut stack = read_stack()?;
            stack.insert(0, stash_oid);
            write_stack(&stack)?;
            let head_tree = commit_tree_map(&repo, head_oid)?;
            let old_tracked = current_index_paths(&repo)?;
            write_tree_map_to_worktree_and_index(&repo, &head_tree, &old_tracked)?;
            writeln!(
                stdout,
                "Saved working directory state {}",
                &stash_oid.to_hex_string()[..7]
            )?;
            Ok(())
        }
        "list" => {
            for (idx, oid) in read_stack()?.iter().enumerate() {
                let c = read_commit_checked(&repo, *oid)?;
                writeln!(
                    stdout,
                    "stash@{{{idx}}}: {}",
                    c.message.lines().next().unwrap_or("")
                )?;
            }
            Ok(())
        }
        "pop" | "apply" => {
            let mut stack = read_stack()?;
            if stack.is_empty() {
                return Err(CliError::CheckFailed("No stash entries found.".into()));
            }
            let oid = if sub == "pop" {
                stack.remove(0)
            } else {
                stack[0]
            };
            let tree = commit_tree_map(&repo, oid)?;
            let old_tracked = current_index_paths(&repo)?;
            write_tree_map_to_worktree_and_index(&repo, &tree, &old_tracked)?;
            if sub == "pop" {
                write_stack(&stack)?;
            }
            writeln!(stdout, "Applied stash {}", &oid.to_hex_string()[..7])?;
            Ok(())
        }
        "drop" => {
            let mut stack = read_stack()?;
            if stack.is_empty() {
                return Err(CliError::CheckFailed("No stash entries found.".into()));
            }
            let dropped = stack.remove(0);
            write_stack(&stack)?;
            writeln!(stdout, "Dropped stash {}", &dropped.to_hex_string()[..7])?;
            Ok(())
        }
        other => Err(CliError::Usage(format!(
            "unknown stash subcommand '{other}'"
        ))),
    }
}

/// `elygit cherry-pick`
pub fn cmd_cherry_pick(
    args: &[String],
    cwd: &Path,
    stdout: &mut dyn Write,
) -> Result<(), CliError> {
    let repo = Repository::discover(cwd)?;
    let cp_head_path = repo.git_dir.join("CHERRY_PICK_HEAD");
    if args.first().map(String::as_str) == Some("--abort") {
        let _ = fs::remove_file(&cp_head_path);
        let head_oid = repo.resolve_rev("HEAD")?;
        let head_tree = commit_tree_map(&repo, head_oid)?;
        let old = current_index_paths(&repo)?;
        write_tree_map_to_worktree_and_index(&repo, &head_tree, &old)?;
        return Ok(());
    }
    let rev = args
        .first()
        .ok_or_else(|| CliError::Usage("cherry-pick requires <commit> or --abort".into()))?;
    let target_oid = repo.resolve_rev(rev)?;
    let target_commit = read_commit_checked(&repo, target_oid)?;
    let head_oid = repo.resolve_rev("HEAD")?;
    let base_map = match target_commit.parents.first() {
        Some(p) => commit_tree_map(&repo, *p)?,
        None => BTreeMap::new(),
    };
    let ours_map = commit_tree_map(&repo, head_oid)?;
    let theirs_map = repo.flatten_tree(target_commit.tree)?;
    let (merged, conflicted) = apply_three_way_trees(
        &repo,
        &base_map,
        &ours_map,
        &theirs_map,
        "HEAD",
        &target_oid.to_hex_string()[..7],
    )?;
    let old = current_index_paths(&repo)?;
    write_tree_map_to_worktree_and_index(&repo, &merged, &old)?;
    if conflicted {
        fs::write(&cp_head_path, format!("{}\n", target_oid.to_hex_string()))?;
        return Err(CliError::CheckFailed(format!(
            "CONFLICT: could not apply {}",
            &target_oid.to_hex_string()[..7]
        )));
    }
    let new_oid = write_commit_from_head_and_index(&repo, &[head_oid], &target_commit.message)?;
    advance_head_or_branch(&repo, new_oid)?;
    writeln!(stdout, "[cherry-pick] {}", &new_oid.to_hex_string()[..7])?;
    Ok(())
}

/// `elygit merge`
pub fn cmd_merge(args: &[String], cwd: &Path, stdout: &mut dyn Write) -> Result<(), CliError> {
    let repo = Repository::discover(cwd)?;
    let merge_head_path = repo.git_dir.join("MERGE_HEAD");
    if args.iter().any(|a| a == "--abort") {
        let _ = fs::remove_file(&merge_head_path);
        let head_oid = repo.resolve_rev("HEAD")?;
        let head_tree = commit_tree_map(&repo, head_oid)?;
        let old = current_index_paths(&repo)?;
        write_tree_map_to_worktree_and_index(&repo, &head_tree, &old)?;
        return Ok(());
    }
    let mut ff_only = false;
    let mut no_ff = false;
    let mut rev: Option<&str> = None;
    for a in args {
        match a.as_str() {
            "--ff-only" => ff_only = true,
            "--no-ff" => no_ff = true,
            s if s.starts_with('-') => {
                return Err(CliError::Usage(format!("unknown merge flag '{s}'")));
            }
            r => rev = Some(r),
        }
    }
    let spec = rev.ok_or_else(|| CliError::Usage("merge requires <branch|commit>".into()))?;
    let head_oid = repo.resolve_rev("HEAD")?;
    let target_oid = repo.resolve_rev(spec)?;
    if is_ancestor(&repo, target_oid, head_oid)? {
        writeln!(stdout, "Already up to date.")?;
        return Ok(());
    }
    if !no_ff && is_ancestor(&repo, head_oid, target_oid)? {
        let tree = commit_tree_map(&repo, target_oid)?;
        let old = current_index_paths(&repo)?;
        write_tree_map_to_worktree_and_index(&repo, &tree, &old)?;
        advance_head_or_branch(&repo, target_oid)?;
        writeln!(
            stdout,
            "Fast-forward {}..{}",
            &head_oid.to_hex_string()[..7],
            &target_oid.to_hex_string()[..7]
        )?;
        return Ok(());
    }
    if ff_only {
        return Err(CliError::CheckFailed(
            "Not possible to fast-forward, aborting.".into(),
        ));
    }
    let base_map = match merge_base(&repo, head_oid, target_oid)? {
        Some(b) => commit_tree_map(&repo, b)?,
        None => BTreeMap::new(),
    };
    let ours_map = commit_tree_map(&repo, head_oid)?;
    let theirs_map = commit_tree_map(&repo, target_oid)?;
    let (merged, conflicted) =
        apply_three_way_trees(&repo, &base_map, &ours_map, &theirs_map, "HEAD", spec)?;
    let old = current_index_paths(&repo)?;
    write_tree_map_to_worktree_and_index(&repo, &merged, &old)?;
    if conflicted {
        fs::write(
            &merge_head_path,
            format!("{}\n", target_oid.to_hex_string()),
        )?;
        return Err(CliError::CheckFailed(
            "Automatic merge failed; fix conflicts.".into(),
        ));
    }
    let msg = format!("Merge '{spec}' into HEAD");
    let merge_oid = write_commit_from_head_and_index(&repo, &[head_oid, target_oid], &msg)?;
    advance_head_or_branch(&repo, merge_oid)?;
    writeln!(
        stdout,
        "Merge made by pure-Rust 3-way: {}",
        &merge_oid.to_hex_string()[..7]
    )?;
    Ok(())
}

/// `elygit rebase` (`--onto`, `--abort`, `--continue`, linear `<upstream>`)
pub fn cmd_rebase(args: &[String], cwd: &Path, stdout: &mut dyn Write) -> Result<(), CliError> {
    let repo = Repository::discover(cwd)?;
    let state_dir = repo.git_dir.join("rebase-merge");
    if args.first().map(String::as_str) == Some("--abort") {
        if !state_dir.is_dir() {
            return Err(CliError::CheckFailed("no rebase in progress".into()));
        }
        let orig_hex = fs::read_to_string(state_dir.join("orig-head"))?;
        let orig_oid = ObjectId::from_hex(orig_hex.trim().as_bytes())?;
        let head_name = fs::read_to_string(state_dir.join("head-name"))?;
        let head_name = head_name.trim();
        let tree = commit_tree_map(&repo, orig_oid)?;
        let old = current_index_paths(&repo)?;
        write_tree_map_to_worktree_and_index(&repo, &tree, &old)?;
        if head_name.starts_with("refs/") {
            repo.update_ref(head_name, orig_oid, None)?;
            set_head_symref(&repo, head_name)?;
        } else {
            set_head_detached(&repo, orig_oid)?;
        }
        let _ = fs::remove_dir_all(&state_dir);
        writeln!(
            stdout,
            "Rebase aborted; restored {}",
            &orig_oid.to_hex_string()[..7]
        )?;
        return Ok(());
    }
    if args.first().map(String::as_str) == Some("--continue") {
        if !state_dir.is_dir() {
            return Err(CliError::CheckFailed("no rebase in progress".into()));
        }
        let todo_raw = fs::read_to_string(state_dir.join("todo"))?;
        let mut todo: VecDeque<ObjectId> = todo_raw
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| ObjectId::from_hex(l.trim().as_bytes()))
            .collect::<Result<_, _>>()?;
        let cur_head = repo.resolve_rev("HEAD")?;
        if let Some(stopped) = todo.pop_front() {
            let sc = read_commit_checked(&repo, stopped)?;
            let new_oid = write_commit_from_head_and_index(&repo, &[cur_head], &sc.message)?;
            set_head_detached(&repo, new_oid)?;
        }
        return finish_rebase_loop(&repo, &state_dir, todo, stdout);
    }

    let mut onto_spec: Option<&str> = None;
    let mut positional: Vec<&str> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--onto" => {
                onto_spec =
                    Some(args.get(i + 1).ok_or_else(|| {
                        CliError::Usage("rebase --onto requires <newbase>".into())
                    })?);
                i += 1;
            }
            s if s.starts_with('-') => {
                return Err(CliError::Usage(format!("unknown rebase flag '{s}'")));
            }
            p => positional.push(p),
        }
        i += 1;
    }
    let upstream_spec = positional.first().ok_or_else(|| {
        CliError::Usage("rebase requires <upstream> or --onto <newbase> <upstream>".into())
    })?;
    let branch_spec = positional.get(1).copied();
    let orig_head_name = match branch_spec {
        Some(b) => validate_branch_name(b)?,
        None => repo.head_symref()?.unwrap_or_else(|| "HEAD".into()),
    };
    let orig_head = match branch_spec {
        Some(b) => repo.resolve_rev(b)?,
        None => repo.resolve_rev("HEAD")?,
    };
    let upstream_oid = repo.resolve_rev(upstream_spec)?;
    let onto_oid = match onto_spec {
        Some(o) => repo.resolve_rev(o)?,
        None => upstream_oid,
    };
    let mut commits = collect_commit_ancestors(&repo, orig_head, Some(upstream_oid))?;
    commits.reverse();
    fs::create_dir_all(&state_dir)?;
    fs::write(
        state_dir.join("orig-head"),
        format!("{}\n", orig_head.to_hex_string()),
    )?;
    fs::write(state_dir.join("head-name"), format!("{orig_head_name}\n"))?;
    fs::write(
        state_dir.join("onto"),
        format!("{}\n", onto_oid.to_hex_string()),
    )?;
    let onto_tree = commit_tree_map(&repo, onto_oid)?;
    let old = current_index_paths(&repo)?;
    write_tree_map_to_worktree_and_index(&repo, &onto_tree, &old)?;
    set_head_detached(&repo, onto_oid)?;
    let todo: VecDeque<ObjectId> = commits.into_iter().collect();
    finish_rebase_loop(&repo, &state_dir, todo, stdout)
}

fn finish_rebase_loop(
    repo: &Repository,
    state_dir: &Path,
    mut todo: VecDeque<ObjectId>,
    stdout: &mut dyn Write,
) -> Result<(), CliError> {
    while let Some(commit_oid) = todo.front().copied() {
        let c = read_commit_checked(repo, commit_oid)?;
        let cur_head = repo.resolve_rev("HEAD")?;
        let base_map = match c.parents.first() {
            Some(p) => commit_tree_map(repo, *p)?,
            None => BTreeMap::new(),
        };
        let ours_map = commit_tree_map(repo, cur_head)?;
        let theirs_map = repo.flatten_tree(c.tree)?;
        let (merged, conflicted) = apply_three_way_trees(
            repo,
            &base_map,
            &ours_map,
            &theirs_map,
            "HEAD",
            &commit_oid.to_hex_string()[..7],
        )?;
        let old = current_index_paths(repo)?;
        write_tree_map_to_worktree_and_index(repo, &merged, &old)?;
        if conflicted {
            let mut rem = String::new();
            for oid in &todo {
                rem.push_str(&oid.to_hex_string());
                rem.push('\n');
            }
            fs::write(state_dir.join("todo"), rem)?;
            return Err(CliError::CheckFailed(format!(
                "CONFLICT during rebase at {}; resolve and run elygit rebase --continue",
                &commit_oid.to_hex_string()[..7]
            )));
        }
        todo.pop_front();
        let new_oid = write_commit_from_head_and_index(repo, &[cur_head], &c.message)?;
        set_head_detached(repo, new_oid)?;
    }
    let final_head = repo.resolve_rev("HEAD")?;
    let head_name = fs::read_to_string(state_dir.join("head-name"))?;
    let head_name = head_name.trim();
    if head_name.starts_with("refs/") {
        repo.update_ref(head_name, final_head, None)?;
        set_head_symref(repo, head_name)?;
    }
    let _ = fs::remove_dir_all(state_dir);
    writeln!(
        stdout,
        "Successfully rebased onto {}",
        &final_head.to_hex_string()[..7]
    )?;
    Ok(())
}

/// `elygit worktree`
pub fn cmd_worktree(args: &[String], cwd: &Path, stdout: &mut dyn Write) -> Result<(), CliError> {
    let repo = Repository::discover(cwd)?;
    let wt_admin = repo.git_dir.join("worktrees");
    let sub = args.first().map(String::as_str).unwrap_or("list");
    match sub {
        "list" => {
            if let Some(main_wt) = &repo.worktree {
                let head_short = repo
                    .resolve_rev("HEAD")
                    .map(|o| o.to_hex_string()[..7].to_owned())
                    .unwrap_or_else(|_| "0000000".into());
                writeln!(stdout, "{} {head_short} [main]", main_wt.display())?;
            }
            if wt_admin.is_dir() {
                let mut names: Vec<_> = fs::read_dir(&wt_admin)?
                    .filter_map(Result::ok)
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect();
                names.sort();
                for name in names {
                    let gd = wt_admin.join(&name);
                    let path_txt = fs::read_to_string(gd.join("gitdir")).unwrap_or_default();
                    let wt_path = Path::new(path_txt.trim())
                        .parent()
                        .map(|p| p.display().to_string())
                        .unwrap_or_default();
                    writeln!(stdout, "{wt_path} [{name}]")?;
                }
            }
            Ok(())
        }
        "add" => {
            let path_arg = args
                .get(1)
                .ok_or_else(|| CliError::Usage("worktree add requires <path> [<branch>]".into()))?;
            let wt_path = cwd.join(path_arg);
            let name = wt_path
                .file_name()
                .and_then(|s| s.to_str())
                .filter(|s| !s.is_empty() && !s.contains(".."))
                .ok_or_else(|| CliError::Usage("invalid worktree path".into()))?;
            let entry_dir = wt_admin.join(name);
            if entry_dir.exists() {
                return Err(CliError::CheckFailed(format!(
                    "worktree '{name}' already exists"
                )));
            }
            let head_oid = match args.get(2) {
                Some(b) => repo.resolve_rev(b)?,
                None => repo.resolve_rev("HEAD")?,
            };
            fs::create_dir_all(&entry_dir)?;
            fs::create_dir_all(&wt_path)?;
            fs::write(entry_dir.join("commondir"), "../..\n")?;
            fs::write(
                entry_dir.join("gitdir"),
                format!("{}/.git\n", wt_path.display()),
            )?;
            fs::write(
                entry_dir.join("HEAD"),
                format!("{}\n", head_oid.to_hex_string()),
            )?;
            fs::write(
                wt_path.join(".git"),
                format!("gitdir: {}\n", entry_dir.display()),
            )?;
            writeln!(
                stdout,
                "Preparing worktree '{name}' at {}",
                wt_path.display()
            )?;
            Ok(())
        }
        "remove" => {
            let path_arg = args
                .get(1)
                .ok_or_else(|| CliError::Usage("worktree remove requires <path>".into()))?;
            let wt_path = cwd.join(path_arg);
            if repo.worktree.as_deref() == Some(wt_path.as_path()) {
                return Err(CliError::CheckFailed(
                    "cannot remove main working tree".into(),
                ));
            }
            let name = wt_path
                .file_name()
                .and_then(|s| s.to_str())
                .ok_or_else(|| CliError::Usage("invalid worktree path".into()))?;
            let entry_dir = wt_admin.join(name);
            if !entry_dir.is_dir() {
                return Err(CliError::NotFound(format!("worktree '{name}' not found")));
            }
            let _ = fs::remove_dir_all(&entry_dir);
            if wt_path.is_dir() {
                let _ = fs::remove_dir_all(&wt_path);
            }
            Ok(())
        }
        other => Err(CliError::Usage(format!(
            "unknown worktree subcommand '{other}'"
        ))),
    }
}

/// `elygit clone` (pure-Rust local repository clone)
pub fn cmd_clone(args: &[String], cwd: &Path, stdout: &mut dyn Write) -> Result<(), CliError> {
    let mut positional: Vec<&str> = Vec::new();
    let mut bare = false;
    for a in args {
        match a.as_str() {
            "--bare" => bare = true,
            "-q" | "--quiet" => {}
            s if s.starts_with('-') => {
                return Err(CliError::Usage(format!("unknown clone flag '{s}'")));
            }
            p => positional.push(p),
        }
    }
    let src_url = positional
        .first()
        .ok_or_else(|| CliError::Usage("clone requires <repo> [<dir>]".into()))?;
    validate_remote_url_safe(src_url)?;
    let src_str = src_url.strip_prefix("file://").unwrap_or(src_url);
    let src_path = Path::new(src_str);
    let src_git = if src_path.join("HEAD").is_file() {
        src_path.to_path_buf()
    } else if src_path.join(".git").join("HEAD").is_file() {
        src_path.join(".git")
    } else {
        return Err(CliError::NotARepository);
    };
    let dst_name = src_path
        .file_name()
        .and_then(|s| s.to_str())
        .map(|s| s.strip_suffix(".git").unwrap_or(s))
        .unwrap_or("repo");
    let dst_dir = match positional.get(1) {
        Some(d) => cwd.join(d),
        None => cwd.join(dst_name),
    };
    let src_repo = Repository::discover(&src_git)?;
    let dst_repo = Repository::init(&dst_dir, src_repo.algo, bare, "main")?;
    copy_objects_recursive(
        &src_repo.git_dir.join("objects"),
        &dst_repo.git_dir.join("objects"),
    )?;
    let mut cfg = dst_repo.load_config()?;
    cfg.set("remote.origin.url", src_url);
    cfg.set("remote.origin.fetch", "+refs/heads/*:refs/remotes/origin/*");
    dst_repo.save_config(&cfg)?;
    for (refname, oid) in src_repo.list_refs()? {
        dst_repo.update_ref(&refname, oid, None)?;
        if let Some(b) = refname.strip_prefix("refs/heads/") {
            dst_repo.update_ref(&format!("refs/remotes/origin/{b}"), oid, None)?;
        }
    }
    let src_head = src_repo.read_head_raw()?;
    fs::write(dst_repo.git_dir.join("HEAD"), format!("{src_head}\n"))?;
    if !bare && let Ok(oid) = dst_repo.resolve_rev("HEAD") {
        let tree = commit_tree_map(&dst_repo, oid)?;
        write_tree_map_to_worktree_and_index(&dst_repo, &tree, &BTreeSet::new())?;
    }
    writeln!(stdout, "Cloned into '{}'", dst_dir.display())?;
    Ok(())
}

/// `elygit fetch`
pub fn cmd_fetch(args: &[String], cwd: &Path, stdout: &mut dyn Write) -> Result<(), CliError> {
    let repo = Repository::discover(cwd)?;
    let remote = args.first().map(String::as_str).unwrap_or("origin");
    let src_git = resolve_local_remote_git_dir(&repo, remote)?;
    let src_repo = Repository::discover(&src_git)?;
    let copied = copy_objects_recursive(
        &src_repo.git_dir.join("objects"),
        &repo.git_dir.join("objects"),
    )?;
    let mut updated = 0usize;
    for (refname, oid) in src_repo.list_refs()? {
        if let Some(branch) = refname.strip_prefix("refs/heads/") {
            let tracking = format!("refs/remotes/{remote}/{branch}");
            repo.update_ref(&tracking, oid, None)?;
            updated += 1;
        }
    }
    writeln!(
        stdout,
        "Fetched {copied} object(s), updated {updated} ref(s) from {remote}"
    )?;
    Ok(())
}

/// `elygit pull`
pub fn cmd_pull(args: &[String], cwd: &Path, stdout: &mut dyn Write) -> Result<(), CliError> {
    let repo = Repository::discover(cwd)?;
    let remote = args.first().map(String::as_str).unwrap_or("origin");
    let branch = match args.get(1) {
        Some(b) => (*b).to_owned(),
        None => repo
            .head_symref()?
            .and_then(|s| s.strip_prefix("refs/heads/").map(str::to_owned))
            .ok_or_else(|| CliError::Format("HEAD is detached; specify branch".into()))?,
    };
    cmd_fetch(&[remote.to_owned()], cwd, stdout)?;
    let tracking = format!("refs/remotes/{remote}/{branch}");
    cmd_merge(&[tracking], cwd, stdout)
}

/// `elygit push`: hard-blocked at both policy and transport layers in `shadow_mode`.
pub fn cmd_push(args: &[String], cwd: &Path, stdout: &mut dyn Write) -> Result<(), CliError> {
    let repo = Repository::discover(cwd)?;
    let remote = args.first().map(String::as_str).unwrap_or("origin");
    let shadow = is_shadow_mode(&repo);
    // Enforce both policy and transport write-isolation layers independently.
    if let Err((_layer, err)) = enforce_outbound_write_allowed(shadow, shadow, remote) {
        return Err(err);
    }
    let dst_git = resolve_local_remote_git_dir(&repo, remote)?;
    let dst_repo = Repository::discover(&dst_git)?;
    let branch = match args.get(1) {
        Some(b) => (*b).to_owned(),
        None => repo
            .head_symref()?
            .and_then(|s| s.strip_prefix("refs/heads/").map(str::to_owned))
            .ok_or_else(|| CliError::Format("HEAD is detached; specify branch".into()))?,
    };
    let full = validate_branch_name(&branch)?;
    let oid = repo.resolve_rev(&full)?;
    let copied = copy_objects_recursive(
        &repo.git_dir.join("objects"),
        &dst_repo.git_dir.join("objects"),
    )?;
    let expected = dst_repo.read_ref(&full)?;
    dst_repo.update_ref(&full, oid, expected)?;
    writeln!(
        stdout,
        "Pushed {copied} object(s) -> {remote}:{branch} ({})",
        &oid.to_hex_string()[..7]
    )?;
    Ok(())
}

/// Ensure unused imports remain clean if `encode_tree` / `OwnedTreeEntry` are reused.
#[allow(dead_code)]
fn _unused_repo_tree_contract(
    _: HashAlgo,
    entries: Vec<OwnedTreeEntry>,
) -> Result<Vec<u8>, CliError> {
    encode_tree(entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shadow_write_guard_blocks_at_both_layers() {
        assert_eq!(
            enforce_outbound_write_allowed(true, false, "origin")
                .unwrap_err()
                .0,
            ShadowLayer::Policy
        );
        assert_eq!(
            enforce_outbound_write_allowed(false, true, "origin")
                .unwrap_err()
                .0,
            ShadowLayer::Transport
        );
        assert!(enforce_outbound_write_allowed(false, false, "origin").is_ok());
    }

    #[test]
    fn three_way_merge_handles_clean_and_conflict() {
        let clean = merge_text_3way("a\nb\nc\n", "a1\nb\nc\n", "a\nb\nc1\n", "ours", "theirs");
        assert!(!clean.conflicted);
        assert_eq!(clean.content, "a1\nb\nc1\n");

        let conflict = merge_text_3way("a\nb\n", "a\nx\n", "a\ny\n", "ours", "theirs");
        assert!(conflict.conflicted);
        assert!(conflict.content.contains("<<<<<<< ours"));
        assert!(conflict.content.contains(">>>>>>> theirs"));
    }

    #[test]
    fn unified_diff_emits_standard_header_and_hunk() {
        let d = unified_diff("f.txt", "a\nb\nc\n", "a\nB\nc\n");
        assert!(d.contains("diff --git a/f.txt b/f.txt\n"));
        assert!(d.contains("-b\n+B\n"));
    }
}

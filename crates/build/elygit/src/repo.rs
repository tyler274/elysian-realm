// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Pure-Rust Git repository storage built directly on [`elygit_core`].
//!
//! Handles repository initialization and discovery, SHA-1 / SHA-256 loose
//! object storage, tree and commit codecs, atomic `.lock` ref transactions,
//! Git Index v2 read/write, local INI config storage, and [`IndexLockFence`].

use crate::CliError;
use crate::signing::{embed_gpgsig, sign_commit_ssh};
use crate::zlib::{zlib_compress_stored_parts, zlib_decompress};
use elygit_core::fsck::{EntryMode, TreeEntry, git_tree_entry_cmp, validate_tree_entries};
use elygit_core::object::{
    HashAlgo, ObjectId, ObjectKind, format_object_header_into, parse_object_frame,
};
use elygit_core::pack_index::{
    INDEX_HEADER_SIZE, INDEX_MAGIC, IndexEntry, parse_index_header, validate_index_entries,
};
use elygit_core::refs::validate_refname;
use sha1::Digest as _;
use sha2::Digest as _;
use ssh_key::PrivateKey;
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicBool, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicBool, Ordering};

/// Lock-free single-owner fence guarding `.git/index.lock` updates.
pub struct IndexLockFence {
    locked: AtomicBool,
}

impl IndexLockFence {
    /// Creates an unlocked fence.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            locked: AtomicBool::new(false),
        }
    }

    /// Creates an unlocked fence under Loom execution.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            locked: AtomicBool::new(false),
        }
    }

    /// Attempts to acquire the index lock without blocking.
    pub fn try_acquire(&self) -> bool {
        self.locked
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    /// Releases the index lock.
    pub fn release(&self) {
        self.locked.store(false, Ordering::Release);
    }

    /// Returns `true` if the lock is currently held.
    #[must_use]
    pub fn is_locked(&self) -> bool {
        self.locked.load(Ordering::Acquire)
    }
}

impl Default for IndexLockFence {
    fn default() -> Self {
        Self::new()
    }
}

/// Owned tree entry parsed from or serialized to a Git tree object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnedTreeEntry {
    /// Validated Git octal mode.
    pub mode: EntryMode,
    /// Single path component bytes.
    pub name: Vec<u8>,
    /// Referenced object ID.
    pub oid: ObjectId,
}

/// Parsed Git commit object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedCommit {
    /// Root tree object ID.
    pub tree: ObjectId,
    /// Parent commit object IDs in header order.
    pub parents: Vec<ObjectId>,
    /// Author header line value (`Name <email> timestamp tz`).
    pub author: String,
    /// Committer header line value (`Name <email> timestamp tz`).
    pub committer: String,
    /// Commit message body.
    pub message: String,
    /// Optional embedded `gpgsig` OpenSSH signature PEM.
    pub gpgsig: Option<String>,
}

/// Owned Git Index v2 entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnedIndexEntry {
    /// Repository-relative POSIX path bytes.
    pub path: Vec<u8>,
    /// File mode (`Blob`, `Exec`, `Symlink`, or `Gitlink`).
    pub mode: EntryMode,
    /// Conflict stage (`0..=3`).
    pub stage: u8,
    /// Indexed blob/gitlink object ID.
    pub oid: ObjectId,
    /// File size truncated to `u32` (per Git index v2 format).
    pub size: u32,
}

/// Returns the canonical Git tree octal mode bytes without leading zeros.
#[must_use]
pub const fn mode_tree_octal(mode: EntryMode) -> &'static [u8] {
    match mode {
        EntryMode::Tree => b"40000",
        EntryMode::Blob => b"100644",
        EntryMode::Exec => b"100755",
        EntryMode::Symlink => b"120000",
        EntryMode::Gitlink => b"160000",
    }
}

/// Returns the canonical 6-digit Git `ls-tree` octal mode string.
#[must_use]
pub const fn mode_display_octal(mode: EntryMode) -> &'static str {
    match mode {
        EntryMode::Tree => "040000",
        EntryMode::Blob => "100644",
        EntryMode::Exec => "100755",
        EntryMode::Symlink => "120000",
        EntryMode::Gitlink => "160000",
    }
}

/// Returns the numeric POSIX/Git mode bits stored in Index v2 entries.
#[must_use]
pub const fn mode_u32(mode: EntryMode) -> u32 {
    match mode {
        EntryMode::Tree => 0o040000,
        EntryMode::Blob => 0o100644,
        EntryMode::Exec => 0o100755,
        EntryMode::Symlink => 0o120000,
        EntryMode::Gitlink => 0o160000,
    }
}

/// Computes the raw SHA-1 or SHA-256 digest of a Git object frame.
#[must_use]
pub fn hash_raw_bytes(algo: HashAlgo, data: &[u8]) -> ObjectId {
    match algo {
        HashAlgo::Sha1 => {
            let mut h = sha1::Sha1::new();
            h.update(data);
            let out: [u8; 20] = h.finalize().into();
            ObjectId::Sha1(out)
        }
        HashAlgo::Sha256 => {
            let mut h = sha2::Sha256::new();
            h.update(data);
            let out: [u8; 32] = h.finalize().into();
            ObjectId::Sha256(out)
        }
    }
}

/// Computes the raw SHA-1 or SHA-256 digest of `part_a || part_b` without
/// allocating an intermediate contiguous buffer.
fn hash_raw_parts(algo: HashAlgo, part_a: &[u8], part_b: &[u8]) -> ObjectId {
    match algo {
        HashAlgo::Sha1 => {
            let mut h = sha1::Sha1::new();
            h.update(part_a);
            h.update(part_b);
            let out: [u8; 20] = h.finalize().into();
            ObjectId::Sha1(out)
        }
        HashAlgo::Sha256 => {
            let mut h = sha2::Sha256::new();
            h.update(part_a);
            h.update(part_b);
            let out: [u8; 32] = h.finalize().into();
            ObjectId::Sha256(out)
        }
    }
}

/// Computes the canonical Git [`ObjectId`] for `kind` and `payload`.
#[must_use]
pub fn hash_object(algo: HashAlgo, kind: ObjectKind, payload: &[u8]) -> (ObjectId, Vec<u8>) {
    let mut hdr = [0u8; 32];
    let n = format_object_header_into(kind, payload.len() as u64, &mut hdr);
    let mut frame = Vec::with_capacity(n + payload.len());
    frame.extend_from_slice(&hdr[..n]);
    frame.extend_from_slice(payload);
    let oid = hash_raw_bytes(algo, &frame);
    (oid, frame)
}

/// Encodes validated tree entries into canonical Git binary tree object bytes.
pub fn encode_tree(mut entries: Vec<OwnedTreeEntry>) -> Result<Vec<u8>, CliError> {
    entries
        .sort_by(|a, b| git_tree_entry_cmp(&a.name, a.mode.is_tree(), &b.name, b.mode.is_tree()));
    let mut total_bytes = 0usize;
    let borrowed: Vec<TreeEntry<'_>> = entries
        .iter()
        .map(|e| {
            total_bytes += 8 + e.name.len() + e.oid.as_bytes().len();
            TreeEntry {
                mode: e.mode,
                name: &e.name,
                oid: e.oid,
            }
        })
        .collect();
    validate_tree_entries(&borrowed)?;

    let mut out = Vec::with_capacity(total_bytes);
    for entry in &entries {
        out.extend_from_slice(mode_tree_octal(entry.mode));
        out.push(b' ');
        out.extend_from_slice(&entry.name);
        out.push(0);
        out.extend_from_slice(entry.oid.as_bytes());
    }
    Ok(out)
}

/// Parses and strictly validates a raw Git binary tree object payload.
pub fn decode_tree(algo: HashAlgo, payload: &[u8]) -> Result<Vec<OwnedTreeEntry>, CliError> {
    let oid_len = algo.digest_len();
    let mut entries = Vec::with_capacity((payload.len() / (oid_len + 8)).min(1_048_576));
    let mut pos = 0usize;
    while pos < payload.len() {
        let sp = payload[pos..]
            .iter()
            .position(|&b| b == b' ')
            .ok_or_else(|| CliError::Format("corrupt tree: missing mode separator".into()))?;
        let mode = EntryMode::from_octal_bytes(&payload[pos..pos + sp])?;
        pos += sp + 1;
        let nul = payload[pos..]
            .iter()
            .position(|&b| b == 0)
            .ok_or_else(|| CliError::Format("corrupt tree: missing name NUL".into()))?;
        let name = payload[pos..pos + nul].to_vec();
        pos += nul + 1;
        if pos + oid_len > payload.len() {
            return Err(CliError::Format("corrupt tree: truncated oid".into()));
        }
        let oid = ObjectId::from_bytes(&payload[pos..pos + oid_len])?;
        pos += oid_len;
        entries.push(OwnedTreeEntry { mode, name, oid });
    }
    let borrowed: Vec<TreeEntry<'_>> = entries
        .iter()
        .map(|e| TreeEntry {
            mode: e.mode,
            name: &e.name,
            oid: e.oid,
        })
        .collect();
    validate_tree_entries(&borrowed)?;
    Ok(entries)
}

/// Parses raw Git commit object bytes.
pub fn decode_commit(payload: &[u8]) -> Result<ParsedCommit, CliError> {
    let (gpgsig, unsigned) = crate::signing::extract_gpgsig_and_payload(payload);
    let text = std::str::from_utf8(&unsigned)
        .map_err(|_| CliError::Format("commit object is not valid UTF-8".into()))?;
    let (headers, message) = text
        .split_once("\n\n")
        .ok_or_else(|| CliError::Format("commit object missing blank line".into()))?;

    let mut tree: Option<ObjectId> = None;
    let mut parents = Vec::new();
    let mut author = String::new();
    let mut committer = String::new();

    for line in headers.lines() {
        if let Some(rest) = line.strip_prefix("tree ") {
            tree = Some(ObjectId::from_hex(rest.as_bytes())?);
        } else if let Some(rest) = line.strip_prefix("parent ") {
            parents.push(ObjectId::from_hex(rest.as_bytes())?);
        } else if let Some(rest) = line.strip_prefix("author ") {
            author = rest.to_owned();
        } else if let Some(rest) = line.strip_prefix("committer ") {
            committer = rest.to_owned();
        }
    }

    Ok(ParsedCommit {
        tree: tree.ok_or_else(|| CliError::Format("commit missing tree header".into()))?,
        parents,
        author,
        committer,
        message: message.to_owned(),
        gpgsig,
    })
}

/// Formats an unsigned Git commit object payload.
#[must_use]
pub fn format_commit_unsigned(
    tree: ObjectId,
    parents: &[ObjectId],
    author: &str,
    committer: &str,
    message: &str,
) -> Vec<u8> {
    let est = 128 + parents.len() * 72 + author.len() + committer.len() + message.len();
    let mut out = String::with_capacity(est);
    let mut hex_buf = [0u8; elygit_core::object::SHA256_LEN * 2];
    out.push_str("tree ");
    let n = tree.to_hex_into(&mut hex_buf);
    out.push_str(core::str::from_utf8(&hex_buf[..n]).expect("hex is ASCII"));
    out.push('\n');
    for parent in parents {
        out.push_str("parent ");
        let n = parent.to_hex_into(&mut hex_buf);
        out.push_str(core::str::from_utf8(&hex_buf[..n]).expect("hex is ASCII"));
        out.push('\n');
    }
    out.push_str("author ");
    out.push_str(author);
    out.push('\n');
    out.push_str("committer ");
    out.push_str(committer);
    out.push('\n');
    out.push('\n');
    out.push_str(message);
    if !message.ends_with('\n') {
        out.push('\n');
    }
    out.into_bytes()
}

/// Returns current UNIX epoch seconds as a formatted Git timestamp (`"<secs> +0000"`).
#[must_use]
pub fn now_git_timestamp() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    format!("{secs} +0000")
}

/// Parsed local INI Git config table mapping `"section.key"` (lowercased) to value.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GitConfig {
    entries: BTreeMap<String, String>,
}

impl GitConfig {
    /// Parses a minimal Git INI config file.
    #[must_use]
    pub fn parse(content: &str) -> Self {
        let mut entries = BTreeMap::new();
        let mut section = String::new();
        for raw_line in content.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            if let Some(inner) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                let inner = inner.trim();
                if let Some((sec, sub)) = inner.split_once(' ') {
                    let sub = sub.trim().trim_matches('"');
                    section = format!("{}.{sub}", sec.to_ascii_lowercase());
                } else {
                    section = inner.to_ascii_lowercase();
                }
                continue;
            }
            if let Some((k, v)) = line.split_once('=') {
                let key = format!("{section}.{}", k.trim().to_ascii_lowercase());
                entries.insert(key, v.trim().to_owned());
            }
        }
        Self { entries }
    }

    /// Reads a config value (case-insensitive key lookup).
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&str> {
        self.entries
            .get(&key.to_ascii_lowercase())
            .map(String::as_str)
    }

    /// Sets a config value (`section.key` or `section.subsection.key`).
    pub fn set(&mut self, key: &str, value: &str) {
        self.entries
            .insert(key.to_ascii_lowercase(), value.to_owned());
    }

    /// Returns all entries in sorted key order.
    #[must_use]
    pub fn entries(&self) -> &BTreeMap<String, String> {
        &self.entries
    }

    /// Renders this config table back to canonical Git INI syntax.
    #[must_use]
    pub fn render(&self) -> String {
        let mut by_section: BTreeMap<String, Vec<(&str, &str)>> = BTreeMap::new();
        for (full_key, val) in &self.entries {
            if let Some((sec, k)) = full_key.rsplit_once('.') {
                by_section
                    .entry(sec.to_owned())
                    .or_default()
                    .push((k, val.as_str()));
            }
        }
        let mut out = String::new();
        for (sec, kvs) in by_section {
            if let Some((base, sub)) = sec.split_once('.') {
                out.push_str(&format!("[{base} \"{sub}\"]\n"));
            } else {
                out.push_str(&format!("[{sec}]\n"));
            }
            for (k, v) in kvs {
                out.push_str(&format!("\t{k} = {v}\n"));
            }
        }
        out
    }
}

/// Handle to a discovered or initialized Git repository on disk.
#[derive(Clone, Debug)]
pub struct Repository {
    /// Working tree root (`None` for bare repositories).
    pub worktree: Option<PathBuf>,
    /// Path to the `.git` directory (or bare repository directory).
    pub git_dir: PathBuf,
    /// Repository object hash algorithm (`Sha1` or `Sha256`).
    pub algo: HashAlgo,
}

impl Repository {
    /// Initializes a new Git repository at `path`.
    pub fn init(
        path: &Path,
        algo: HashAlgo,
        bare: bool,
        initial_branch: &str,
    ) -> Result<Self, CliError> {
        let branch_ref = format!("refs/heads/{initial_branch}");
        validate_refname(&branch_ref)?;

        let git_dir = if bare {
            path.to_path_buf()
        } else {
            path.join(".git")
        };
        fs::create_dir_all(git_dir.join("objects/info"))?;
        fs::create_dir_all(git_dir.join("objects/pack"))?;
        fs::create_dir_all(git_dir.join("refs/heads"))?;
        fs::create_dir_all(git_dir.join("refs/tags"))?;

        atomic_write_file(
            &git_dir.join("HEAD"),
            format!("ref: {branch_ref}\n").as_bytes(),
        )?;

        let mut cfg = GitConfig::default();
        match algo {
            HashAlgo::Sha1 => {
                cfg.set("core.repositoryformatversion", "0");
            }
            HashAlgo::Sha256 => {
                cfg.set("core.repositoryformatversion", "1");
                cfg.set("extensions.objectformat", "sha256");
            }
        }
        cfg.set("core.filemode", "true");
        cfg.set("core.bare", if bare { "true" } else { "false" });
        atomic_write_file(&git_dir.join("config"), cfg.render().as_bytes())?;

        Ok(Self {
            worktree: if bare { None } else { Some(path.to_path_buf()) },
            git_dir,
            algo,
        })
    }

    /// Discovers the enclosing Git repository starting at `start`.
    pub fn discover(start: &Path) -> Result<Self, CliError> {
        let mut dir = start.to_path_buf();
        loop {
            let dotgit = dir.join(".git");
            if dotgit.is_dir() {
                let algo = detect_hash_algo(&dotgit)?;
                return Ok(Self {
                    worktree: Some(dir),
                    git_dir: dotgit,
                    algo,
                });
            }
            if dir.join("HEAD").is_file() && dir.join("objects").is_dir() {
                let algo = detect_hash_algo(&dir)?;
                return Ok(Self {
                    worktree: None,
                    git_dir: dir,
                    algo,
                });
            }
            if !dir.pop() {
                return Err(CliError::NotARepository);
            }
        }
    }

    /// Reads the local `.git/config` file.
    pub fn load_config(&self) -> Result<GitConfig, CliError> {
        let path = self.git_dir.join("config");
        if !path.is_file() {
            return Ok(GitConfig::default());
        }
        Ok(GitConfig::parse(&fs::read_to_string(path)?))
    }

    /// Writes the local `.git/config` file atomically via `.lock` + rename.
    pub fn save_config(&self, cfg: &GitConfig) -> Result<(), CliError> {
        atomic_write_file(&self.git_dir.join("config"), cfg.render().as_bytes())
    }

    /// Returns the filesystem path for a loose object ID.
    #[must_use]
    pub fn loose_object_path(&self, oid: ObjectId) -> PathBuf {
        let hex = oid.to_hex_string();
        self.git_dir.join("objects").join(&hex[..2]).join(&hex[2..])
    }

    /// Writes a loose object atomically and returns its [`ObjectId`].
    pub fn write_object(&self, kind: ObjectKind, payload: &[u8]) -> Result<ObjectId, CliError> {
        let mut hdr = [0u8; 32];
        let hdr_len = format_object_header_into(kind, payload.len() as u64, &mut hdr);
        let oid = hash_raw_parts(self.algo, &hdr[..hdr_len], payload);
        let obj_path = self.loose_object_path(oid);
        if obj_path.is_file() {
            return Ok(oid);
        }
        if let Some(parent) = obj_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let compressed = zlib_compress_stored_parts(&hdr[..hdr_len], payload);
        atomic_write_file(&obj_path, &compressed)?;
        Ok(oid)
    }

    /// Reads, decompresses, parses, and digest-verifies a loose object.
    pub fn read_object(&self, oid: ObjectId) -> Result<(ObjectKind, Vec<u8>), CliError> {
        let obj_path = self.loose_object_path(oid);
        if !obj_path.is_file() {
            return Err(CliError::NotFound(format!(
                "object {} not found",
                oid.to_hex_string()
            )));
        }
        let compressed = fs::read(obj_path)?;
        let mut frame = zlib_decompress(&compressed)?;
        let actual_oid = hash_raw_bytes(self.algo, &frame);
        if actual_oid != oid {
            return Err(CliError::Format(format!(
                "object digest mismatch: expected {}, got {}",
                oid.to_hex_string(),
                actual_oid.to_hex_string()
            )));
        }
        let (hdr, _) = parse_object_frame(&frame)?;
        let payload_len = frame.len() - hdr.header_len;
        frame.copy_within(hdr.header_len.., 0);
        frame.truncate(payload_len);
        Ok((hdr.kind, frame))
    }

    /// Reads raw contents of `HEAD` (trimmed).
    pub fn read_head_raw(&self) -> Result<String, CliError> {
        Ok(fs::read_to_string(self.git_dir.join("HEAD"))?
            .trim()
            .to_owned())
    }

    /// Returns the symbolic ref target if `HEAD` is attached, otherwise `None`.
    pub fn head_symref(&self) -> Result<Option<String>, CliError> {
        let head = self.read_head_raw()?;
        Ok(head.strip_prefix("ref: ").map(str::to_owned))
    }

    /// Reads a loose ref value, returning `None` if the ref does not exist.
    pub fn read_ref(&self, refname: &str) -> Result<Option<ObjectId>, CliError> {
        self.read_ref_bounded(refname, 16)
    }

    fn read_ref_bounded(&self, refname: &str, depth: usize) -> Result<Option<ObjectId>, CliError> {
        if depth == 0 {
            return Err(CliError::Format("symbolic ref depth exceeded".into()));
        }
        validate_refname(refname)?;
        let path = self.git_dir.join(refname);
        if !path.is_file() {
            return Ok(None);
        }
        let text = fs::read_to_string(path)?;
        let trimmed = text.trim();
        if let Some(target) = trimmed.strip_prefix("ref: ") {
            return self.read_ref_bounded(target.trim(), depth - 1);
        }
        Ok(Some(ObjectId::from_hex(trimmed.as_bytes())?))
    }

    /// Atomically updates `refname` using `<ref>.lock` and optional CAS `expected_old`.
    pub fn update_ref(
        &self,
        refname: &str,
        new_oid: ObjectId,
        expected_old: Option<ObjectId>,
    ) -> Result<(), CliError> {
        validate_refname(refname)?;
        let ref_path = self.git_dir.join(refname);
        if let Some(parent) = ref_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let lock_path = self.git_dir.join(format!("{refname}.lock"));
        let mut lock_file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock_path)
            .map_err(|_| CliError::Core(elygit_core::GitError::RefLocked))?;

        let current = self.read_ref(refname)?;
        if let Some(expected) = expected_old {
            let cur_or_zero = current.unwrap_or_else(|| ObjectId::zero(self.algo));
            if cur_or_zero != expected {
                let _ = fs::remove_file(&lock_path);
                return Err(CliError::Core(elygit_core::GitError::RefCasMismatch));
            }
        }
        let content = format!("{}\n", new_oid.to_hex_string());
        if let Err(err) = lock_file
            .write_all(content.as_bytes())
            .and_then(|()| lock_file.sync_all())
        {
            let _ = fs::remove_file(&lock_path);
            return Err(err.into());
        }
        drop(lock_file);
        if let Err(err) = fs::rename(&lock_path, &ref_path) {
            let _ = fs::remove_file(&lock_path);
            return Err(err.into());
        }
        Ok(())
    }

    /// Deletes a loose reference after optional CAS check.
    pub fn delete_ref(
        &self,
        refname: &str,
        expected_old: Option<ObjectId>,
    ) -> Result<(), CliError> {
        validate_refname(refname)?;
        let ref_path = self.git_dir.join(refname);
        let current = self.read_ref(refname)?;
        if let Some(expected) = expected_old
            && current != Some(expected)
        {
            return Err(CliError::Core(elygit_core::GitError::RefCasMismatch));
        }
        if ref_path.is_file() {
            fs::remove_file(ref_path)?;
        }
        Ok(())
    }

    /// Lists all loose references under `refs/` in sorted order.
    pub fn list_refs(&self) -> Result<Vec<(String, ObjectId)>, CliError> {
        let mut out = Vec::new();
        let refs_root = self.git_dir.join("refs");
        if refs_root.is_dir() {
            collect_refs(&refs_root, "refs", &mut out)?;
        }
        out.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(out)
    }

    /// Resolves a revision expression (`HEAD`, ref name, short branch, or hex OID).
    pub fn resolve_rev(&self, spec: &str) -> Result<ObjectId, CliError> {
        let (base, steps) = parse_rev_suffix(spec)?;
        let mut oid = if base == "HEAD" {
            let head = self.read_head_raw()?;
            if let Some(target) = head.strip_prefix("ref: ") {
                self.read_ref(target.trim())?.ok_or_else(|| {
                    CliError::NotFound(format!("ambiguous argument '{spec}': unknown revision"))
                })?
            } else {
                ObjectId::from_hex(head.as_bytes())?
            }
        } else if base.starts_with("refs/") {
            self.read_ref(base)?.ok_or_else(|| {
                CliError::NotFound(format!("ambiguous argument '{spec}': unknown revision"))
            })?
        } else if let Some(oid) = self
            .read_ref(&format!("refs/heads/{base}"))
            .ok()
            .flatten()
            .or_else(|| self.read_ref(&format!("refs/tags/{base}")).ok().flatten())
        {
            oid
        } else if base.len() == self.algo.hex_len() {
            let parsed = ObjectId::from_hex(base.as_bytes())?;
            if !self.loose_object_path(parsed).is_file() {
                return Err(CliError::NotFound(format!("object {base} not found")));
            }
            parsed
        } else if base.len() >= 4
            && base.len() < self.algo.hex_len()
            && base.bytes().all(|b| b.is_ascii_hexdigit())
        {
            self.resolve_abbreviated_oid(&base.to_ascii_lowercase())?
        } else {
            return Err(CliError::NotFound(format!(
                "ambiguous argument '{spec}': unknown revision"
            )));
        };

        for _ in 0..steps {
            let (kind, payload) = self.read_object(oid)?;
            if kind != ObjectKind::Commit {
                return Err(CliError::NotFound(format!(
                    "object {} is not a commit",
                    oid.to_hex_string()
                )));
            }
            let commit = decode_commit(&payload)?;
            oid = *commit
                .parents
                .first()
                .ok_or_else(|| CliError::NotFound(format!("commit has no parent: {spec}")))?;
        }
        Ok(oid)
    }

    fn resolve_abbreviated_oid(&self, prefix: &str) -> Result<ObjectId, CliError> {
        let dir = self.git_dir.join("objects").join(&prefix[..2]);
        if !dir.is_dir() {
            return Err(CliError::NotFound(format!("object {prefix} not found")));
        }
        let rest = &prefix[2..];
        let mut matches = Vec::new();
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let fname = entry.file_name();
            let s = fname.to_string_lossy();
            if s.starts_with(rest) {
                let full = format!("{}{s}", &prefix[..2]);
                if let Ok(oid) = ObjectId::from_hex(full.as_bytes()) {
                    matches.push(oid);
                }
            }
        }
        match matches.as_slice() {
            [only] => Ok(*only),
            [] => Err(CliError::NotFound(format!("object {prefix} not found"))),
            _ => Err(CliError::Format(format!(
                "short object ID {prefix} is ambiguous"
            ))),
        }
    }

    /// Reads and validates the Git Index v2 file (returning empty vec if absent).
    pub fn read_index(&self) -> Result<Vec<OwnedIndexEntry>, CliError> {
        let path = self.git_dir.join("index");
        if !path.is_file() {
            return Ok(Vec::new());
        }
        let bytes = fs::read(path)?;
        let digest_len = self.algo.digest_len();
        if bytes.len() < INDEX_HEADER_SIZE + digest_len {
            return Err(CliError::Format("index file truncated".into()));
        }
        let (body, trailer) = bytes.split_at(bytes.len() - digest_len);
        let actual = hash_raw_bytes(self.algo, body);
        if actual.as_bytes() != trailer {
            return Err(CliError::Format("index checksum mismatch".into()));
        }
        let hdr = parse_index_header(body)?;
        if hdr.version != 2 {
            return Err(CliError::Format(format!(
                "unsupported index version {}",
                hdr.version
            )));
        }

        let mut pos = INDEX_HEADER_SIZE;
        let min_entry_bytes = 40 + digest_len + 4;
        let max_possible_entries = (body.len() - INDEX_HEADER_SIZE) / min_entry_bytes;
        if (hdr.entry_count as usize) > max_possible_entries {
            return Err(CliError::Format(
                "index entry count exceeds file size".into(),
            ));
        }
        let mut entries = Vec::with_capacity(hdr.entry_count as usize);
        for _ in 0..hdr.entry_count {
            let entry_start = pos;
            if pos + 40 + digest_len + 2 > body.len() {
                return Err(CliError::Format("truncated index entry".into()));
            }
            let mode_raw = u32::from_be_bytes([
                body[pos + 24],
                body[pos + 25],
                body[pos + 26],
                body[pos + 27],
            ]);
            let mode = EntryMode::from_u32(mode_raw)?;
            let size = u32::from_be_bytes([
                body[pos + 36],
                body[pos + 37],
                body[pos + 38],
                body[pos + 39],
            ]);
            let oid = ObjectId::from_bytes(&body[pos + 40..pos + 40 + digest_len])?;
            let flags =
                u16::from_be_bytes([body[pos + 40 + digest_len], body[pos + 40 + digest_len + 1]]);
            let stage = ((flags >> 12) & 0x3) as u8;
            pos += 40 + digest_len + 2;
            let nul = body[pos..]
                .iter()
                .position(|&b| b == 0)
                .ok_or_else(|| CliError::Format("index entry missing path NUL".into()))?;
            let path_bytes = body[pos..pos + nul].to_vec();
            pos += nul + 1;
            let consumed = pos - entry_start;
            let pad = (8 - (consumed % 8)) % 8;
            pos += pad;
            entries.push(OwnedIndexEntry {
                path: path_bytes,
                mode,
                stage,
                oid,
                size,
            });
        }

        let borrowed: Vec<IndexEntry<'_>> = entries
            .iter()
            .map(|e| IndexEntry {
                path: &e.path,
                stage: e.stage,
                mode: e.mode,
                oid: e.oid,
            })
            .collect();
        validate_index_entries(&borrowed)?;
        Ok(entries)
    }

    /// Validates and atomically writes a Git Index v2 file.
    pub fn write_index(&self, mut entries: Vec<OwnedIndexEntry>) -> Result<(), CliError> {
        entries.sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.stage.cmp(&b.stage)));
        let borrowed: Vec<IndexEntry<'_>> = entries
            .iter()
            .map(|e| IndexEntry {
                path: &e.path,
                stage: e.stage,
                mode: e.mode,
                oid: e.oid,
            })
            .collect();
        validate_index_entries(&borrowed)?;

        let digest_len = self.algo.digest_len();
        let entry_bytes: usize = entries
            .iter()
            .map(|e| {
                let raw = 40 + digest_len + 2 + e.path.len() + 1;
                raw + ((8 - (raw % 8)) % 8)
            })
            .sum();
        let mut buf = Vec::with_capacity(INDEX_HEADER_SIZE + entry_bytes + digest_len);
        buf.extend_from_slice(&INDEX_MAGIC);
        buf.extend_from_slice(&2u32.to_be_bytes());
        buf.extend_from_slice(&(entries.len() as u32).to_be_bytes());

        for entry in &entries {
            let entry_start = buf.len();
            // ctime/mtime/dev/ino/uid/gid zeroed cleanly for reproducible index bytes.
            buf.extend_from_slice(&[0u8; 24]);
            buf.extend_from_slice(&mode_u32(entry.mode).to_be_bytes());
            buf.extend_from_slice(&[0u8; 8]); // uid, gid
            buf.extend_from_slice(&entry.size.to_be_bytes());
            buf.extend_from_slice(entry.oid.as_bytes());
            let name_len = entry.path.len().min(0x0fff) as u16;
            let flags = (u16::from(entry.stage & 0x3) << 12) | name_len;
            buf.extend_from_slice(&flags.to_be_bytes());
            buf.extend_from_slice(&entry.path);
            buf.push(0);
            let consumed = buf.len() - entry_start;
            let pad = (8 - (consumed % 8)) % 8;
            buf.resize(buf.len() + pad, 0);
        }

        let checksum = hash_raw_bytes(self.algo, &buf);
        buf.extend_from_slice(checksum.as_bytes());
        atomic_write_file(&self.git_dir.join("index"), &buf)
    }

    /// Recursively builds and writes tree objects from the current index.
    pub fn write_tree_from_index(&self) -> Result<ObjectId, CliError> {
        let entries = self.read_index()?;
        for e in &entries {
            if e.stage != 0 {
                return Err(CliError::CheckFailed(
                    "cannot write-tree with unmerged index entries".into(),
                ));
            }
        }
        let items: Vec<(Vec<u8>, EntryMode, ObjectId)> = entries
            .into_iter()
            .map(|e| (e.path, e.mode, e.oid))
            .collect();
        // `read_index()` guarantees `items` is strictly sorted by path via `validate_index_entries`.
        self.write_tree_dir(&items, 0)
    }

    fn write_tree_dir(
        &self,
        items: &[(Vec<u8>, EntryMode, ObjectId)],
        prefix_len: usize,
    ) -> Result<ObjectId, CliError> {
        let mut direct: Vec<OwnedTreeEntry> = Vec::new();
        let mut i = 0usize;
        while i < items.len() {
            let rel = &items[i].0[prefix_len..];
            if let Some(slash) = rel.iter().position(|&b| b == b'/') {
                let dir_name = &rel[..slash];
                let sub_prefix_len = prefix_len + slash + 1;
                let dir_end_prefix = &items[i].0[..sub_prefix_len];
                let start = i;
                i += 1;
                while i < items.len() && items[i].0.starts_with(dir_end_prefix) {
                    i += 1;
                }
                let sub_oid = self.write_tree_dir(&items[start..i], sub_prefix_len)?;
                direct.push(OwnedTreeEntry {
                    mode: EntryMode::Tree,
                    name: dir_name.to_vec(),
                    oid: sub_oid,
                });
            } else {
                direct.push(OwnedTreeEntry {
                    mode: items[i].1,
                    name: rel.to_vec(),
                    oid: items[i].2,
                });
                i += 1;
            }
        }

        let raw = encode_tree(direct)?;
        self.write_object(ObjectKind::Tree, &raw)
    }

    /// Flattens a tree object recursively into `(path, mode, oid)` entries.
    pub fn flatten_tree(
        &self,
        tree_oid: ObjectId,
    ) -> Result<BTreeMap<Vec<u8>, (EntryMode, ObjectId)>, CliError> {
        let mut out = BTreeMap::new();
        self.flatten_tree_into(tree_oid, b"", &mut out)?;
        Ok(out)
    }

    fn flatten_tree_into(
        &self,
        tree_oid: ObjectId,
        prefix: &[u8],
        out: &mut BTreeMap<Vec<u8>, (EntryMode, ObjectId)>,
    ) -> Result<(), CliError> {
        let (kind, payload) = self.read_object(tree_oid)?;
        if kind != ObjectKind::Tree {
            return Err(CliError::Format("expected tree object".into()));
        }
        for entry in decode_tree(self.algo, &payload)? {
            let mut full = prefix.to_vec();
            if !full.is_empty() {
                full.push(b'/');
            }
            full.extend_from_slice(&entry.name);
            if entry.mode.is_tree() {
                self.flatten_tree_into(entry.oid, &full, out)?;
            } else {
                out.insert(full, (entry.mode, entry.oid));
            }
        }
        Ok(())
    }

    /// Creates and stores a commit object (optionally signed with ED25519 SSH).
    pub fn create_commit_object(
        &self,
        tree: ObjectId,
        parents: &[ObjectId],
        author: &str,
        committer: &str,
        message: &str,
        signing_key: Option<&PrivateKey>,
    ) -> Result<ObjectId, CliError> {
        let unsigned = format_commit_unsigned(tree, parents, author, committer, message);
        let payload = if let Some(key) = signing_key {
            let sig_pem = sign_commit_ssh(&unsigned, key)?;
            embed_gpgsig(&unsigned, &sig_pem)?
        } else {
            unsigned
        };
        self.write_object(ObjectKind::Commit, &payload)
    }

    /// Resolves `user.name` and `user.email` from local config with safe fallbacks.
    pub fn identity(&self) -> Result<(String, String), CliError> {
        let cfg = self.load_config()?;
        let name = cfg
            .get("user.name")
            .map(str::to_owned)
            .or_else(|| std::env::var("GIT_AUTHOR_NAME").ok())
            .ok_or_else(|| {
                CliError::Format("user.name not configured (set with elygit config)".into())
            })?;
        let email = cfg
            .get("user.email")
            .map(str::to_owned)
            .or_else(|| std::env::var("GIT_AUTHOR_EMAIL").ok())
            .ok_or_else(|| {
                CliError::Format("user.email not configured (set with elygit config)".into())
            })?;
        Ok((name, email))
    }

    /// Recursively collects regular files inside the working tree (skipping `.git`).
    pub fn list_worktree_files(&self) -> Result<Vec<Vec<u8>>, CliError> {
        let Some(root) = &self.worktree else {
            return Err(CliError::Format(
                "this operation must be run in a work tree".into(),
            ));
        };
        let mut out = Vec::new();
        collect_worktree(root, root, &mut out)?;
        out.sort();
        Ok(out)
    }
}

fn detect_hash_algo(git_dir: &Path) -> Result<HashAlgo, CliError> {
    let cfg_path = git_dir.join("config");
    if cfg_path.is_file() {
        let cfg = GitConfig::parse(&fs::read_to_string(cfg_path)?);
        if cfg
            .get("extensions.objectformat")
            .is_some_and(|v| v.eq_ignore_ascii_case("sha256"))
        {
            return Ok(HashAlgo::Sha256);
        }
    }
    Ok(HashAlgo::Sha1)
}

fn atomic_write_file(dest: &Path, bytes: &[u8]) -> Result<(), CliError> {
    let tmp_name = format!(
        ".{}.tmp.{}",
        dest.file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("elygit"),
        std::process::id()
    );
    let tmp = dest.with_file_name(tmp_name);
    let mut file = File::create(&tmp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&tmp, dest)?;
    Ok(())
}

fn collect_refs(
    dir: &Path,
    prefix: &str,
    out: &mut Vec<(String, ObjectId)>,
) -> Result<(), CliError> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        let rel = format!("{prefix}/{name_str}");
        let path = entry.path();
        if path.is_dir() {
            collect_refs(&path, &rel, out)?;
        } else if path.is_file() && !name_str.ends_with(".lock") {
            let text = fs::read_to_string(&path)?;
            if let Ok(oid) = ObjectId::from_hex(text.trim().as_bytes()) {
                out.push((rel, oid));
            }
        }
    }
    Ok(())
}

fn collect_worktree(root: &Path, dir: &Path, out: &mut Vec<Vec<u8>>) -> Result<(), CliError> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        if name == ".git" {
            continue;
        }
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.is_dir() {
            collect_worktree(root, &path, out)?;
        } else if meta.is_file() || meta.is_symlink() {
            let rel = path
                .strip_prefix(root)
                .map_err(|_| CliError::Format("path outside worktree".into()))?;
            let rel_str = rel.to_string_lossy().replace('\\', "/");
            out.push(rel_str.into_bytes());
        }
    }
    Ok(())
}

fn parse_rev_suffix(spec: &str) -> Result<(&str, usize), CliError> {
    if let Some((base, num)) = spec.split_once('~') {
        let steps = if num.is_empty() {
            1
        } else if num.bytes().all(|b| b == b'~') {
            1 + num.len()
        } else {
            num.parse::<usize>()
                .map_err(|_| CliError::NotFound(format!("invalid revision suffix: {spec}")))?
        };
        return Ok((base, steps));
    }
    let carets = spec.bytes().rev().take_while(|&b| b == b'^').count();
    Ok((&spec[..spec.len() - carets], carets))
}

#[cfg(all(test, loom))]
mod loom_tests {
    use super::*;
    use loom::sync::Arc;
    use loom::sync::atomic::AtomicUsize;
    use loom::thread;

    #[test]
    fn loom_index_lock_fence_mutual_exclusion() {
        loom::model(|| {
            let fence = Arc::new(IndexLockFence::new());
            let in_cs = Arc::new(AtomicUsize::new(0));
            let f1 = Arc::clone(&fence);
            let f2 = Arc::clone(&fence);
            let c1 = Arc::clone(&in_cs);
            let c2 = Arc::clone(&in_cs);

            let t1 = thread::spawn(move || {
                if f1.try_acquire() {
                    let prev = c1.fetch_add(1, Ordering::AcqRel);
                    assert_eq!(prev, 0);
                    c1.fetch_sub(1, Ordering::AcqRel);
                    f1.release();
                }
            });
            let t2 = thread::spawn(move || {
                if f2.try_acquire() {
                    let prev = c2.fetch_add(1, Ordering::AcqRel);
                    assert_eq!(prev, 0);
                    c2.fetch_sub(1, Ordering::AcqRel);
                    f2.release();
                }
            });
            t1.join().unwrap();
            t2.join().unwrap();
            assert!(!fence.is_locked());
        });
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn config_parse_and_render_roundtrip() {
        let mut cfg = GitConfig::default();
        cfg.set("user.name", "Alice");
        cfg.set("user.email", "alice@example.org");
        cfg.set("gpg.format", "ssh");
        let rendered = cfg.render();
        let reparsed = GitConfig::parse(&rendered);
        assert_eq!(reparsed.get("user.name"), Some("Alice"));
        assert_eq!(reparsed.get("user.email"), Some("alice@example.org"));
        assert_eq!(reparsed.get("gpg.format"), Some("ssh"));
    }

    #[test]
    fn tree_encode_sorts_using_git_directory_trailing_slash_rule() {
        let oid = ObjectId::zero(HashAlgo::Sha1);
        let raw = encode_tree(vec![
            OwnedTreeEntry {
                mode: EntryMode::Blob,
                name: b"foo-bar".to_vec(),
                oid,
            },
            OwnedTreeEntry {
                mode: EntryMode::Tree,
                name: b"foo".to_vec(),
                oid,
            },
        ])
        .expect("valid tree");
        let decoded = decode_tree(HashAlgo::Sha1, &raw).expect("decodes cleanly");
        assert_eq!(decoded[0].name, b"foo-bar");
        assert_eq!(decoded[1].name, b"foo");
    }

    #[test]
    fn rev_suffix_parsing() {
        assert_eq!(parse_rev_suffix("HEAD").unwrap(), ("HEAD", 0));
        assert_eq!(parse_rev_suffix("HEAD~3").unwrap(), ("HEAD", 3));
        assert_eq!(parse_rev_suffix("HEAD~~").unwrap(), ("HEAD", 2));
        assert_eq!(parse_rev_suffix("HEAD^^").unwrap(), ("HEAD", 2));
    }

    #[test]
    fn read_index_rejects_inflated_entry_count_without_oom() {
        let dir = std::env::temp_dir().join(format!("elygit-pt4-idx-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let repo = Repository::init(&dir, HashAlgo::Sha1, false, "main").unwrap();
        let mut raw = Vec::new();
        raw.extend_from_slice(&INDEX_MAGIC);
        raw.extend_from_slice(&2u32.to_be_bytes());
        raw.extend_from_slice(&u32::MAX.to_be_bytes());
        let sum = hash_raw_bytes(HashAlgo::Sha1, &raw);
        raw.extend_from_slice(sum.as_bytes());
        fs::write(repo.git_dir.join("index"), &raw).unwrap();
        assert!(repo.read_index().is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_ref_rejects_symref_cycle() {
        let dir = std::env::temp_dir().join(format!("elygit-pt4-sym-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let repo = Repository::init(&dir, HashAlgo::Sha1, false, "main").unwrap();
        fs::write(repo.git_dir.join("refs/heads/a"), b"ref: refs/heads/b\n").unwrap();
        fs::write(repo.git_dir.join("refs/heads/b"), b"ref: refs/heads/a\n").unwrap();
        assert!(repo.read_ref("refs/heads/a").is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    #[cfg(not(miri))]
    fn write_tree_from_index_handles_byte_order_neighbors_of_slash() {
        let dir = std::env::temp_dir().join(format!("elygit-wt-order-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let repo = Repository::init(&dir, HashAlgo::Sha1, false, "main").unwrap();
        let oid = repo.write_object(ObjectKind::Blob, b"x").unwrap();
        let entries = vec![
            OwnedIndexEntry {
                path: b"a-b".to_vec(),
                mode: EntryMode::Blob,
                stage: 0,
                oid,
                size: 1,
            },
            OwnedIndexEntry {
                path: b"a/c".to_vec(),
                mode: EntryMode::Blob,
                stage: 0,
                oid,
                size: 1,
            },
            OwnedIndexEntry {
                path: b"a/d".to_vec(),
                mode: EntryMode::Blob,
                stage: 0,
                oid,
                size: 1,
            },
            OwnedIndexEntry {
                path: b"a0".to_vec(),
                mode: EntryMode::Blob,
                stage: 0,
                oid,
                size: 1,
            },
        ];
        repo.write_index(entries).unwrap();
        let root = repo.write_tree_from_index().unwrap();
        let flat = repo.flatten_tree(root).unwrap();
        assert_eq!(flat.len(), 4);
        assert!(flat.contains_key(b"a-b".as_slice()));
        assert!(flat.contains_key(b"a/c".as_slice()));
        assert!(flat.contains_key(b"a/d".as_slice()));
        assert!(flat.contains_key(b"a0".as_slice()));
        let _ = fs::remove_dir_all(&dir);
    }
}

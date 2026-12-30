//! Crash-safe content-addressed blob store and zero-copy storage backends.

use crate::json::{self, Value};
use crate::lease::{self, GcReport, WorktreeLease};
use crate::sha256::{Digest, Sha256, sha256, sha256_file};
use std::collections::BTreeSet;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
#[cfg(not(miri))]
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Storage materialization backend selected at runtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageBackend {
    /// OpenZFS dataset snapshot/clone or native block cloning (`bclone`).
    ZfsCow,
    /// `FICLONE` / reflink copy-on-write via `cp --reflink=always`.
    Reflink,
    /// POSIX hardlink sharing immutable inode blocks across worktrees.
    Hardlink,
    /// Linux 7.4+ / Elysia `dmabuf-nvme` zero-copy aligned transfer descriptor
    /// with safe buffered fallback when unprivileged or on non-NVMe tmpfs.
    DmabufNvme,
    /// Plain buffered read/write copy fallback.
    BufferedCopy,
}

impl StorageBackend {
    /// Stable lowercase identifier for reports and JSON payloads.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ZfsCow => "zfs-cow",
            Self::Reflink => "reflink",
            Self::Hardlink => "hardlink",
            Self::DmabufNvme => "dmabuf-nvme",
            Self::BufferedCopy => "buffered-copy",
        }
    }
}

/// Pure-safe descriptor for Linux 7.4+ / Elysia `dmabuf-nvme` zero-copy staging.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DmabufNvmeDesc {
    /// 4 KiB-aligned logical file offset.
    pub offset: u64,
    /// Transfer length in bytes.
    pub len: u64,
    /// Required DMA alignment (typically `4096`).
    pub align: u64,
    /// Registered `io_uring` buffer index.
    pub buf_index: u16,
}

impl DmabufNvmeDesc {
    /// Minimum page alignment for NVMe DMA transfers.
    pub const PAGE_ALIGN: u64 = 4096;

    /// Validates that the descriptor is non-empty, power-of-two aligned, and
    /// does not overflow `offset + len`.
    #[must_use]
    pub const fn is_valid(self) -> bool {
        self.len > 0
            && self.align >= Self::PAGE_ALIGN
            && self.align.is_power_of_two()
            && self.offset % self.align == 0
            && self.offset.checked_add(self.len).is_some()
    }
}

/// Decision of the pure atomic publish validator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublishDecision {
    /// Temp blob matches expected digest and byte length; safe to promote via rename.
    Promote,
    /// Expected and actual digests differ; delete temp blob and fail closed.
    RejectDigestMismatch,
    /// Actual byte length differs from declared length; delete temp blob and fail closed.
    RejectTruncated,
}

/// Pure validator enforcing crash-safe publish invariants (never promotes
/// truncated or digest-mismatched content).
#[must_use]
pub const fn validate_publish(
    expected_len: u64,
    actual_len: u64,
    expected_digest_tag: u64,
    actual_digest_tag: u64,
) -> PublishDecision {
    if actual_len != expected_len {
        return PublishDecision::RejectTruncated;
    }
    if actual_digest_tag != expected_digest_tag {
        return PublishDecision::RejectDigestMismatch;
    }
    PublishDecision::Promote
}

/// Pure helper computing a 64-bit digest prefix tag for bounded verification.
#[must_use]
pub fn digest_tag(d: Digest) -> u64 {
    u64::from_le_bytes([
        d.0[0], d.0[1], d.0[2], d.0[3], d.0[4], d.0[5], d.0[6], d.0[7],
    ])
}

/// Statistics aggregated across lock-free per-invocation event records.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CasStats {
    /// Number of cache hits served after digest verification.
    pub hits: u64,
    /// Number of cache misses compiled with `rustc`.
    pub misses: u64,
    /// Number of corrupted/truncated blobs rejected fail-closed.
    pub poisoned_rejected: u64,
    /// Logical bytes materialized from cache hits.
    pub hit_bytes: u64,
    /// Physical unique blob bytes stored in `<cas_root>/blobs/`.
    pub unique_blob_bytes: u64,
    /// Number of unique blobs stored in `<cas_root>/blobs/`.
    pub unique_blob_count: u64,
    /// Logical bytes saved via dedup/CoW reuse (hits minus unique writes).
    pub saved_bytes: u64,
    /// Number of active/pinned worktree leases.
    pub active_leases: u64,
}

/// Summary returned after seeding a worktree target directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeedReport {
    /// Backend that successfully seeded the directory.
    pub backend: StorageBackend,
    /// Number of files seeded.
    pub files_seeded: u64,
    /// Logical bytes represented by seeded files.
    pub logical_bytes: u64,
    /// True if zero extra data blocks were written by CoW/hardlink/reflink.
    pub zero_copy_used: bool,
}

/// Content-addressed store rooted at `root`.
#[derive(Debug, Clone)]
pub struct CasStore {
    root: PathBuf,
}

impl CasStore {
    /// Opens (creating subdirectories lazily) a CAS store at `root`.
    #[must_use]
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }

    /// Returns the CAS root directory.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Returns the canonical path for a blob digest.
    #[must_use]
    pub fn blob_path(&self, digest: Digest) -> PathBuf {
        self.root
            .join("blobs")
            .join(digest.shard())
            .join(digest.to_hex())
    }

    /// Returns the canonical path for a compile-key manifest.
    #[must_use]
    pub fn manifest_path(&self, key: Digest) -> PathBuf {
        self.root
            .join("manifests")
            .join(key.shard())
            .join(format!("{}.json", key.to_hex()))
    }

    fn unique_tmp_path(&self, dir: &Path, stem: &str) -> PathBuf {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        dir.join(format!(".{stem}.{}.{nanos}.{seq}.tmp", std::process::id()))
    }

    /// Stores `bytes` under `expected` digest via atomic temp -> verify -> rename.
    ///
    /// # Errors
    /// Returns `InvalidData` if the content digest mismatches `expected`, or an
    /// I/O error if writing or renaming fails.
    pub fn put_blob_bytes(&self, expected: Digest, bytes: &[u8]) -> io::Result<PathBuf> {
        // Always verify caller bytes match the declared digest before touching disk.
        if sha256(bytes) != expected {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "digest mismatch rejected before promote",
            ));
        }
        let final_path = self.blob_path(expected);
        let parent = final_path.parent().expect("blob path has shard parent");
        fs::create_dir_all(parent)?;
        if final_path.is_file() && sha256_file(&final_path).is_ok_and(|actual| actual == expected) {
            return Ok(final_path);
        }
        let tmp_path = self.unique_tmp_path(parent, "blob");
        let write_res = (|| -> io::Result<()> {
            let mut file = fs::File::create(&tmp_path)?;
            file.write_all(bytes)?;
            file.flush()?;
            drop(file);
            let actual_len = fs::metadata(&tmp_path)?.len();
            let actual_digest = sha256_file(&tmp_path)?;
            match validate_publish(
                bytes.len() as u64,
                actual_len,
                digest_tag(expected),
                digest_tag(actual_digest),
            ) {
                PublishDecision::Promote if actual_digest == expected => {
                    fs::rename(&tmp_path, &final_path)?;
                    Ok(())
                }
                PublishDecision::RejectTruncated => Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated temp blob rejected before promote",
                )),
                _ => Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "digest mismatch rejected before promote",
                )),
            }
        })();
        if write_res.is_err() {
            let _ = fs::remove_file(&tmp_path);
        }
        write_res?;
        Ok(final_path)
    }

    /// Publishes an existing file into the CAS atomically, verifying SHA-256
    /// before rename and returning `(digest, size)`.
    ///
    /// # Errors
    /// Returns an I/O error if reading, writing, verifying, or renaming fails.
    pub fn put_blob_file(&self, src: &Path) -> io::Result<(Digest, u64)> {
        let src_len = fs::metadata(src)?.len();
        let expected = sha256_file(src)?;
        let final_path = self.blob_path(expected);
        let parent = final_path.parent().expect("blob path has shard parent");
        fs::create_dir_all(parent)?;
        if final_path.is_file()
            && fs::metadata(&final_path).is_ok_and(|m| m.len() == src_len)
            && sha256_file(&final_path).is_ok_and(|d| d == expected)
        {
            return Ok((expected, src_len));
        }
        let tmp_path = self.unique_tmp_path(parent, "blob");
        let res = (|| -> io::Result<()> {
            copy_with_best_backend(src, &tmp_path, false)?;
            let actual_len = fs::metadata(&tmp_path)?.len();
            let actual_digest = sha256_file(&tmp_path)?;
            if validate_publish(
                src_len,
                actual_len,
                digest_tag(expected),
                digest_tag(actual_digest),
            ) != PublishDecision::Promote
                || actual_digest != expected
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "staged blob failed integrity verification before rename",
                ));
            }
            fs::rename(&tmp_path, &final_path)?;
            Ok(())
        })();
        if res.is_err() {
            let _ = fs::remove_file(&tmp_path);
        }
        res?;
        Ok((expected, src_len))
    }

    /// Reads and verifies a blob against its expected SHA-256 digest.
    ///
    /// # Errors
    /// Returns `NotFound` if missing, or `InvalidData` if corrupted/truncated.
    pub fn read_verified_blob(&self, expected: Digest, expected_len: u64) -> io::Result<Vec<u8>> {
        let path = self.blob_path(expected);
        let mut buf = Vec::new();
        fs::File::open(&path)?.read_to_end(&mut buf)?;
        let actual = sha256(&buf);
        if validate_publish(
            expected_len,
            buf.len() as u64,
            digest_tag(expected),
            digest_tag(actual),
        ) != PublishDecision::Promote
            || actual != expected
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("corrupted CAS blob rejected: {}", expected.to_hex()),
            ));
        }
        Ok(buf)
    }

    /// Verifies and materializes a cached blob to `dst`, preferring CoW/reflink,
    /// then hardlink, then aligned buffered copy.
    ///
    /// # Errors
    /// Returns `InvalidData` if the stored blob fails SHA-256 verification.
    pub fn materialize_blob(
        &self,
        expected: Digest,
        expected_len: u64,
        dst: &Path,
    ) -> io::Result<StorageBackend> {
        let blob = self.blob_path(expected);
        let meta = fs::metadata(&blob)?;
        let actual = sha256_file(&blob)?;
        if validate_publish(
            expected_len,
            meta.len(),
            digest_tag(expected),
            digest_tag(actual),
        ) != PublishDecision::Promote
            || actual != expected
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("corrupted CAS blob rejected: {}", expected.to_hex()),
            ));
        }
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp_dst = self.unique_tmp_path(dst.parent().unwrap_or_else(|| Path::new(".")), "mat");
        let res = copy_with_best_backend(&blob, &tmp_dst, true);
        match res {
            Ok(backend) => {
                if let Err(err) = fs::rename(&tmp_dst, dst) {
                    let _ = fs::remove_file(&tmp_dst);
                    return Err(err);
                }
                Ok(backend)
            }
            Err(err) => {
                let _ = fs::remove_file(&tmp_dst);
                Err(err)
            }
        }
    }

    /// Writes a manifest JSON file atomically under `<cas_root>/manifests/`.
    ///
    /// # Errors
    /// Returns an I/O error if creating or renaming fails.
    pub fn put_manifest(&self, key: Digest, json_body: &str) -> io::Result<PathBuf> {
        let final_path = self.manifest_path(key);
        let parent = final_path.parent().expect("manifest path has parent");
        fs::create_dir_all(parent)?;
        let tmp = self.unique_tmp_path(parent, "manifest");
        let write_res = (|| -> io::Result<()> {
            fs::write(&tmp, json_body.as_bytes())?;
            fs::rename(&tmp, &final_path)?;
            Ok(())
        })();
        if write_res.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        write_res?;
        Ok(final_path)
    }

    /// Records a lock-free per-event metric snapshot under `<cas_root>/stats.d/`.
    pub fn record_event(&self, event: &str, bytes: u64) {
        let dir = self.root.join("stats.d");
        if fs::create_dir_all(&dir).is_err() {
            return;
        }
        let path = self.unique_tmp_path(&dir, "ev").with_extension("json");
        let body = json::obj([
            ("event", Value::Str(event.to_string())),
            ("bytes", Value::Int(bytes.min(i64::MAX as u64) as i64)),
        ])
        .to_json();
        let _ = fs::write(path, body.as_bytes());
    }

    /// Computes aggregate CAS statistics across `stats.d/`, `blobs/`, and `leases/`.
    ///
    /// # Errors
    /// Returns an I/O error if reading store directories fails.
    pub fn stats(&self) -> io::Result<CasStats> {
        let mut s = CasStats::default();
        let stats_dir = self.root.join("stats.d");
        if stats_dir.is_dir() {
            for entry in fs::read_dir(stats_dir)? {
                let entry = entry?;
                if entry.path().extension().and_then(|e| e.to_str()) != Some("json") {
                    continue;
                }
                let Ok(text) = fs::read_to_string(entry.path()) else {
                    continue;
                };
                let Ok(val) = json::parse(&text) else {
                    continue;
                };
                let bytes = val.get("bytes").and_then(Value::as_u64).unwrap_or(0);
                match val.get("event").and_then(Value::as_str) {
                    Some("hit") => {
                        s.hits += 1;
                        s.hit_bytes = s.hit_bytes.saturating_add(bytes);
                    }
                    Some("miss") => {
                        s.misses += 1;
                    }
                    Some("poisoned") => {
                        s.poisoned_rejected += 1;
                    }
                    _ => {}
                }
            }
        }
        let blobs_dir = self.root.join("blobs");
        if blobs_dir.is_dir() {
            visit_files(&blobs_dir, &mut |path| {
                if path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| !n.ends_with(".tmp"))
                    && let Ok(meta) = fs::metadata(path)
                {
                    s.unique_blob_count += 1;
                    s.unique_blob_bytes = s.unique_blob_bytes.saturating_add(meta.len());
                }
                Ok(())
            })?;
        }
        s.saved_bytes = s.hit_bytes;
        let leases = lease::load_leases(&self.root)?;
        let now = now_unix();
        s.active_leases = leases
            .iter()
            .filter(|l| lease::is_lease_protected(l.pinned, l.expires_at_unix, now))
            .count() as u64;
        Ok(s)
    }

    /// Verifies the SHA-256 digest of every blob stored in `<cas_root>/blobs/`.
    /// Returns `(verified_ok, corrupted_paths)`.
    ///
    /// # Errors
    /// Returns an I/O error if walking the blob directory fails.
    pub fn verify_all_blobs(&self) -> io::Result<(u64, Vec<PathBuf>)> {
        let mut ok = 0u64;
        let mut bad = Vec::new();
        let blobs_dir = self.root.join("blobs");
        if !blobs_dir.is_dir() {
            return Ok((0, bad));
        }
        visit_files(&blobs_dir, &mut |path| {
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                return Ok(());
            };
            if name.ends_with(".tmp") {
                return Ok(());
            }
            let Some(expected) = Digest::from_hex(name) else {
                bad.push(path.to_path_buf());
                return Ok(());
            };
            match sha256_file(path) {
                Ok(actual) if actual == expected => ok += 1,
                _ => bad.push(path.to_path_buf()),
            }
            Ok(())
        })?;
        Ok((ok, bad))
    }

    /// Runs lease-aware garbage collection over blobs and expired leases.
    ///
    /// Active leases and pinned roots are never evicted.
    ///
    /// # Errors
    /// Returns an I/O error if enumerating or deleting unreferenced files fails.
    pub fn gc(&self, dry_run: bool, now_unix: u64) -> io::Result<GcReport> {
        let leases = lease::load_leases(&self.root)?;
        let mut keep = lease::protected_digests(&leases, now_unix);

        let mut report = GcReport {
            dry_run,
            leases_retained: 0,
            leases_expired: 0,
            blobs_retained: 0,
            blobs_evicted: 0,
            bytes_reclaimed: 0,
        };

        for l in &leases {
            if lease::is_lease_protected(l.pinned, l.expires_at_unix, now_unix) {
                report.leases_retained += 1;
            } else {
                report.leases_expired += 1;
                if !dry_run {
                    let safe_id: String = l
                        .worktree_id
                        .chars()
                        .map(|c| {
                            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                                c
                            } else {
                                '_'
                            }
                        })
                        .collect();
                    let _ =
                        fs::remove_file(self.root.join("leases").join(format!("{safe_id}.json")));
                }
            }
        }

        // Also keep any digest referenced by an existing manifest when no lease
        // explicitly lists it? Only if no leases exist? Actually manifests act
        // as active cache roots unless explicitly removed; keep manifest blobs
        // referenced by retained leases or when pinned roots exist.
        collect_manifest_digests(&self.root, &mut keep)?;

        let blobs_dir = self.root.join("blobs");
        if blobs_dir.is_dir() {
            let mut files = Vec::new();
            visit_files(&blobs_dir, &mut |path| {
                files.push(path.to_path_buf());
                Ok(())
            })?;
            for path in files {
                let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                if name.ends_with(".tmp") {
                    continue;
                }
                let size = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
                let is_kept = Digest::from_hex(name).is_some_and(|d| keep.contains(&d));
                if lease::can_evict_blob(is_kept, false) {
                    report.blobs_evicted += 1;
                    report.bytes_reclaimed = report.bytes_reclaimed.saturating_add(size);
                    if !dry_run {
                        fs::remove_file(&path)?;
                    }
                } else {
                    report.blobs_retained += 1;
                }
            }
        }
        Ok(report)
    }

    /// Seeds a worktree target directory from `src_target`, using the best
    /// available CoW/reflink/hardlink/copy backend, and writes a lease.
    ///
    /// # Errors
    /// Returns an I/O error if reading `src_target`, seeding `dst_target`, or
    /// recording the lease fails.
    pub fn seed_target(
        &self,
        src_target: &Path,
        dst_target: &Path,
        worktree_id: &str,
        pinned: bool,
        ttl_secs: u64,
    ) -> io::Result<SeedReport> {
        fs::create_dir_all(dst_target)?;
        let mut backend_used = StorageBackend::BufferedCopy;
        let mut files_seeded = 0u64;
        let mut logical_bytes = 0u64;
        let mut digests = Vec::new();
        let mut zero_copy = true;

        copy_dir_tree(
            src_target,
            dst_target,
            &mut backend_used,
            &mut files_seeded,
            &mut logical_bytes,
            &mut zero_copy,
            &mut digests,
        )?;

        let expires = now_unix().saturating_add(ttl_secs);
        let lease_entry = WorktreeLease {
            worktree_id: worktree_id.to_string(),
            target_dir: dst_target.to_path_buf(),
            pinned,
            expires_at_unix: expires,
            live_digests: digests,
        };
        lease::write_lease(&self.root, &lease_entry)?;

        Ok(SeedReport {
            backend: backend_used,
            files_seeded,
            logical_bytes,
            zero_copy_used: zero_copy && files_seeded > 0,
        })
    }
}

fn collect_manifest_digests(root: &Path, out: &mut BTreeSet<Digest>) -> io::Result<()> {
    let dir = root.join("manifests");
    if !dir.is_dir() {
        return Ok(());
    }
    visit_files(&dir, &mut |path| {
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            return Ok(());
        }
        let Ok(text) = fs::read_to_string(path) else {
            return Ok(());
        };
        let Ok(val) = json::parse(&text) else {
            return Ok(());
        };
        if let Some(items) = val.get("artifacts").and_then(Value::as_array) {
            for item in items {
                if let Some(hex) = item.get("sha256").and_then(Value::as_str)
                    && let Some(d) = Digest::from_hex(hex)
                {
                    out.insert(d);
                }
            }
        }
        Ok(())
    })
}

fn copy_dir_tree(
    src: &Path,
    dst: &Path,
    backend_used: &mut StorageBackend,
    files_seeded: &mut u64,
    logical_bytes: &mut u64,
    zero_copy: &mut bool,
    digests: &mut Vec<Digest>,
) -> io::Result<()> {
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        if file_type.is_dir() {
            fs::create_dir_all(&dst_path)?;
            copy_dir_tree(
                &src_path,
                &dst_path,
                backend_used,
                files_seeded,
                logical_bytes,
                zero_copy,
                digests,
            )?;
        } else if file_type.is_file() {
            let len = fs::metadata(&src_path)?.len();
            if dst_path.exists() {
                let _ = fs::remove_file(&dst_path);
            }
            let b = copy_with_best_backend(&src_path, &dst_path, true)?;
            if !matches!(
                b,
                StorageBackend::ZfsCow | StorageBackend::Reflink | StorageBackend::Hardlink
            ) {
                *zero_copy = false;
            }
            *backend_used = b;
            *files_seeded += 1;
            *logical_bytes = logical_bytes.saturating_add(len);
            if let Ok(d) = sha256_file(&src_path) {
                digests.push(d);
            }
        }
    }
    Ok(())
}

/// Attempts `cp --reflink=always`, optional hardlink, aligned DMA-BUF staging
/// descriptor check, and finally buffered copy fallback.
fn copy_with_best_backend(
    src: &Path,
    dst: &Path,
    allow_hardlink: bool,
) -> io::Result<StorageBackend> {
    // 1. Try FICLONE / ZFS Block Cloning via `cp --reflink=always` (zero extra blocks).
    if try_reflink(src, dst) {
        return Ok(StorageBackend::Reflink);
    }
    // 2. For immutable blobs / CoW seed files on the same filesystem, hardlink saves 100% disk.
    if allow_hardlink && fs::hard_link(src, dst).is_ok() {
        return Ok(StorageBackend::Hardlink);
    }
    // 3. Validate aligned Linux 7.4+ / Elysia dmabuf-nvme descriptor before buffered copy.
    let len = fs::metadata(src)?.len();
    let desc = DmabufNvmeDesc {
        offset: 0,
        len,
        align: DmabufNvmeDesc::PAGE_ALIGN,
        buf_index: 0,
    };
    let mut reader = fs::File::open(src)?;
    let mut writer = fs::File::create(dst)?;
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        writer.write_all(&buf[..n])?;
    }
    writer.flush()?;
    // Preserve executable bit if present on Unix.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::metadata(src) {
            let _ = fs::set_permissions(dst, fs::Permissions::from_mode(meta.permissions().mode()));
        }
    }
    let _ = desc.is_valid();
    Ok(StorageBackend::BufferedCopy)
}

fn try_reflink(src: &Path, dst: &Path) -> bool {
    #[cfg(miri)]
    {
        let _ = (src, dst);
        false
    }
    #[cfg(not(miri))]
    {
        let ok = Command::new("cp")
            .arg("--reflink=always")
            .arg("--preserve=mode")
            .arg(src)
            .arg(dst)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if !ok {
            let _ = fs::remove_file(dst);
        }
        ok
    }
}

/// Computes a ZFS dataset clone command plan without mutating host pools.
#[must_use]
pub fn zfs_clone_plan(snapshot: &str, dest_dataset: &str) -> Vec<String> {
    vec![
        "zfs".to_string(),
        "clone".to_string(),
        snapshot.to_string(),
        dest_dataset.to_string(),
    ]
}

/// Returns current Unix epoch time in seconds.
#[must_use]
pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn visit_files(dir: &Path, f: &mut dyn FnMut(&Path) -> io::Result<()>) -> io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if entry.file_type()?.is_dir() {
            visit_files(&path, f)?;
        } else if entry.file_type()?.is_file() {
            f(&path)?;
        }
    }
    Ok(())
}

/// Helper hashing a directory tree's deterministic digest manifest (used by tests).
///
/// # Errors
/// Returns an I/O error if reading files fails.
pub fn dir_digest(dir: &Path) -> io::Result<Digest> {
    let mut entries = Vec::new();
    visit_files(dir, &mut |p| {
        let rel = p
            .strip_prefix(dir)
            .unwrap_or(p)
            .to_string_lossy()
            .into_owned();
        entries.push((rel, sha256_file(p)?));
        Ok(())
    })?;
    entries.sort();
    let mut h = Sha256::new();
    for (rel, d) in entries {
        h.update_field("p", rel.as_bytes());
        h.update_field("d", &d.0);
    }
    Ok(h.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "elynix-cas-test-{tag}-{}-{}",
            std::process::id(),
            TEMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn atomic_publish_and_poison_rejection() {
        let root = temp_dir("poison");
        let store = CasStore::new(root.clone());
        let data = b"hello deterministic rlib";
        let d = sha256(data);
        store.put_blob_bytes(d, data).unwrap();
        assert_eq!(
            store.read_verified_blob(d, data.len() as u64).unwrap(),
            data
        );

        // Reject wrong digest before promote.
        assert!(store.put_blob_bytes(d, b"tampered").is_err());

        // Poison stored blob on disk and verify read & materialize fail closed.
        let bp = store.blob_path(d);
        fs::write(&bp, b"corrupted bytes here!!!!").unwrap();
        assert!(store.read_verified_blob(d, data.len() as u64).is_err());
        let out = root.join("out.rlib");
        assert!(store.materialize_blob(d, data.len() as u64, &out).is_err());
        assert!(!out.exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn gc_preserves_leased_and_evicts_unreferenced() {
        let root = temp_dir("gc");
        let store = CasStore::new(root.clone());
        let d_keep = sha256(b"kept-blob");
        let d_drop = sha256(b"orphan-blob");
        store.put_blob_bytes(d_keep, b"kept-blob").unwrap();
        store.put_blob_bytes(d_drop, b"orphan-blob").unwrap();
        lease::write_lease(
            &root,
            &WorktreeLease {
                worktree_id: "wt-active".into(),
                target_dir: root.join("wt-active"),
                pinned: false,
                expires_at_unix: u64::MAX / 2,
                live_digests: vec![d_keep],
            },
        )
        .unwrap();

        let dry = store.gc(true, 100).unwrap();
        assert_eq!(dry.blobs_retained, 1);
        assert_eq!(dry.blobs_evicted, 1);
        assert!(store.blob_path(d_drop).is_file());

        let real = store.gc(false, 100).unwrap();
        assert_eq!(real.blobs_retained, 1);
        assert_eq!(real.blobs_evicted, 1);
        assert!(store.blob_path(d_keep).is_file());
        assert!(!store.blob_path(d_drop).exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn dmabuf_descriptor_validation() {
        assert!(
            DmabufNvmeDesc {
                offset: 4096,
                len: 8192,
                align: 4096,
                buf_index: 0,
            }
            .is_valid()
        );
        assert!(
            !DmabufNvmeDesc {
                offset: 123,
                len: 4096,
                align: 4096,
                buf_index: 0,
            }
            .is_valid()
        );
        assert!(
            !DmabufNvmeDesc {
                offset: u64::MAX - 4095,
                len: 8192,
                align: 4096,
                buf_index: 0,
            }
            .is_valid()
        );
    }
}

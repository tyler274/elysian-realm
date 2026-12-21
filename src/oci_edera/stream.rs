//! Zero-temp-disk OCI layer streaming (`ocirender` Apache-2.0 pattern).
//!
//! Streams POSIX ustar tar bytes directly from any `std::io::Read`, verifying
//! the layer `sha256:` digest incrementally via [`crate::live_usb::Sha256`],
//! enforcing bounded memory/zip-bomb budgets, validating every entry path and
//! link target against traversal escapes, tracking OCI whiteouts (`.wh.*`),
//! and emitting a deterministic manifest for SquashFS or Elysia-ZFS snapshot
//! targets without staging temporary layer files to disk.
//!
//! Attribution: design modeled on Edera's `ocirender` (Apache-2.0).

use crate::json;
use crate::live_usb::Sha256;
use crate::oci::{validate_oci_abs_path, validate_zfs_dataset_name};
use std::io::Read;

/// Maximum tar entry path length accepted by the streaming decoder.
pub const MAX_ENTRY_PATH_LEN: usize = 256;

/// Default maximum compressed layer bytes (2 GiB).
pub const DEFAULT_MAX_COMPRESSED_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// Default maximum uncompressed archive payload bytes (8 GiB).
pub const DEFAULT_MAX_UNCOMPRESSED_BYTES: u64 = 8 * 1024 * 1024 * 1024;

/// Default maximum archive entry count per layer.
pub const DEFAULT_MAX_ENTRIES: usize = 200_000;

/// Default maximum expansion ratio (zip-bomb guard).
pub const DEFAULT_MAX_RATIO: u64 = 32;

/// Compression algorithm for SquashFS streaming output targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SquashfsCompression {
    Zstd,
    Lz4,
    Xz,
}

impl SquashfsCompression {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Zstd => "zstd",
            Self::Lz4 => "lz4",
            Self::Xz => "xz",
        }
    }
}

/// Destination backend for zero-temp-disk streamed OCI layers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LayerOutputTarget {
    /// Emit a deterministic read-only SquashFS image.
    Squashfs {
        image_path: String,
        compression: SquashfsCompression,
    },
    /// Stream directly into an Elysia-ZFS dataset snapshot.
    ZfsSnapshot {
        pool: String,
        dataset: String,
        snapshot_name: String,
    },
}

impl LayerOutputTarget {
    pub fn validate(&self) -> Result<(), String> {
        match self {
            Self::Squashfs { image_path, .. } => {
                validate_oci_abs_path(image_path)?;
                if !image_path.ends_with(".sqsh") && !image_path.ends_with(".squashfs") {
                    return Err(format!(
                        "SquashFS target `{image_path}` must end with .sqsh or .squashfs"
                    ));
                }
                Ok(())
            }
            Self::ZfsSnapshot {
                pool,
                dataset,
                snapshot_name,
            } => {
                if pool.is_empty()
                    || pool.contains('/')
                    || !pool
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
                {
                    return Err(format!("invalid ZFS pool name `{pool}`"));
                }
                validate_zfs_dataset_name(dataset)?;
                if !dataset.starts_with(&format!("{pool}/")) && dataset != pool {
                    return Err(format!(
                        "ZFS dataset `{dataset}` does not belong to pool `{pool}`"
                    ));
                }
                if snapshot_name.is_empty()
                    || snapshot_name.len() > 64
                    || !snapshot_name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
                {
                    return Err(format!("invalid ZFS snapshot name `{snapshot_name}`"));
                }
                Ok(())
            }
        }
    }

    pub fn display_target(&self) -> String {
        match self {
            Self::Squashfs {
                image_path,
                compression,
            } => format!("squashfs:{image_path} ({})", compression.as_str()),
            Self::ZfsSnapshot {
                dataset,
                snapshot_name,
                ..
            } => format!("zfs:{dataset}@{snapshot_name}"),
        }
    }
}

/// Resource limits enforced while streaming a single OCI layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LayerStreamBudget {
    pub max_compressed_bytes: u64,
    pub max_uncompressed_bytes: u64,
    pub max_entries: usize,
    pub max_ratio: u64,
}

impl Default for LayerStreamBudget {
    fn default() -> Self {
        Self {
            max_compressed_bytes: DEFAULT_MAX_COMPRESSED_BYTES,
            max_uncompressed_bytes: DEFAULT_MAX_UNCOMPRESSED_BYTES,
            max_entries: DEFAULT_MAX_ENTRIES,
            max_ratio: DEFAULT_MAX_RATIO,
        }
    }
}

/// Pure, overflow-free budget check shared by streaming code and Kani proofs.
pub const fn check_stream_budget(
    budget: LayerStreamBudget,
    compressed_bytes: u64,
    uncompressed_bytes: u64,
    entries: usize,
) -> Result<(), &'static str> {
    if compressed_bytes > budget.max_compressed_bytes {
        return Err("layer compressed byte budget exceeded");
    }
    if uncompressed_bytes > budget.max_uncompressed_bytes {
        return Err("layer uncompressed byte budget exceeded");
    }
    if entries > budget.max_entries {
        return Err("layer entry count budget exceeded");
    }
    if compressed_bytes > 0 && budget.max_ratio > 0 {
        let max_allowed = compressed_bytes.saturating_mul(budget.max_ratio);
        if uncompressed_bytes > max_allowed {
            return Err("layer expansion ratio exceeded (zip-bomb guard)");
        }
    }
    Ok(())
}

/// Validate a canonical `sha256:<64 lowercase hex>` OCI digest byte slice.
pub const fn is_valid_sha256_digest_bytes(bytes: &[u8]) -> bool {
    if bytes.len() != 7 + 64 {
        return false;
    }
    let prefix = b"sha256:";
    let mut i = 0;
    while i < 7 {
        if bytes[i] != prefix[i] {
            return false;
        }
        i += 1;
    }
    while i < bytes.len() {
        let b = bytes[i];
        let hex = (b >= b'0' && b <= b'9') || (b >= b'a' && b <= b'f');
        if !hex {
            return false;
        }
        i += 1;
    }
    true
}

/// Validate an archive entry path (relative, zero traversal, zero control/backslash bytes).
pub fn is_safe_archive_entry_path_bytes(bytes: &[u8]) -> bool {
    if bytes.is_empty() || bytes.len() > MAX_ENTRY_PATH_LEN {
        return false;
    }
    if bytes[0] == b'/' || bytes[0] == b'-' {
        return false;
    }
    let mut i = 0;
    let mut seg_start = 0;
    while i <= bytes.len() {
        let at_end = i == bytes.len();
        if !at_end {
            let b = bytes[i];
            if b < 0x20 || b == 0x7f || b == b'\\' {
                return false;
            }
        }
        if at_end || bytes[i] == b'/' {
            let seg = &bytes[seg_start..i];
            if seg.len() == 2 && seg[0] == b'.' && seg[1] == b'.' {
                return false;
            }
            seg_start = i + 1;
        }
        i += 1;
    }
    true
}

/// Classify OCI whiteout entries relative to their basename.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WhiteoutKind {
    None,
    Delete,
    OpaqueDir,
}

pub fn classify_whiteout(path: &str) -> WhiteoutKind {
    let name = path.rsplit('/').next().unwrap_or(path);
    if name == ".wh..wh..opq" {
        WhiteoutKind::OpaqueDir
    } else if name.starts_with(".wh.") {
        WhiteoutKind::Delete
    } else {
        WhiteoutKind::None
    }
}

/// Validate a symlink or hardlink target so it cannot escape the layer root.
pub fn validate_link_target(
    entry_path: &str,
    target: &str,
    is_hardlink: bool,
) -> Result<(), String> {
    let bytes = target.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_ENTRY_PATH_LEN {
        return Err(format!("invalid link target length for `{entry_path}`"));
    }
    if bytes.iter().any(|&b| b < 0x20 || b == 0x7f || b == b'\\') {
        return Err(format!(
            "link target contains control/backslash byte for `{entry_path}`"
        ));
    }
    if is_hardlink {
        if !is_safe_archive_entry_path_bytes(bytes) {
            return Err(format!(
                "hardlink target `{target}` for `{entry_path}` must be safe and relative"
            ));
        }
        return Ok(());
    }
    if bytes[0] == b'/' {
        return Err(format!(
            "symlink target `{target}` for `{entry_path}` must not be absolute"
        ));
    }
    // Track normalized depth from entry's parent directory; fail if escaping above root.
    let mut depth: i32 = entry_path
        .trim_end_matches('/')
        .rsplit_once('/')
        .map_or(0, |(dir, _)| {
            dir.split('/')
                .filter(|s| !s.is_empty() && *s != ".")
                .count() as i32
        });
    for seg in target.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            depth -= 1;
            if depth < 0 {
                return Err(format!(
                    "symlink `{entry_path}` -> `{target}` escapes layer root"
                ));
            }
        } else {
            depth += 1;
        }
    }
    Ok(())
}

/// Summary emitted after streaming and verifying a single OCI tar layer with zero temp disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamedLayerManifest {
    pub digest: String,
    pub target: String,
    pub bytes_hashed: u64,
    pub entries: usize,
    pub regular_files: usize,
    pub directories: usize,
    pub symlinks: usize,
    pub hardlinks: usize,
    pub whiteouts: usize,
    pub opaque_dirs: usize,
    pub temp_disk_bytes: u64,
}

impl StreamedLayerManifest {
    pub fn to_json(&self) -> json::Value {
        json::Value::obj([
            ("digest", json::Value::str(&self.digest)),
            ("target", json::Value::str(&self.target)),
            ("bytes_hashed", json::Value::Int(self.bytes_hashed as i64)),
            ("entries", json::Value::Int(self.entries as i64)),
            ("regular_files", json::Value::Int(self.regular_files as i64)),
            ("directories", json::Value::Int(self.directories as i64)),
            ("symlinks", json::Value::Int(self.symlinks as i64)),
            ("hardlinks", json::Value::Int(self.hardlinks as i64)),
            ("whiteouts", json::Value::Int(self.whiteouts as i64)),
            ("opaque_dirs", json::Value::Int(self.opaque_dirs as i64)),
            (
                "temp_disk_bytes",
                json::Value::Int(self.temp_disk_bytes as i64),
            ),
        ])
    }
}

fn cstr_trim(field: &[u8]) -> Result<&str, String> {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    std::str::from_utf8(&field[..end]).map_err(|_| "tar header contains non-UTF-8 field".into())
}

fn parse_octal_u64(field: &[u8]) -> Result<u64, String> {
    let s = cstr_trim(field)?.trim();
    if s.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(s, 8).map_err(|_| format!("invalid tar octal field `{s}`"))
}

fn read_exact_or_eof<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<bool, String> {
    let mut filled = 0;
    while filled < buf.len() {
        let n = reader
            .read(&mut buf[filled..])
            .map_err(|e| format!("stream read error: {e}"))?;
        if n == 0 {
            if filled == 0 {
                return Ok(false);
            }
            return Err("truncated tar stream".into());
        }
        filled += n;
    }
    Ok(true)
}

/// Stream a POSIX ustar tar layer directly from `reader`, verifying `expected_digest`
/// incrementally with zero temporary disk staging.
pub fn stream_oci_tar_layer<R: Read>(
    reader: &mut R,
    expected_digest: &str,
    target: &LayerOutputTarget,
    budget: LayerStreamBudget,
) -> Result<StreamedLayerManifest, String> {
    target.validate()?;
    if !is_valid_sha256_digest_bytes(expected_digest.as_bytes()) {
        return Err(format!(
            "invalid expected OCI digest `{expected_digest}` (expected sha256:<64 lower hex>)"
        ));
    }

    let mut hasher = Sha256::new();
    let mut hdr = [0u8; 512];
    let mut scratch = [0u8; 4096];
    let mut bytes_hashed: u64 = 0;
    let mut payload_total: u64 = 0;
    let mut entries: usize = 0;
    let mut regular_files: usize = 0;
    let mut directories: usize = 0;
    let mut symlinks: usize = 0;
    let mut hardlinks: usize = 0;
    let mut whiteouts: usize = 0;
    let mut opaque_dirs: usize = 0;

    while read_exact_or_eof(reader, &mut hdr)? {
        hasher.update(&hdr);
        bytes_hashed = bytes_hashed.saturating_add(512);
        if hdr.iter().all(|&b| b == 0) {
            // Drain any remaining zero trailer blocks while continuing hash verification.
            while read_exact_or_eof(reader, &mut hdr)? {
                hasher.update(&hdr);
                bytes_hashed = bytes_hashed.saturating_add(512);
                if !hdr.iter().all(|&b| b == 0) {
                    return Err("unexpected non-zero tar block after EOF marker".into());
                }
            }
            break;
        }

        let name = cstr_trim(&hdr[0..100])?;
        let prefix = cstr_trim(&hdr[345..500])?;
        let full_path = if prefix.is_empty() {
            name.to_string()
        } else {
            format!("{prefix}/{name}")
        };
        let normalized = full_path.trim_start_matches("./");
        if !is_safe_archive_entry_path_bytes(normalized.as_bytes()) {
            return Err(format!("unsafe archive entry path `{full_path}`"));
        }

        let size = parse_octal_u64(&hdr[124..136])?;
        let typeflag = hdr[156];
        entries = entries.saturating_add(1);
        payload_total = payload_total.saturating_add(size);
        check_stream_budget(budget, bytes_hashed, payload_total, entries)
            .map_err(str::to_string)?;

        match classify_whiteout(normalized) {
            WhiteoutKind::Delete => whiteouts += 1,
            WhiteoutKind::OpaqueDir => opaque_dirs += 1,
            WhiteoutKind::None => {}
        }

        match typeflag {
            b'0' | 0 => regular_files += 1,
            b'5' => directories += 1,
            b'2' => {
                let linkname = cstr_trim(&hdr[157..257])?;
                validate_link_target(normalized, linkname, false)?;
                symlinks += 1;
            }
            b'1' => {
                let linkname = cstr_trim(&hdr[157..257])?;
                validate_link_target(normalized, linkname, true)?;
                hardlinks += 1;
            }
            other => {
                return Err(format!(
                    "disallowed tar entry typeflag `0x{other:02x}` at `{normalized}`"
                ));
            }
        }

        // Stream payload + 512-byte padding directly into the SHA-256 hasher (zero temp disk).
        let padded = size
            .checked_add(511)
            .map(|v| (v / 512) * 512)
            .ok_or_else(|| "tar entry size overflow".to_string())?;
        let mut remaining = padded;
        while remaining > 0 {
            let chunk = (remaining as usize).min(scratch.len());
            if !read_exact_or_eof(reader, &mut scratch[..chunk])? {
                return Err("truncated tar entry payload".into());
            }
            hasher.update(&scratch[..chunk]);
            bytes_hashed = bytes_hashed.saturating_add(chunk as u64);
            remaining -= chunk as u64;
            check_stream_budget(budget, bytes_hashed, payload_total, entries)
                .map_err(str::to_string)?;
        }
    }

    let actual_digest = format!("sha256:{}", hasher.finalize_hex());
    if actual_digest != expected_digest {
        return Err(format!(
            "OCI layer digest mismatch: expected `{expected_digest}`, got `{actual_digest}`"
        ));
    }

    Ok(StreamedLayerManifest {
        digest: actual_digest,
        target: target.display_target(),
        bytes_hashed,
        entries,
        regular_files,
        directories,
        symlinks,
        hardlinks,
        whiteouts,
        opaque_dirs,
        temp_disk_bytes: 0,
    })
}

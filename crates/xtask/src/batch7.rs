//! Pure-Rust ports of `audit-compression-symbols`, `simpipe_diff_verify`, and
//! `pipewire_abi_oracle` (`DAB-3503`, `M63.5` Batch 7).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use crate::batch5::load_bounded_json_object;
use crate::mini_json::{Json, parse_json_strict};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Maximum byte size accepted for Batch 7 JSON fixtures and trace bundles (4 MiB).
pub const MAX_BATCH7_JSON_BYTES: usize = 4 * 1_048_576;

/// Schema version expected by `simpipe-diff-verify`.
pub const SIMPIPE_SCHEMA_VERSION: i64 = 1;

/// Minimum expected `pw_*` C-ABI exports checked by `pipewire-abi-oracle`.
pub const EXPECTED_PW_EXPORT_COUNT: usize = 44;

/// Minimum expected `jack_*` C-ABI exports checked by `pipewire-abi-oracle`.
pub const EXPECTED_JACK_EXPORT_COUNT: usize = 20;

const HWPROBE_IMA_FD: u64 = 1 << 0;
const HWPROBE_IMA_C: u64 = 1 << 1;
const HWPROBE_IMA_V: u64 = 1 << 2;

const SHA256_INIT: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

const SHA256_K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

/// Computes the lowercase hexadecimal FIPS 180-4 SHA-256 digest of `data`.
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = data.to_vec();
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut state = SHA256_INIT;
    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (slot, word_bytes) in w.iter_mut().take(16).zip(chunk.as_chunks::<4>().0) {
            *slot = u32::from_be_bytes(*word_bytes);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
        for (&k, &wi) in SHA256_K.iter().zip(w.iter()) {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(k)
                .wrapping_add(wi);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }

    let mut out = String::with_capacity(64);
    for word in state {
        for byte in word.to_be_bytes() {
            out.push_str(&format!("{byte:02x}"));
        }
    }
    out
}

/// Metadata for a tracked M67.2 Rust compression drop-in SONAME.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompressionLibrary {
    /// Dynamic shared library SONAME.
    pub soname: &'static str,
    /// Rust replacement backend identifier.
    pub backend: &'static str,
    /// Upstream repository description.
    pub upstream: &'static str,
    /// Rollout stage (`active` or `staged`).
    pub stage: &'static str,
    /// Required exported symbols for parity.
    pub required_symbols: &'static [&'static str],
}

/// Ordered registry of M67.2 compression drop-in libraries.
pub const COMPRESSION_LIBRARIES: [CompressionLibrary; 5] = [
    CompressionLibrary {
        soname: "libz.so.1",
        backend: "zlib-rs",
        upstream: "trifecta-tech-foundation/zlib-rs (libz-rs-sys-cdylib)",
        stage: "active",
        required_symbols: &[
            "adler32",
            "compress",
            "compress2",
            "crc32",
            "deflate",
            "deflateEnd",
            "deflateInit2_",
            "deflateInit_",
            "deflateReset",
            "gzclose",
            "gzopen",
            "gzread",
            "gzwrite",
            "inflate",
            "inflateEnd",
            "inflateInit2_",
            "inflateInit_",
            "inflateReset",
            "uncompress",
            "zError",
            "zlibCompileFlags",
            "zlibVersion",
        ],
    },
    CompressionLibrary {
        soname: "libbz2.so.1",
        backend: "libbzip2-rs",
        upstream: "trifecta-tech-foundation/libbzip2-rs",
        stage: "active",
        required_symbols: &[
            "BZ2_bzBuffToBuffCompress",
            "BZ2_bzBuffToBuffDecompress",
            "BZ2_bzCompress",
            "BZ2_bzCompressEnd",
            "BZ2_bzCompressInit",
            "BZ2_bzDecompress",
            "BZ2_bzDecompressEnd",
            "BZ2_bzDecompressInit",
            "BZ2_bzRead",
            "BZ2_bzReadClose",
            "BZ2_bzReadOpen",
            "BZ2_bzWrite",
            "BZ2_bzWriteClose",
            "BZ2_bzWriteOpen",
            "BZ2_bzlibVersion",
        ],
    },
    CompressionLibrary {
        soname: "libzstd.so.1",
        backend: "ruzstd",
        upstream: "KillingSpark/zstd-rs (ruzstd C-ABI shim)",
        stage: "staged",
        required_symbols: &[
            "ZSTD_compress",
            "ZSTD_createCCtx",
            "ZSTD_createDCtx",
            "ZSTD_decompress",
            "ZSTD_freeCCtx",
            "ZSTD_freeDCtx",
            "ZSTD_getErrorName",
            "ZSTD_getFrameContentSize",
            "ZSTD_isError",
            "ZSTD_versionNumber",
        ],
    },
    CompressionLibrary {
        soname: "liblzma.so.5",
        backend: "lzma-rs",
        upstream: "gendx/lzma-rs (C-ABI shim)",
        stage: "staged",
        required_symbols: &[
            "lzma_code",
            "lzma_crc32",
            "lzma_crc64",
            "lzma_easy_encoder",
            "lzma_end",
            "lzma_stream_decoder",
            "lzma_version_number",
        ],
    },
    CompressionLibrary {
        soname: "libbrotlidec.so.1",
        backend: "rust-brotli",
        upstream: "dropbox/rust-brotli (C-ABI shim)",
        stage: "staged",
        required_symbols: &[
            "BrotliDecoderCreateInstance",
            "BrotliDecoderDecompress",
            "BrotliDecoderDecompressStream",
            "BrotliDecoderDestroyInstance",
            "BrotliDecoderVersion",
        ],
    },
];

fn as_int(val: &Json) -> Option<i64> {
    match val {
        Json::Int(n) => Some(*n),
        _ => None,
    }
}

fn as_bool(val: &Json) -> Option<bool> {
    match val {
        Json::Bool(b) => Some(*b),
        _ => None,
    }
}

fn as_u64(val: &Json) -> Option<u64> {
    match val {
        Json::Int(n) if *n >= 0 => Some(*n as u64),
        _ => None,
    }
}

fn find_compression_lib(soname: &str) -> Option<&'static CompressionLibrary> {
    COMPRESSION_LIBRARIES.iter().find(|l| l.soname == soname)
}

/// Extracts sorted unique `DT_NEEDED` library names from `readelf -d` stdout.
#[must_use]
pub fn parse_readelf_dynamic_needed(text: &str) -> Vec<String> {
    let mut needed = BTreeSet::new();
    for line in text.lines() {
        let Some((_, rest)) = line.split_once("(NEEDED)") else {
            continue;
        };
        let Some((_, after_label)) = rest.split_once("Shared library:") else {
            continue;
        };
        let trimmed = after_label.trim();
        if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            let name = inner.trim();
            if !name.is_empty() {
                needed.insert(name.to_string());
            }
        }
    }
    needed.into_iter().collect()
}

/// Extracts sorted unique dynamic symbol names from `readelf -Ws` stdout.
#[must_use]
pub fn parse_readelf_symbols(text: &str, include_undefined: bool) -> Vec<String> {
    let mut symbols = BTreeSet::new();
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let (
            Some(num),
            Some(val),
            Some(size),
            Some(_ty),
            Some(binding),
            Some(_vis),
            Some(ndx),
            Some(raw_name),
        ) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        )
        else {
            continue;
        };
        let Some(digits) = num.strip_suffix(':') else {
            continue;
        };
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        if val.is_empty() || !val.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        if size.is_empty() || !size.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        if binding != "GLOBAL" && binding != "WEAK" {
            continue;
        }
        let is_und = ndx == "UND";
        if include_undefined != is_und {
            continue;
        }
        let clean = raw_name.split_once('@').map_or(raw_name, |(base, _)| base);
        if !clean.is_empty() {
            symbols.insert(clean.to_string());
        }
    }
    symbols.into_iter().collect()
}

/// Runs `readelf` safely (argv-only, rejecting symlinks and non-regular files).
pub fn run_readelf(args: &[&str], target: &Path) -> Result<String, String> {
    let meta = fs::symlink_metadata(target)
        .map_err(|e| format!("refusing non-regular ELF target {}: {e}", target.display()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "refusing non-regular ELF target: {}",
            target.display()
        ));
    }
    let out = Command::new("readelf")
        .args(args)
        .arg(target)
        .output()
        .map_err(|e| format!("failed to run readelf: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "readelf failed for {} ({})",
            target.display(),
            out.status
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Computes per-library compression symbol parity against baseline or demanded symbols.
pub fn evaluate_compression_parity(
    soname: &str,
    provided_symbols: &[String],
    demanded_symbols: Option<&[String]>,
) -> Result<BTreeMap<String, Json>, String> {
    let Some(meta) = find_compression_lib(soname) else {
        return Err(format!("unknown compression library: {soname}"));
    };
    let baseline_set: BTreeSet<String> = meta
        .required_symbols
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    let required_set: BTreeSet<String> = match demanded_symbols {
        Some(dem) if !dem.is_empty() => dem.iter().cloned().collect(),
        _ => baseline_set.clone(),
    };
    let provided_set: BTreeSet<String> = provided_symbols
        .iter()
        .filter(|s| !s.is_empty())
        .map(|s| s.split_once('@').map_or(s.as_str(), |(b, _)| b).to_string())
        .collect();

    let missing: Vec<String> = required_set.difference(&provided_set).cloned().collect();
    let extra: Vec<String> = provided_set.difference(&baseline_set).cloned().collect();
    let matched = required_set.len().saturating_sub(missing.len());
    let coverage_pct = if required_set.is_empty() {
        100.0
    } else {
        (((matched as f64) / (required_set.len() as f64)) * 100.0 * 100.0).round() / 100.0
    };

    let mut row = BTreeMap::new();
    row.insert("soname".to_string(), Json::Str(soname.to_string()));
    row.insert("backend".to_string(), Json::Str(meta.backend.to_string()));
    row.insert("upstream".to_string(), Json::Str(meta.upstream.to_string()));
    row.insert("stage".to_string(), Json::Str(meta.stage.to_string()));
    row.insert(
        "required_count".to_string(),
        Json::Int(i64::try_from(required_set.len()).unwrap_or(i64::MAX)),
    );
    row.insert(
        "provided_count".to_string(),
        Json::Int(i64::try_from(provided_set.len()).unwrap_or(i64::MAX)),
    );
    row.insert(
        "matched_count".to_string(),
        Json::Int(i64::try_from(matched).unwrap_or(i64::MAX)),
    );
    row.insert("coverage_pct".to_string(), Json::Float(coverage_pct));
    row.insert(
        "missing".to_string(),
        Json::Array(missing.iter().cloned().map(Json::Str).collect()),
    );
    row.insert(
        "extra".to_string(),
        Json::Array(extra.into_iter().map(Json::Str).collect()),
    );
    row.insert("parity_ok".to_string(), Json::Bool(missing.is_empty()));
    Ok(row)
}

fn json_string_vec(val: &Json, label: &str) -> Result<Vec<String>, String> {
    let Some(items) = val.as_array() else {
        return Err(format!("{label} must be a list of strings"));
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let Some(s) = item.as_str() else {
            return Err(format!("{label} must be a list of strings"));
        };
        out.push(s.to_string());
    }
    Ok(out)
}

/// Validates an offline compression symbol-parity JSON fixture.
pub fn evaluate_compression_fixture(
    doc: &BTreeMap<String, Json>,
    only_library: Option<&str>,
) -> Result<BTreeMap<String, Json>, String> {
    let Some(libs) = doc.get("libraries").and_then(Json::as_array) else {
        return Err("fixture must be a JSON object with a 'libraries' list".to_string());
    };
    let mut results = Vec::new();
    let mut all_ok = true;
    for raw in libs {
        let Some(entry) = raw.as_object() else {
            return Err("each library entry must be an object".to_string());
        };
        let Some(soname) = entry.get("soname").and_then(Json::as_str) else {
            return Err("library entry missing string 'soname'".to_string());
        };
        let Some(provided_val) = entry.get("provided_symbols") else {
            return Err(format!(
                "library {soname} 'provided_symbols' must be a list of strings"
            ));
        };
        let provided = json_string_vec(
            provided_val,
            &format!("library {soname} 'provided_symbols'"),
        )?;
        let demanded = match entry.get("demanded_symbols") {
            None | Some(Json::Null) => None,
            Some(v) => Some(json_string_vec(
                v,
                &format!("library {soname} 'demanded_symbols'"),
            )?),
        };
        if let Some(filter) = only_library
            && soname != filter
        {
            continue;
        }
        let item = evaluate_compression_parity(soname, &provided, demanded.as_deref())?;
        if item.get("parity_ok").and_then(as_bool) != Some(true) {
            all_ok = false;
        }
        results.push(Json::Object(item));
    }
    if let Some(filter) = only_library
        && results.is_empty()
    {
        return Err(format!("library {filter} not found in input"));
    }
    let mut report = BTreeMap::new();
    report.insert("milestone".to_string(), Json::Str("M67.2".to_string()));
    report.insert("ticket".to_string(), Json::Str("DAB-3671".to_string()));
    report.insert("mode".to_string(), Json::Str("offline-fixture".to_string()));
    report.insert("libraries".to_string(), Json::Array(results));
    report.insert("all_parity_ok".to_string(), Json::Bool(all_ok));
    Ok(report)
}

/// Renders a compression parity report as a Markdown table.
#[must_use]
pub fn format_compression_markdown(report: &BTreeMap<String, Json>) -> String {
    let mut lines = vec![
        "# M67.2 Rust Compression Symbol Parity Report (`DAB-3671`)".to_string(),
        String::new(),
        "| SONAME | Backend | Stage | Matched / Required | Coverage | Parity | Missing |"
            .to_string(),
        "| --- | --- | --- | --- | --- | --- | --- |".to_string(),
    ];
    if let Some(libs) = report.get("libraries").and_then(Json::as_array) {
        for raw in libs {
            if let Some(item) = raw.as_object() {
                let soname = item.get("soname").and_then(Json::as_str).unwrap_or("");
                let backend = item.get("backend").and_then(Json::as_str).unwrap_or("");
                let stage = item.get("stage").and_then(Json::as_str).unwrap_or("");
                let matched = item.get("matched_count").and_then(as_int).unwrap_or(0);
                let required = item.get("required_count").and_then(as_int).unwrap_or(0);
                let pct = match item.get("coverage_pct") {
                    Some(Json::Float(f)) => *f,
                    Some(Json::Int(n)) => *n as f64,
                    _ => 0.0,
                };
                let status = if item.get("parity_ok").and_then(as_bool) == Some(true) {
                    "OK"
                } else {
                    "MISSING"
                };
                let missing_joined = item
                    .get("missing")
                    .and_then(Json::as_array)
                    .map(|arr| {
                        let names: Vec<&str> = arr.iter().filter_map(Json::as_str).collect();
                        if names.is_empty() {
                            "-".to_string()
                        } else {
                            names.join(", ")
                        }
                    })
                    .unwrap_or_else(|| "-".to_string());
                lines.push(format!(
                    "| `{soname}` | `{backend}` | `{stage}` | {matched} / {required} | {pct:.2}% | {status} | {missing_joined} |"
                ));
            }
        }
    }
    lines.push(String::new());
    lines.join("\n")
}

/// Atomically writes `text` to `path`, rejecting symlink targets.
pub fn atomic_write_no_symlink(path: &Path, text: &str) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(format!("refusing symlink output path: {}", path.display()));
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("output");
    let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let tmp_path = parent.join(format!(".{name}.tmp.{}.{seq}.{nanos}", std::process::id()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
        .map_err(|e| format!("create temp {}: {e}", tmp_path.display()))?;
    let write_res = file
        .write_all(text.as_bytes())
        .and_then(|()| file.sync_all());
    drop(file);
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("write {}: {e}", tmp_path.display()));
    }
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "rename {} -> {}: {e}",
            tmp_path.display(),
            path.display()
        ));
    }
    Ok(())
}

/// Loads a JSON file strictly, rejecting duplicate object keys and enforcing `max_bytes`.
pub fn load_strict_json_object(
    path: &Path,
    max_bytes: usize,
) -> Result<BTreeMap<String, Json>, String> {
    let meta =
        fs::metadata(path).map_err(|e| format!("missing JSON file {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("missing JSON file: {}", path.display()));
    }
    let cap_u64 = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    if meta.len() > cap_u64 {
        return Err(format!(
            "JSON file {} exceeds max byte cap ({} > {max_bytes})",
            path.display(),
            meta.len()
        ));
    }
    let file = fs::File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let mut raw = Vec::new();
    file.take(cap_u64.saturating_add(1))
        .read_to_end(&mut raw)
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    if raw.len() > max_bytes {
        return Err(format!(
            "JSON file {} exceeds max byte cap ({} > {max_bytes})",
            path.display(),
            raw.len()
        ));
    }
    let text = String::from_utf8(raw).map_err(|_| format!("non-UTF-8 JSON: {}", path.display()))?;
    match parse_json_strict(&text)? {
        Json::Object(map) => Ok(map),
        _ => Err("root JSON value must be an object".to_string()),
    }
}

fn check_exact_keys(
    map: &BTreeMap<String, Json>,
    expected: &[&str],
    label: &str,
) -> Result<(), String> {
    let exp_set: BTreeSet<&str> = expected.iter().copied().collect();
    if map.len() != exp_set.len() || !map.keys().all(|k| exp_set.contains(k.as_str())) {
        return Err(format!("{label} keys mismatch"));
    }
    Ok(())
}

fn is_canonical_x86_va(addr: u64) -> bool {
    let top = addr >> 47;
    top == 0 || top == 0x1_FFFF
}

fn verify_rvv_vsetvl(rvv: &BTreeMap<String, Json>) -> Result<(), String> {
    check_exact_keys(
        rvv,
        &[
            "vlen_bits",
            "elen_bits",
            "sew_bits",
            "lmul_code",
            "avl",
            "vl",
        ],
        "rvv",
    )?;
    let vlen = rvv
        .get("vlen_bits")
        .and_then(as_u64)
        .ok_or("invalid RVV VLEN")?;
    let elen = rvv
        .get("elen_bits")
        .and_then(as_u64)
        .ok_or("invalid RVV ELEN")?;
    let sew = rvv
        .get("sew_bits")
        .and_then(as_u64)
        .ok_or("invalid RVV SEW")?;
    let lmul_code = rvv
        .get("lmul_code")
        .and_then(as_u64)
        .ok_or("unsupported RVV LMUL code")?;
    let avl = rvv.get("avl").and_then(as_u64).ok_or("invalid RVV AVL")?;
    let vl = rvv.get("vl").and_then(as_u64).ok_or("invalid RVV VL")?;

    if !(32..=64).contains(&elen) || !elen.is_power_of_two() {
        return Err("invalid RVV ELEN".to_string());
    }
    if vlen < elen || vlen > 65_536 || !vlen.is_power_of_two() {
        return Err("invalid RVV VLEN".to_string());
    }
    if !matches!(sew, 8 | 16 | 32 | 64) || sew > elen {
        return Err("invalid RVV SEW".to_string());
    }
    let lmul_mult = match lmul_code {
        0 => 1u64,
        1 => 2,
        2 => 4,
        3 => 8,
        _ => return Err("unsupported RVV LMUL code".to_string()),
    };
    let vlmax = vlen
        .checked_mul(lmul_mult)
        .and_then(|num| num.checked_div(sew))
        .ok_or("RVV vlmax overflow")?;
    let expected_vl = avl.min(vlmax);
    if vl != expected_vl {
        return Err(format!(
            "RVV vsetvl mismatch: expected vl={expected_vl}, got {vl}"
        ));
    }
    Ok(())
}

fn classify_rv64_word(word: u64) -> &'static str {
    if word == 0x0000_0073 {
        return "ecall";
    }
    match word & 0x7F {
        0x0F => "barrier",
        0x13 | 0x1B | 0x17 | 0x33 | 0x37 | 0x3B => "alu",
        0x63 | 0x67 | 0x6F => "branch",
        _ => "unknown",
    }
}

fn rv64_expected_class(kind: &str) -> &'static str {
    match kind {
        "addi" | "add" | "sub" | "lui" | "auipc" => "alu",
        "jal" | "beq" | "bne" => "branch",
        "fence" | "sfence.vma" => "barrier",
        "ecall" => "ecall",
        _ => "unknown",
    }
}

fn json_escape_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn format_py_regs(regs: &[u64]) -> String {
    let parts: Vec<String> = regs.iter().map(u64::to_string).collect();
    format!("[{}]", parts.join(", "))
}

fn verify_rv64_trace(trace: &BTreeMap<String, Json>) -> Result<String, String> {
    let name = trace
        .get("name")
        .and_then(Json::as_str)
        .ok_or("missing trace name")?;
    let arch = trace
        .get("arch")
        .and_then(Json::as_str)
        .ok_or("missing arch")?;
    let ima_ext = trace.get("hwprobe_ima_ext_0").and_then(as_u64).unwrap_or(0);
    let mut required_bits = HWPROBE_IMA_FD | HWPROBE_IMA_C;
    if arch == "riscv64gcv" {
        required_bits |= HWPROBE_IMA_V;
        let rvv = trace
            .get("rvv")
            .and_then(Json::as_object)
            .ok_or("riscv64gcv trace missing rvv block")?;
        verify_rvv_vsetvl(rvv)?;
    } else if (ima_ext & HWPROBE_IMA_V) != 0 {
        return Err("riscv64gc trace must not advertise HWPROBE_IMA_V".to_string());
    }
    if (ima_ext & required_bits) != required_bits {
        return Err("hwprobe_ima_ext_0 missing required ISA bits".to_string());
    }

    let mut regs = [0u64; 32];
    let mut pc = trace
        .get("initial_pc")
        .and_then(as_u64)
        .ok_or("missing initial_pc")?;
    if (pc & 1) != 0 {
        return Err("initial RV64 PC unaligned".to_string());
    }
    let steps = trace
        .get("steps")
        .and_then(Json::as_array)
        .filter(|s| !s.is_empty())
        .ok_or("empty trace")?;
    let step_keys = [
        "seq",
        "pc",
        "insn_word",
        "kind",
        "rd",
        "rs1",
        "rs2",
        "imm",
        "next_pc",
        "rd_value",
        "sp",
        "ecall_raised",
    ];

    for (idx, raw_step) in steps.iter().enumerate() {
        let step = raw_step.as_object().ok_or("step must be object")?;
        check_exact_keys(step, &step_keys, &format!("step {idx}"))?;
        let seq = step.get("seq").and_then(as_u64).ok_or("invalid seq")?;
        if seq != idx as u64 {
            return Err(format!("step {idx}: non-monotonic seq {seq}"));
        }
        let sp = step.get("sp").and_then(as_u64).ok_or("invalid sp")?;
        if (sp & 15) != 0 {
            return Err(format!("step {idx}: unaligned sp"));
        }
        let step_pc = step.get("pc").and_then(as_u64).ok_or("invalid pc")?;
        if step_pc != pc {
            return Err(format!("step {idx}: pc mismatch {step_pc} != {pc}"));
        }
        let kind = step
            .get("kind")
            .and_then(Json::as_str)
            .ok_or("invalid kind")?;
        let word = step
            .get("insn_word")
            .and_then(as_u64)
            .ok_or("invalid insn_word")?;
        if word != 0 && classify_rv64_word(word) != rv64_expected_class(kind) {
            return Err(format!("step {idx}: insn_word class mismatch"));
        }
        let rd = usize::try_from(step.get("rd").and_then(as_u64).ok_or("invalid rd")?)
            .map_err(|_| format!("step {idx}: register out of range"))?;
        let rs1 = usize::try_from(step.get("rs1").and_then(as_u64).ok_or("invalid rs1")?)
            .map_err(|_| format!("step {idx}: register out of range"))?;
        let rs2 = usize::try_from(step.get("rs2").and_then(as_u64).ok_or("invalid rs2")?)
            .map_err(|_| format!("step {idx}: register out of range"))?;
        if rd >= 32 || rs1 >= 32 || rs2 >= 32 {
            return Err(format!("step {idx}: register out of range"));
        }
        let imm = step.get("imm").and_then(as_int).ok_or("invalid imm")?;
        let mut ecall = false;
        let mut writes_rd = false;
        match kind {
            "addi" => {
                if !(-2048..=2047).contains(&imm) {
                    return Err(format!("step {idx}: addi imm out of range"));
                }
                let val = regs[rs1].wrapping_add_signed(imm);
                if rd != 0 {
                    regs[rd] = val;
                }
                pc = pc.wrapping_add(4);
                writes_rd = true;
            }
            "add" => {
                let val = regs[rs1].wrapping_add(regs[rs2]);
                if rd != 0 {
                    regs[rd] = val;
                }
                pc = pc.wrapping_add(4);
                writes_rd = true;
            }
            "sub" => {
                let val = regs[rs1].wrapping_sub(regs[rs2]);
                if rd != 0 {
                    regs[rd] = val;
                }
                pc = pc.wrapping_add(4);
                writes_rd = true;
            }
            "fence" => {
                pc = pc.wrapping_add(4);
            }
            "ecall" => {
                ecall = true;
            }
            _ => return Err(format!("step {idx}: unsupported rv64 kind {kind}")),
        }
        if step.get("ecall_raised").and_then(as_bool) != Some(ecall) {
            return Err(format!("step {idx}: ecall outcome mismatch"));
        }
        let next_pc = step
            .get("next_pc")
            .and_then(as_u64)
            .ok_or("invalid next_pc")?;
        if next_pc != pc {
            return Err(format!("step {idx}: next_pc mismatch {next_pc} != {pc}"));
        }
        let rd_value = step
            .get("rd_value")
            .and_then(as_u64)
            .ok_or("invalid rd_value")?;
        if writes_rd && regs[rd] != rd_value {
            return Err(format!(
                "step {idx}: rd x{rd} mismatch {rd_value} != {}",
                regs[rd]
            ));
        }
    }
    let payload = format!(
        "{{\"name\": {}, \"pc\": {pc}, \"regs\": {}}}",
        json_escape_str(name),
        format_py_regs(&regs)
    );
    Ok(sha256_hex(payload.as_bytes()))
}

fn verify_aarch64_trace(trace: &BTreeMap<String, Json>) -> Result<String, String> {
    let name = trace
        .get("name")
        .and_then(Json::as_str)
        .ok_or("missing trace name")?;
    let mut regs = [0u64; 31];
    let mut pc = trace
        .get("initial_pc")
        .and_then(as_u64)
        .ok_or("missing initial_pc")?;
    if (pc & 3) != 0 {
        return Err("initial AArch64 PC must be 4-byte aligned".to_string());
    }
    let steps = trace
        .get("steps")
        .and_then(Json::as_array)
        .filter(|s| !s.is_empty())
        .ok_or("empty trace")?;
    let step_keys = [
        "seq", "pc", "kind", "rd", "rs1", "rs2", "imm", "next_pc", "rd_value", "sp", "trapped",
    ];
    for (idx, raw_step) in steps.iter().enumerate() {
        let step = raw_step.as_object().ok_or("step must be object")?;
        check_exact_keys(step, &step_keys, &format!("step {idx}"))?;
        let seq = step.get("seq").and_then(as_u64).ok_or("invalid seq")?;
        if seq != idx as u64 {
            return Err(format!("step {idx}: non-monotonic seq"));
        }
        let sp = step.get("sp").and_then(as_u64).ok_or("invalid sp")?;
        if (sp & 15) != 0 {
            return Err(format!("step {idx}: AAPCS64 sp must be 16-byte aligned"));
        }
        if step.get("pc").and_then(as_u64) != Some(pc) {
            return Err(format!("step {idx}: pc mismatch"));
        }
        let kind = step
            .get("kind")
            .and_then(Json::as_str)
            .ok_or("invalid kind")?;
        let rd = usize::try_from(step.get("rd").and_then(as_u64).ok_or("invalid rd")?)
            .map_err(|_| format!("step {idx}: register out of range"))?;
        let rs1 = usize::try_from(step.get("rs1").and_then(as_u64).ok_or("invalid rs1")?)
            .map_err(|_| format!("step {idx}: register out of range"))?;
        if rd >= 31 || rs1 >= 31 {
            return Err(format!("step {idx}: register out of range"));
        }
        let imm = step.get("imm").and_then(as_int).ok_or("invalid imm")?;
        let mut trapped = false;
        let mut writes_rd = false;
        match kind {
            "bti_c" => {
                pc = pc.wrapping_add(4);
            }
            "movz" => {
                regs[rd] = imm as u64;
                pc = pc.wrapping_add(4);
                writes_rd = true;
            }
            "add_imm" => {
                regs[rd] = regs[rs1].wrapping_add_signed(imm);
                pc = pc.wrapping_add(4);
                writes_rd = true;
            }
            "svc" => {
                trapped = true;
            }
            _ => return Err(format!("step {idx}: unsupported aarch64 kind {kind}")),
        }
        if step.get("trapped").and_then(as_bool) != Some(trapped) {
            return Err(format!("step {idx}: trap mismatch"));
        }
        if step.get("next_pc").and_then(as_u64) != Some(pc) {
            return Err(format!("step {idx}: next_pc mismatch"));
        }
        let rd_value = step
            .get("rd_value")
            .and_then(as_u64)
            .ok_or("invalid rd_value")?;
        if writes_rd && regs[rd] != rd_value {
            return Err(format!("step {idx}: rd mismatch"));
        }
    }
    let payload = format!(
        "{{\"name\": {}, \"pc\": {pc}, \"regs\": {}}}",
        json_escape_str(name),
        format_py_regs(&regs)
    );
    Ok(sha256_hex(payload.as_bytes()))
}

fn verify_x86_64_trace(trace: &BTreeMap<String, Json>) -> Result<String, String> {
    let name = trace
        .get("name")
        .and_then(Json::as_str)
        .ok_or("missing trace name")?;
    let mut pc = trace
        .get("initial_pc")
        .and_then(as_u64)
        .ok_or("missing initial_pc")?;
    let cr3 = trace
        .get("cr3_pa")
        .and_then(as_u64)
        .ok_or("missing cr3_pa")?;
    let pat = trace
        .get("pat_types")
        .and_then(Json::as_array)
        .ok_or("missing pat_types")?;
    if !is_canonical_x86_va(pc) {
        return Err("initial x86-64 PC non-canonical".to_string());
    }
    if (cr3 & 0xFFF) != 0 {
        return Err("x86-64 CR3 must be 4 KiB aligned".to_string());
    }
    if pat.len() != 8
        || !pat
            .iter()
            .all(|v| matches!(as_u64(v), Some(0 | 1 | 4 | 5 | 6 | 7)))
    {
        return Err("invalid IA32_PAT encoding".to_string());
    }

    let mut regs = [0u64; 16];
    let steps = trace
        .get("steps")
        .and_then(Json::as_array)
        .filter(|s| !s.is_empty())
        .ok_or("empty trace")?;
    let step_keys = [
        "seq", "pc", "kind", "rd", "rs1", "rs2", "imm", "next_pc", "rd_value", "sp", "trapped",
    ];
    for (idx, raw_step) in steps.iter().enumerate() {
        let step = raw_step.as_object().ok_or("step must be object")?;
        check_exact_keys(step, &step_keys, &format!("step {idx}"))?;
        if step.get("seq").and_then(as_u64) != Some(idx as u64) {
            return Err(format!("step {idx}: non-monotonic seq"));
        }
        let step_pc = step.get("pc").and_then(as_u64).ok_or("invalid pc")?;
        let next_pc = step
            .get("next_pc")
            .and_then(as_u64)
            .ok_or("invalid next_pc")?;
        let sp = step.get("sp").and_then(as_u64).ok_or("invalid sp")?;
        if !is_canonical_x86_va(step_pc) || !is_canonical_x86_va(next_pc) {
            return Err(format!("step {idx}: non-canonical x86-64 VA"));
        }
        if !is_canonical_x86_va(sp) || (sp & 15) != 0 {
            return Err(format!("step {idx}: invalid x86-64 rsp"));
        }
        if step_pc != pc {
            return Err(format!("step {idx}: pc mismatch"));
        }
        let kind = step
            .get("kind")
            .and_then(Json::as_str)
            .ok_or("invalid kind")?;
        let rd = usize::try_from(step.get("rd").and_then(as_u64).ok_or("invalid rd")?)
            .map_err(|_| format!("step {idx}: register out of range"))?;
        let rs1 = usize::try_from(step.get("rs1").and_then(as_u64).ok_or("invalid rs1")?)
            .map_err(|_| format!("step {idx}: register out of range"))?;
        if rd >= 16 || rs1 >= 16 {
            return Err(format!("step {idx}: register out of range"));
        }
        let imm = step.get("imm").and_then(as_int).ok_or("invalid imm")?;
        let mut trapped = false;
        let mut writes_rd = false;
        match kind {
            "mov_imm" => {
                regs[rd] = imm as u64;
                pc = pc.wrapping_add(7);
                writes_rd = true;
            }
            "add_imm" => {
                regs[rd] = regs[rs1].wrapping_add_signed(imm);
                pc = pc.wrapping_add(7);
                writes_rd = true;
            }
            "syscall" => {
                trapped = true;
            }
            _ => return Err(format!("step {idx}: unsupported x86-64 kind {kind}")),
        }
        if step.get("trapped").and_then(as_bool) != Some(trapped) {
            return Err(format!("step {idx}: trap mismatch"));
        }
        if next_pc != pc {
            return Err(format!("step {idx}: next_pc mismatch"));
        }
        let rd_value = step
            .get("rd_value")
            .and_then(as_u64)
            .ok_or("invalid rd_value")?;
        if writes_rd && regs[rd] != rd_value {
            return Err(format!("step {idx}: rd mismatch"));
        }
    }
    let payload = format!(
        "{{\"cr3\": {cr3}, \"name\": {}, \"pc\": {pc}, \"regs\": {}}}",
        json_escape_str(name),
        format_py_regs(&regs)
    );
    Ok(sha256_hex(payload.as_bytes()))
}

/// Verifies a cross-ISA differential trace bundle strictly against clean-room semantics.
pub fn verify_simpipe_trace_bundle(doc: &BTreeMap<String, Json>) -> Result<Json, String> {
    check_exact_keys(doc, &["schema_version", "traces"], "top-level")?;
    if doc.get("schema_version").and_then(as_int) != Some(SIMPIPE_SCHEMA_VERSION) {
        return Err("unsupported schema_version".to_string());
    }
    let traces = doc
        .get("traces")
        .and_then(Json::as_array)
        .filter(|t| !t.is_empty())
        .ok_or("traces must be a non-empty list")?;
    let mut results = Vec::new();
    for raw in traces {
        let trace = raw.as_object().ok_or("trace must be object")?;
        let preset = trace.get("preset").and_then(Json::as_str).unwrap_or("");
        if !matches!(
            preset,
            "teaching-5stage" | "edge-dual" | "mobile-octa" | "server-16c-mesh"
        ) {
            return Err(format!("invalid preset: {preset}"));
        }
        let arch = trace.get("arch").and_then(Json::as_str).unwrap_or("");
        let digest = match arch {
            "riscv64gc" | "riscv64gcv" => verify_rv64_trace(trace)?,
            "aarch64" => verify_aarch64_trace(trace)?,
            "x86-64" => verify_x86_64_trace(trace)?,
            _ => return Err(format!("invalid arch: {arch}")),
        };
        let name = trace.get("name").and_then(Json::as_str).unwrap_or("");
        let step_count = trace
            .get("steps")
            .and_then(Json::as_array)
            .map_or(0, <[Json]>::len);
        let mut row = BTreeMap::new();
        row.insert("arch".to_string(), Json::Str(arch.to_string()));
        row.insert("name".to_string(), Json::Str(name.to_string()));
        row.insert("sha256".to_string(), Json::Str(digest));
        row.insert(
            "steps".to_string(),
            Json::Int(i64::try_from(step_count).unwrap_or(i64::MAX)),
        );
        results.push(Json::Object(row));
    }
    let verified = results.len();
    let mut out = BTreeMap::new();
    out.insert("results".to_string(), Json::Array(results));
    out.insert(
        "schema_version".to_string(),
        Json::Int(SIMPIPE_SCHEMA_VERSION),
    );
    out.insert(
        "verified".to_string(),
        Json::Int(i64::try_from(verified).unwrap_or(i64::MAX)),
    );
    Ok(Json::Object(out))
}

/// Runs the `simpipe-diff-verify` fixture verification plus negative fault-injection controls.
pub fn run_simpipe_self_test(repo_root: &Path) -> Result<Json, String> {
    let fixture = repo_root.join("tests/fixtures/simpipe_diff_traces.json");
    let doc = load_strict_json_object(&fixture, MAX_BATCH7_JSON_BYTES)?;
    let summary = verify_simpipe_trace_bundle(&doc)?;
    if summary
        .as_object()
        .and_then(|m| m.get("verified"))
        .and_then(as_int)
        != Some(4)
    {
        return Err("self-test expected 4 verified traces".to_string());
    }
    if parse_json_strict(r#"{"schema_version":1,"schema_version":1,"traces":[]}"#).is_ok() {
        return Err("duplicate key was not rejected".to_string());
    }
    let mut bad_rd = doc.clone();
    if let Some(Json::Array(traces)) = bad_rd.get_mut("traces")
        && let Some(Json::Object(t0)) = traces.get_mut(0)
        && let Some(Json::Array(steps)) = t0.get_mut("steps")
        && let Some(Json::Object(s3)) = steps.get_mut(3)
    {
        s3.insert("rd_value".to_string(), Json::Int(42));
    }
    if verify_simpipe_trace_bundle(&bad_rd).is_ok() {
        return Err("RV64 x0 drift was not rejected".to_string());
    }
    let mut bad_rvv = doc.clone();
    if let Some(Json::Array(traces)) = bad_rvv.get_mut("traces")
        && let Some(Json::Object(t1)) = traces.get_mut(1)
        && let Some(Json::Object(rvv)) = t1.get_mut("rvv")
    {
        rvv.insert("vl".to_string(), Json::Int(99));
    }
    if verify_simpipe_trace_bundle(&bad_rvv).is_ok() {
        return Err("RVV vsetvl mismatch was not rejected".to_string());
    }
    let mut bad_sp = doc.clone();
    if let Some(Json::Array(traces)) = bad_sp.get_mut("traces")
        && let Some(Json::Object(t2)) = traces.get_mut(2)
        && let Some(Json::Array(steps)) = t2.get_mut("steps")
        && let Some(Json::Object(s1)) = steps.get_mut(1)
    {
        s1.insert("sp".to_string(), Json::Int(32_776));
    }
    if verify_simpipe_trace_bundle(&bad_sp).is_ok() {
        return Err("AArch64 unaligned sp was not rejected".to_string());
    }
    let mut bad_va = doc;
    if let Some(Json::Array(traces)) = bad_va.get_mut("traces")
        && let Some(Json::Object(t3)) = traces.get_mut(3)
        && let Some(Json::Array(steps)) = t3.get_mut("steps")
        && let Some(Json::Object(s0)) = steps.get_mut(0)
    {
        s0.insert("pc".to_string(), Json::Int(0x0001_0000_0000_0000));
    }
    if verify_simpipe_trace_bundle(&bad_va).is_ok() {
        return Err("x86-64 non-canonical VA was not rejected".to_string());
    }
    Ok(summary)
}

/// Expected LP64 SPA struct sizes verified by `pipewire-abi-oracle`.
pub const EXPECTED_SPA_LAYOUTS_LP64: [(&str, i64); 9] = [
    ("SpaPodHeader", 8),
    ("SpaInterface", 32),
    ("SpaHook", 48),
    ("SpaFraction", 8),
    ("SpaRectangle", 8),
    ("SpaChunk", 16),
    ("SpaData", 40),
    ("SpaBuffer", 24),
    ("PwBuffer", 32),
];

/// Expected LP64 JACK struct sizes verified by `pipewire-abi-oracle`.
pub const EXPECTED_JACK_LAYOUTS_LP64: [(&str, i64); 1] = [("JackMidiEvent", 24)];

/// Extracts sorted unique `pub [unsafe] extern "C" fn <prefix>...` names from `src_path`.
pub fn extract_c_exports(src_path: &Path, prefix: &str) -> Result<Vec<String>, String> {
    let text =
        fs::read_to_string(src_path).map_err(|e| format!("read {}: {e}", src_path.display()))?;
    let mut out = BTreeSet::new();
    let needle = "extern \"C\" fn ";
    for line in text.lines() {
        let trimmed = line.trim_start();
        if !trimmed.starts_with("pub ") {
            continue;
        }
        let Some((_, after)) = trimmed.split_once(needle) else {
            continue;
        };
        let ident_len = after
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
            .count();
        let name = &after[..ident_len];
        if !name.is_empty()
            && name.starts_with(prefix)
            && after[ident_len..].trim_start().starts_with('(')
        {
            out.insert(name.to_string());
        }
    }
    Ok(out.into_iter().collect())
}

fn verify_layouts(
    test_file: &Path,
    expected: &[(&str, i64)],
) -> Result<BTreeMap<String, Json>, String> {
    let text =
        fs::read_to_string(test_file).map_err(|e| format!("read {}: {e}", test_file.display()))?;
    let mut found: BTreeMap<String, i64> = BTreeMap::new();
    for (name, _) in expected {
        let marker = format!("size_of::<{name}>()");
        if let Some((_, rest)) = text.split_once(&marker)
            && let Some((_, after_comma)) = rest.split_once(',')
        {
            let digits: String = after_comma
                .trim_start()
                .chars()
                .take_while(char::is_ascii_digit)
                .collect();
            if let Ok(bytes) = digits.parse::<i64>() {
                found.insert((*name).to_string(), bytes);
            }
        }
    }
    let mut out = BTreeMap::new();
    for (name, exp_bytes) in expected {
        let actual = found.get(*name).copied();
        let mut entry = BTreeMap::new();
        entry.insert("expected_bytes".to_string(), Json::Int(*exp_bytes));
        entry.insert(
            "asserted_bytes".to_string(),
            actual.map_or(Json::Null, Json::Int),
        );
        entry.insert("match".to_string(), Json::Bool(actual == Some(*exp_bytes)));
        out.insert((*name).to_string(), Json::Object(entry));
    }
    Ok(out)
}

/// Parses defined dynamic symbols with `prefix` from `nm -D --defined-only` stdout.
#[must_use]
pub fn parse_nm_defined_symbols(nm_output: &str, prefix: &str) -> Vec<String> {
    let mut symbols = BTreeSet::new();
    for line in nm_output.lines() {
        let mut parts = line.split_whitespace();
        let (Some(addr), Some(sym_type), Some(raw_sym), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        if addr.is_empty() || !addr.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        if !matches!(sym_type, "T" | "t" | "W" | "w" | "D" | "R" | "B") {
            continue;
        }
        let clean = raw_sym.split_once('@').map_or(raw_sym, |(base, _)| base);
        if clean.starts_with(prefix) {
            symbols.insert(clean.to_string());
        }
    }
    symbols.into_iter().collect()
}

/// Computes subset diff metrics between expected and actual exported symbol sets.
#[must_use]
pub fn diff_symbol_sets(expected: &[String], actual: &[String]) -> BTreeMap<String, Json> {
    let exp_set: BTreeSet<&str> = expected.iter().map(String::as_str).collect();
    let act_set: BTreeSet<&str> = actual.iter().map(String::as_str).collect();
    let missing: Vec<Json> = exp_set
        .difference(&act_set)
        .map(|s| Json::Str((*s).to_string()))
        .collect();
    let extra: Vec<Json> = act_set
        .difference(&exp_set)
        .map(|s| Json::Str((*s).to_string()))
        .collect();
    let matched = missing.is_empty();
    let mut out = BTreeMap::new();
    out.insert(
        "expected_count".to_string(),
        Json::Int(i64::try_from(exp_set.len()).unwrap_or(i64::MAX)),
    );
    out.insert(
        "actual_count".to_string(),
        Json::Int(i64::try_from(act_set.len()).unwrap_or(i64::MAX)),
    );
    out.insert("missing_from_actual".to_string(), Json::Array(missing));
    out.insert("extra_in_actual".to_string(), Json::Array(extra));
    out.insert("match".to_string(), Json::Bool(matched));
    out
}

/// Extracts defined dynamic symbols from a shared library via argv-only `nm`.
pub fn extract_elf_defined_symbols(so_path: &Path, prefix: &str) -> Result<Vec<String>, String> {
    let out = Command::new("nm")
        .args(["-D", "--defined-only"])
        .arg(so_path)
        .output()
        .map_err(|e| format!("[env-blocked] nm unavailable: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(format!(
            "nm failed on {}: {}",
            so_path.display(),
            stderr.trim()
        ));
    }
    Ok(parse_nm_defined_symbols(
        &String::from_utf8_lossy(&out.stdout),
        prefix,
    ))
}

fn find_soname_via_ldconfig(soname: &str) -> Option<PathBuf> {
    let out = Command::new("ldconfig").arg("-p").output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        let trimmed = line.trim();
        let first_tok = trimmed.split_whitespace().next();
        if first_tok == Some(soname)
            && let Some((_, rhs)) = trimmed.split_once("=>")
        {
            let p = PathBuf::from(rhs.trim());
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

fn check_crate_parity_contracts(root: &Path) -> BTreeMap<String, Json> {
    let audio_dir = root.join("crates/audio");
    let checks: [(&str, PathBuf, &[&str]); 4] = [
        (
            "elysian-pipewire-proto",
            audio_dir.join("elysian-pipewire-proto/src/lib.rs"),
            &["pub mod header;", "pub mod pod;", "pub mod proxy;"],
        ),
        (
            "elysian-pw-pulse",
            audio_dir.join("elysian-pw-pulse/src/framing.rs"),
            &["PA_NATIVE_DESCRIPTOR_BYTES", "PA_MAX_FRAME_BYTES"],
        ),
        (
            "elysian-pw-alsa",
            audio_dir.join("elysian-pw-alsa/src/pcm.rs"),
            &["ALSA_MAX_FRAMES_PER_CALL", "ALSA_XRUN_BIT"],
        ),
        (
            "elysian-pw-cli",
            audio_dir.join("elysian-pw-cli/src/lib.rs"),
            &["MAX_CLI_ARG_LEN", "MAX_CLI_ARGS"],
        ),
    ];
    let mut out = BTreeMap::new();
    for (crate_name, path, tokens) in checks {
        let mut entry = BTreeMap::new();
        match fs::read_to_string(&path) {
            Err(_) => {
                entry.insert("status".to_string(), Json::Str("missing".to_string()));
                entry.insert(
                    "missing_tokens".to_string(),
                    Json::Array(tokens.iter().map(|t| Json::Str((*t).to_string())).collect()),
                );
            }
            Ok(text) => {
                let missing: Vec<Json> = tokens
                    .iter()
                    .filter(|t| !text.contains(**t))
                    .map(|t| Json::Str((*t).to_string()))
                    .collect();
                entry.insert(
                    "status".to_string(),
                    Json::Str(if missing.is_empty() { "pass" } else { "fail" }.to_string()),
                );
                entry.insert("missing_tokens".to_string(), Json::Array(missing));
            }
        }
        out.insert(crate_name.to_string(), Json::Object(entry));
    }
    out
}

/// Builds the PipeWire/JACK/Pulse/ALSA ABI oracle report for `root`.
pub fn build_pipewire_report(root: &Path) -> Result<BTreeMap<String, Json>, String> {
    let audio_dir = root.join("crates/audio");
    let pw_exports =
        extract_c_exports(&audio_dir.join("elysian-libpipewire-abi/src/ffi.rs"), "pw_")?;
    let jack_exports =
        extract_c_exports(&audio_dir.join("elysian-libjack-abi/src/ffi.rs"), "jack_")?;
    let spa_layouts = verify_layouts(
        &audio_dir.join("elysian-libpipewire-abi/tests/libpipewire_abi_tests.rs"),
        &EXPECTED_SPA_LAYOUTS_LP64,
    )?;
    let jack_layouts = verify_layouts(
        &audio_dir.join("elysian-libjack-abi/tests/libjack_abi_tests.rs"),
        &EXPECTED_JACK_LAYOUTS_LP64,
    )?;
    let parity = check_crate_parity_contracts(root);

    let mut upstream = BTreeMap::new();
    for (key, soname, prefix, expected_opt) in [
        (
            "pipewire",
            "libpipewire-0.3.so.0",
            "pw_",
            Some(pw_exports.as_slice()),
        ),
        (
            "jack",
            "libjack.so.0",
            "jack_",
            Some(jack_exports.as_slice()),
        ),
        ("pulse", "libpulse.so.0", "pa_", None),
        ("alsa", "libasound.so.2", "snd_", None),
    ] {
        let mut probe = BTreeMap::new();
        probe.insert("soname".to_string(), Json::Str(soname.to_string()));
        if let Some(so_path) = find_soname_via_ldconfig(soname) {
            match extract_elf_defined_symbols(&so_path, prefix) {
                Ok(syms) => {
                    probe.insert("status".to_string(), Json::Str("present".to_string()));
                    probe.insert(
                        "path".to_string(),
                        Json::Str(so_path.to_string_lossy().into_owned()),
                    );
                    probe.insert(
                        "exports_sampled".to_string(),
                        Json::Int(i64::try_from(syms.len()).unwrap_or(i64::MAX)),
                    );
                    if let Some(expected) = expected_opt {
                        probe.insert(
                            "symbol_diff".to_string(),
                            Json::Object(diff_symbol_sets(expected, &syms)),
                        );
                    }
                }
                Err(err) => {
                    probe.insert("status".to_string(), Json::Str("env-blocked".to_string()));
                    probe.insert("reason".to_string(), Json::Str(err));
                    probe.insert("exports_sampled".to_string(), Json::Int(0));
                }
            }
        } else {
            probe.insert("status".to_string(), Json::Str("env-blocked".to_string()));
            probe.insert(
                "reason".to_string(),
                Json::Str(format!(
                    "[env-blocked] upstream {soname} not installed on host"
                )),
            );
            probe.insert("exports_sampled".to_string(), Json::Int(0));
        }
        upstream.insert(key.to_string(), Json::Object(probe));
    }

    let mut pw_obj = BTreeMap::new();
    pw_obj.insert(
        "soname".to_string(),
        Json::Str("libpipewire-0.3.so.0".to_string()),
    );
    pw_obj.insert(
        "count".to_string(),
        Json::Int(i64::try_from(pw_exports.len()).unwrap_or(i64::MAX)),
    );
    pw_obj.insert(
        "symbols".to_string(),
        Json::Array(pw_exports.into_iter().map(Json::Str).collect()),
    );

    let mut jk_obj = BTreeMap::new();
    jk_obj.insert("soname".to_string(), Json::Str("libjack.so.0".to_string()));
    jk_obj.insert(
        "count".to_string(),
        Json::Int(i64::try_from(jack_exports.len()).unwrap_or(i64::MAX)),
    );
    jk_obj.insert(
        "symbols".to_string(),
        Json::Array(jack_exports.into_iter().map(Json::Str).collect()),
    );

    let mut report = BTreeMap::new();
    report.insert(
        "schema".to_string(),
        Json::Str("elysian-pipewire-abi-oracle/v2".to_string()),
    );
    report.insert("ticket".to_string(), Json::Str("DAB-3462".to_string()));
    report.insert("milestone".to_string(), Json::Str("M54.3".to_string()));
    report.insert("pipewire_exports".to_string(), Json::Object(pw_obj));
    report.insert("jack_exports".to_string(), Json::Object(jk_obj));
    report.insert(
        "spa_struct_layouts_lp64".to_string(),
        Json::Object(spa_layouts),
    );
    report.insert(
        "jack_struct_layouts_lp64".to_string(),
        Json::Object(jack_layouts),
    );
    report.insert("crate_parity_contracts".to_string(), Json::Object(parity));
    report.insert("upstream_system_probes".to_string(), Json::Object(upstream));
    Ok(report)
}

/// Validates a PipeWire ABI oracle report against minimum export counts, layouts, and contracts.
pub fn validate_pipewire_report(report: &BTreeMap<String, Json>) -> Vec<String> {
    let mut errs = Vec::new();
    let pw_count = report
        .get("pipewire_exports")
        .and_then(Json::as_object)
        .and_then(|o| o.get("count"))
        .and_then(as_u64)
        .unwrap_or(0);
    if pw_count < EXPECTED_PW_EXPORT_COUNT as u64 {
        errs.push(format!(
            "pipewire export count {pw_count} < {EXPECTED_PW_EXPORT_COUNT}"
        ));
    }
    let jk_count = report
        .get("jack_exports")
        .and_then(Json::as_object)
        .and_then(|o| o.get("count"))
        .and_then(as_u64)
        .unwrap_or(0);
    if jk_count < EXPECTED_JACK_EXPORT_COUNT as u64 {
        errs.push(format!(
            "jack export count {jk_count} < {EXPECTED_JACK_EXPORT_COUNT}"
        ));
    }
    for key in ["spa_struct_layouts_lp64", "jack_struct_layouts_lp64"] {
        match report.get(key).and_then(Json::as_object) {
            None => errs.push(format!("missing {key}")),
            Some(layouts) => {
                for (name, raw_info) in layouts {
                    let matched = raw_info
                        .as_object()
                        .and_then(|o| o.get("match"))
                        .and_then(as_bool)
                        .unwrap_or(false);
                    if !matched {
                        errs.push(format!("layout mismatch in {key} for {name}"));
                    }
                }
            }
        }
    }
    match report
        .get("crate_parity_contracts")
        .and_then(Json::as_object)
    {
        None => errs.push("missing crate_parity_contracts".to_string()),
        Some(parity) => {
            for (crate_name, raw_info) in parity {
                let ok = raw_info
                    .as_object()
                    .and_then(|o| o.get("status"))
                    .and_then(Json::as_str)
                    == Some("pass");
                if !ok {
                    errs.push(format!("parity contract failed for {crate_name}"));
                }
            }
        }
    }
    errs
}

/// Compares a live PipeWire ABI oracle report against a baseline report.
pub fn compare_pipewire_baseline(
    report: &BTreeMap<String, Json>,
    baseline: &BTreeMap<String, Json>,
) -> Vec<String> {
    let mut errs = Vec::new();
    let get_syms = |doc: &BTreeMap<String, Json>, key: &str| -> BTreeSet<String> {
        doc.get(key)
            .and_then(Json::as_object)
            .and_then(|o| o.get("symbols"))
            .and_then(Json::as_array)
            .into_iter()
            .flatten()
            .filter_map(Json::as_str)
            .map(str::to_string)
            .collect()
    };
    let cur_pw = get_syms(report, "pipewire_exports");
    let base_pw = get_syms(baseline, "pipewire_exports");
    if !base_pw.is_subset(&cur_pw) {
        let missing: Vec<_> = base_pw.difference(&cur_pw).cloned().collect();
        errs.push(format!("regressed pw_* exports: {missing:?}"));
    }
    let cur_jk = get_syms(report, "jack_exports");
    let base_jk = get_syms(baseline, "jack_exports");
    if !base_jk.is_subset(&cur_jk) {
        let missing: Vec<_> = base_jk.difference(&cur_jk).cloned().collect();
        errs.push(format!("regressed jack_* exports: {missing:?}"));
    }
    if report.get("spa_struct_layouts_lp64") != baseline.get("spa_struct_layouts_lp64") {
        errs.push("SPA struct layout drift vs baseline".to_string());
    }
    if baseline.contains_key("jack_struct_layouts_lp64")
        && report.get("jack_struct_layouts_lp64") != baseline.get("jack_struct_layouts_lp64")
    {
        errs.push("JACK struct layout drift vs baseline".to_string());
    }
    errs
}

/// Loads a bounded JSON baseline file for `pipewire-abi-oracle`.
pub fn load_pipewire_baseline(path: &Path) -> Result<BTreeMap<String, Json>, String> {
    load_bounded_json_object(path, MAX_BATCH7_JSON_BYTES)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn repo_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("repo root")
            .to_path_buf()
    }

    #[test]
    fn sha256_known_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn compression_parity_parsers_and_markdown() {
        let mut libs = Vec::new();
        for meta in &COMPRESSION_LIBRARIES {
            let mut obj = BTreeMap::new();
            obj.insert("soname".to_string(), Json::Str(meta.soname.to_string()));
            obj.insert(
                "provided_symbols".to_string(),
                Json::Array(
                    meta.required_symbols
                        .iter()
                        .map(|s| Json::Str((*s).to_string()))
                        .collect(),
                ),
            );
            libs.push(Json::Object(obj));
        }
        let mut fixture = BTreeMap::new();
        fixture.insert("libraries".to_string(), Json::Array(libs));

        let report = evaluate_compression_fixture(&fixture, None).expect("full parity");
        assert_eq!(report.get("all_parity_ok").and_then(as_bool), Some(true));
        assert_eq!(report["libraries"].as_array().expect("libs").len(), 5);

        let filtered = evaluate_compression_fixture(&fixture, Some("libbz2.so.1")).expect("filter");
        let md = format_compression_markdown(&filtered);
        assert!(md.contains("`libbz2.so.1`"));
        assert!(!md.contains("`libz.so.1`"));
        assert!(md.contains("100.00%"));

        let missing = evaluate_compression_parity(
            "libz.so.1",
            &[
                "deflate".to_string(),
                "inflate".to_string(),
                "extra_helper".to_string(),
            ],
            None,
        )
        .expect("missing parity");
        assert_eq!(missing.get("parity_ok").and_then(as_bool), Some(false));
        assert_eq!(
            missing["extra"].as_array().expect("extra"),
            &[Json::Str("extra_helper".to_string())]
        );
        assert!(evaluate_compression_parity("libnope.so.1", &[], None).is_err());

        let dyn_out = concat!(
            " 0x0000000000000001 (NEEDED)             Shared library: [libz.so.1]\n",
            " 0x0000000000000001 (NEEDED)             Shared library: [libbz2.so.1]\n",
        );
        assert_eq!(
            parse_readelf_dynamic_needed(dyn_out),
            vec!["libbz2.so.1".to_string(), "libz.so.1".to_string()]
        );
        let symtab = concat!(
            "   1: 0000000000001234    42 FUNC    GLOBAL DEFAULT   14 deflate@ZLIB_1.2.0\n",
            "   2: 0000000000002000    10 FUNC    LOCAL  DEFAULT   14 internal_helper\n",
            "   3: 0000000000000000     0 FUNC    GLOBAL DEFAULT  UND inflate\n",
        );
        assert_eq!(
            parse_readelf_symbols(symtab, false),
            vec!["deflate".to_string()]
        );
        assert_eq!(
            parse_readelf_symbols(symtab, true),
            vec!["inflate".to_string()]
        );
    }

    #[test]
    fn atomic_write_writes_regular_file_and_rejects_symlink() {
        let tmp = std::env::temp_dir().join(format!("xtask-b7-atomic-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).expect("mkdir");
        let real = tmp.join("report.json");
        atomic_write_no_symlink(&real, "{\"ok\": true}\n").expect("atomic write");
        assert_eq!(fs::read_to_string(&real).expect("read"), "{\"ok\": true}\n");
        #[cfg(unix)]
        {
            let link = tmp.join("link.json");
            std::os::unix::fs::symlink(tmp.join("target.json"), &link).expect("symlink");
            assert!(atomic_write_no_symlink(&link, "{}\n").is_err());
        }
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn simpipe_self_test_and_fixture_digests() {
        let summary = run_simpipe_self_test(&repo_root()).expect("simpipe self-test");
        let results = summary.as_object().expect("summary obj")["results"]
            .as_array()
            .expect("results");
        let expected = [
            "1f3eadaed085e2297d4647178a174c3988f7f852978f1009384392233527a6da",
            "93c866e518d4b1eb445fa61f115de3bfe251e123ebe724ac39dd0a74ba69b1df",
            "8b9bcc99b11f72e40cef7cf27dc3b161250d8bc9bcb71f7727491923215d9071",
            "a96fccd210d9f17ea42bc5233f48179e99ed55b7275c6cdb0fe0671f1be78eda",
        ];
        assert_eq!(results.len(), 4);
        for (row, exp_sha) in results.iter().zip(expected) {
            assert_eq!(
                row.as_object()
                    .expect("row")
                    .get("sha256")
                    .and_then(Json::as_str),
                Some(exp_sha)
            );
        }
    }

    #[test]
    fn pipewire_oracle_matches_repo_and_detects_regressions() {
        let root = repo_root();
        let report = build_pipewire_report(&root).expect("build pipewire report");
        assert!(validate_pipewire_report(&report).is_empty());
        let baseline = load_pipewire_baseline(&root.join("tests/pipewire-abi-baseline.json"))
            .expect("load baseline");
        assert!(compare_pipewire_baseline(&report, &baseline).is_empty());

        let mut degraded = report.clone();
        if let Some(Json::Object(pw)) = degraded.get_mut("pipewire_exports")
            && let Some(Json::Array(syms)) = pw.get_mut("symbols")
        {
            syms.pop();
        }
        assert!(!compare_pipewire_baseline(&degraded, &report).is_empty());

        let sample_nm = concat!(
            "0000000000001000 T pw_init@@PIPEWIRE_0\n",
            "0000000000001020 W pw_deinit@PIPEWIRE_0\n",
            "                 U malloc\n",
            "0000000000001040 T other_sym\n",
        );
        let parsed = parse_nm_defined_symbols(sample_nm, "pw_");
        assert_eq!(parsed, vec!["pw_deinit".to_string(), "pw_init".to_string()]);
        let ok_diff = diff_symbol_sets(&["pw_init".to_string(), "pw_deinit".to_string()], &parsed);
        assert_eq!(ok_diff.get("match").and_then(as_bool), Some(true));
        let bad_diff =
            diff_symbol_sets(&["pw_init".to_string(), "pw_missing".to_string()], &parsed);
        assert_eq!(bad_diff.get("match").and_then(as_bool), Some(false));
    }
}

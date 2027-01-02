//! Pure-Rust ports of `audit-openssl-symbols`, `profile-l1-runtime`, and
//! `smoke-l1-elysia-root` (`DAB-3503`, `M63.5` Batch 9).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use crate::batch7::sha256_hex;
use crate::mini_json::{Json, parse_json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Schema tag for OpenSSL/auth symbol demand audit reports (`M67.3`).
pub const OPENSSL_SCHEMA_VERSION: &str = "elysian-openssl-symbol-audit/v1";

/// Maximum ELF64 binary size scanned by `audit-openssl-symbols` (256 MiB).
pub const OPENSSL_MAX_ELF_BYTES: usize = 256 * 1_048_576;

/// Maximum JSON fixture size accepted by Batch 9 tools (16 MiB).
pub const BATCH9_MAX_JSON_BYTES: usize = 16 * 1_048_576;

/// Maximum program or section headers accepted per ELF64 binary.
pub const ELF_MAX_HEADERS: usize = 4_096;

/// Maximum dynamic symbols accepted per ELF64 binary.
pub const ELF_MAX_SYMBOLS: usize = 262_144;

/// Maximum GNU `SHT_GNU_VERNEED` traversal steps per ELF64 binary.
pub const ELF_MAX_VERNEED_ENTRIES: usize = 16_384;

/// Schema version for `profile-l1-runtime` reports.
pub const PROFILE_SCHEMA_VERSION: &str = "1.0";

/// Default `elysian-dev-env` binary name for `profile-l1-runtime`.
pub const DEFAULT_DEV_ENV_BIN: &str = "elysian-dev-env";

/// Default SSH timeout (seconds) for `profile-l1-runtime`.
pub const DEFAULT_PROFILE_TIMEOUT_SECS: u64 = 20;

/// Target library SONAME prefixes tracked by `audit-openssl-symbols`.
pub const TARGET_OPENSSL_LIB_PREFIXES: [&str; 4] =
    ["libssl.so", "libcrypto.so", "libpam.so", "libcrypt.so"];

const SSL_SYMBOL_PREFIXES: [&str; 4] = ["SSL_", "TLS_", "DTLS_", "OPENSSL_init_ssl"];
const CRYPTO_SYMBOL_PREFIXES: [&str; 24] = [
    "EVP_", "X509_", "BIO_", "ASN1_", "BN_", "EC_", "ECDSA_", "RSA_", "HMAC_", "SHA", "MD5_",
    "DES_", "RC4_", "RAND_", "ERR_", "CRYPTO_", "OSSL_", "OPENSSL_", "PEM_", "PKCS", "CONF_",
    "ENGINE_", "d2i_", "i2d_",
];
const DEPRECATED_SYMBOL_PREFIXES: [&str; 6] = ["ENGINE_", "SSLv2", "SSLv3", "MD5_", "DES_", "RC4_"];

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const DT_NULL: u64 = 0;
const DT_NEEDED: u64 = 1;
const DT_STRTAB: u64 = 5;
const DT_STRSZ: u64 = 10;
const SHT_NOBITS: u32 = 8;
const SHT_DYNSYM: u32 = 11;
const SHT_GNU_VERNEED: u32 = 0x6FFF_FFFE;
const SHT_GNU_VERSYM: u32 = 0x6FFF_FFFF;
const SHN_UNDEF: u16 = 0;

static SMOKE_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn read_u16_le(data: &[u8], off: usize) -> Result<u16, String> {
    let slice = data
        .get(off..off.saturating_add(2))
        .ok_or_else(|| format!("ELF64 read_u16 out of bounds at {off}"))?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(data: &[u8], off: usize) -> Result<u32, String> {
    let slice = data
        .get(off..off.saturating_add(4))
        .ok_or_else(|| format!("ELF64 read_u32 out of bounds at {off}"))?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64_le(data: &[u8], off: usize) -> Result<u64, String> {
    let slice = data
        .get(off..off.saturating_add(8))
        .ok_or_else(|| format!("ELF64 read_u64 out of bounds at {off}"))?;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

fn cstr_from_table(data: &[u8], off: usize) -> Result<String, String> {
    let rest = data
        .get(off..)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("string table offset out of bounds: {off}"))?;
    let Some(nul) = rest.iter().position(|&b| b == 0) else {
        return Err(format!("unterminated string table entry at offset {off}"));
    };
    Ok(String::from_utf8_lossy(&rest[..nul]).into_owned())
}

fn vaddr_to_offset(loads: &[(u64, u64, u64)], vaddr: u64, size: u64) -> Result<usize, String> {
    for &(p_vaddr, p_filesz, p_offset) in loads {
        if let Some(delta) = vaddr.checked_sub(p_vaddr)
            && let Some(end) = delta.checked_add(size)
            && end <= p_filesz
            && let Some(file_off) = p_offset.checked_add(delta)
        {
            return usize::try_from(file_off).map_err(|_| "offset overflow".to_string());
        }
    }
    Err(format!(
        "virtual address range 0x{vaddr:x}+{size} not in PT_LOAD"
    ))
}

fn is_relevant_openssl_symbol(name: &str, version: &str) -> bool {
    version.starts_with("OPENSSL_")
        || version.starts_with("LIBPAM_")
        || version.starts_with("XCRYPT_")
        || SSL_SYMBOL_PREFIXES.iter().any(|p| name.starts_with(p))
        || CRYPTO_SYMBOL_PREFIXES.iter().any(|p| name.starts_with(p))
        || name.starts_with("pam_")
        || name.starts_with("crypt_")
        || name == "crypt"
}

fn classify_openssl_symbol(name: &str, version: &str) -> BTreeMap<String, Json> {
    let (bucket, rustls_tier, rustyssl_tier) =
        if name.starts_with("pam_") || version.starts_with("LIBPAM_") {
            ("libpam", "hook-separate", "hook-separate")
        } else if name.starts_with("crypt_") || name == "crypt" || version.starts_with("XCRYPT_") {
            ("libcrypt", "hook-separate", "hook-separate")
        } else if SSL_SYMBOL_PREFIXES.iter().any(|p| name.starts_with(p)) {
            ("libssl", "ssl-surface", "ssl-surface")
        } else if CRYPTO_SYMBOL_PREFIXES.iter().any(|p| name.starts_with(p))
            || version.starts_with("OPENSSL_")
        {
            ("libcrypto", "crypto-gap", "crypto-surface")
        } else {
            ("other", "out-of-scope", "out-of-scope")
        };
    let deprecated = DEPRECATED_SYMBOL_PREFIXES
        .iter()
        .any(|p| name.starts_with(p));
    let mut map = BTreeMap::new();
    map.insert("name".to_string(), Json::Str(name.to_string()));
    map.insert("version".to_string(), Json::Str(version.to_string()));
    map.insert("bucket".to_string(), Json::Str(bucket.to_string()));
    map.insert(
        "rustls_openssl_compat".to_string(),
        Json::Str(rustls_tier.to_string()),
    );
    map.insert("rustyssl".to_string(), Json::Str(rustyssl_tier.to_string()));
    map.insert("deprecated".to_string(), Json::Bool(deprecated));
    map
}

fn parse_verneed_map(
    data: &[u8],
    verneed_off: usize,
    verneed_size: usize,
    strtab: &[u8],
) -> Result<BTreeMap<u16, String>, String> {
    let end = verneed_off
        .checked_add(verneed_size)
        .filter(|&e| e <= data.len())
        .ok_or("SHT_GNU_VERNEED extends past EOF")?;
    let mut ver_map = BTreeMap::new();
    let mut cur = verneed_off;
    let mut steps: usize = 0;

    while cur < end {
        steps += 1;
        if steps > ELF_MAX_VERNEED_ENTRIES || cur.saturating_add(16) > end {
            return Err("malformed or oversized SHT_GNU_VERNEED table".to_string());
        }
        let vn_cnt = read_u16_le(data, cur + 2)?;
        let vn_aux = usize::try_from(read_u32_le(data, cur + 8)?).map_err(|_| "vn_aux overflow")?;
        let vn_next =
            usize::try_from(read_u32_le(data, cur + 12)?).map_err(|_| "vn_next overflow")?;
        let mut aux = cur.checked_add(vn_aux).ok_or("vn_aux offset overflow")?;
        for _ in 0..vn_cnt {
            steps += 1;
            if steps > ELF_MAX_VERNEED_ENTRIES || aux.saturating_add(16) > end {
                return Err("malformed or oversized Elf64_Vernaux entry".to_string());
            }
            let vna_other = read_u16_le(data, aux + 6)?;
            let vna_name =
                usize::try_from(read_u32_le(data, aux + 8)?).map_err(|_| "vna_name overflow")?;
            let vna_next =
                usize::try_from(read_u32_le(data, aux + 12)?).map_err(|_| "vna_next overflow")?;
            let ver_name = cstr_from_table(strtab, vna_name)?;
            ver_map.insert(vna_other & 0x7FFF, ver_name);
            if vna_next == 0 {
                break;
            }
            let next_aux = aux.checked_add(vna_next).ok_or("vna_next overflow")?;
            if vna_next < 16 || next_aux > end {
                return Err("invalid vna_next offset".to_string());
            }
            aux = next_aux;
        }
        if vn_next == 0 {
            break;
        }
        let next_cur = cur.checked_add(vn_next).ok_or("vn_next overflow")?;
        if vn_next < 16 || next_cur > end {
            return Err("invalid vn_next offset".to_string());
        }
        cur = next_cur;
    }
    Ok(ver_map)
}

/// Parses `DT_NEEDED` and undefined OpenSSL/PAM/libcrypt symbols from ELF64 LE bytes.
pub fn parse_elf64_openssl_demand(
    data: &[u8],
    path_label: &str,
) -> Result<BTreeMap<String, Json>, String> {
    if data.len() < 64 {
        return Err("truncated ELF64 header".to_string());
    }
    if data.get(0..4) != Some(b"\x7fELF") || data[4] != 2 || data[5] != 1 {
        return Err("not a little-endian ELF64 binary".to_string());
    }
    let phoff = usize::try_from(read_u64_le(data, 32)?).map_err(|_| "phoff overflow")?;
    let shoff = usize::try_from(read_u64_le(data, 40)?).map_err(|_| "shoff overflow")?;
    let phentsize = usize::from(read_u16_le(data, 54)?);
    let phnum = usize::from(read_u16_le(data, 56)?);
    let shentsize = usize::from(read_u16_le(data, 58)?);
    let shnum = usize::from(read_u16_le(data, 60)?);

    if phnum > ELF_MAX_HEADERS || shnum > ELF_MAX_HEADERS {
        return Err("ELF header table count exceeds safety limit".to_string());
    }
    if phnum > 0 {
        let ph_bytes = phentsize
            .checked_mul(phnum)
            .and_then(|n| phoff.checked_add(n))
            .ok_or("program header overflow")?;
        if phentsize < 56 || ph_bytes > data.len() {
            return Err("invalid or truncated program header table".to_string());
        }
    }
    if shnum > 0 {
        let sh_bytes = shentsize
            .checked_mul(shnum)
            .and_then(|n| shoff.checked_add(n))
            .ok_or("section header overflow")?;
        if shentsize < 64 || sh_bytes > data.len() {
            return Err("invalid or truncated section header table".to_string());
        }
    }

    let mut loads = Vec::new();
    let mut dyn_range: Option<(usize, usize)> = None;
    for i in 0..phnum {
        let base = phoff + i * phentsize;
        let p_type = read_u32_le(data, base)?;
        let p_offset = read_u64_le(data, base + 8)?;
        let p_vaddr = read_u64_le(data, base + 16)?;
        let p_filesz = read_u64_le(data, base + 32)?;
        let seg_end = p_offset
            .checked_add(p_filesz)
            .ok_or("program segment overflow")?;
        if seg_end > data.len() as u64 {
            return Err("program segment extends past EOF".to_string());
        }
        if p_type == PT_LOAD {
            loads.push((p_vaddr, p_filesz, p_offset));
        } else if p_type == PT_DYNAMIC {
            let start = usize::try_from(p_offset).map_err(|_| "dyn offset overflow")?;
            let end = usize::try_from(seg_end).map_err(|_| "dyn end overflow")?;
            dyn_range = Some((start, end));
        }
    }

    let mut needed = BTreeSet::new();
    if let Some((dyn_start, dyn_end)) = dyn_range {
        if !(dyn_end - dyn_start).is_multiple_of(16) {
            return Err("PT_DYNAMIC size not a multiple of 16".to_string());
        }
        let mut strtab_vaddr: Option<u64> = None;
        let mut strsz: Option<u64> = None;
        let mut needed_offs = Vec::new();
        let mut off = dyn_start;
        while off < dyn_end {
            let tag = read_u64_le(data, off)?;
            let val = read_u64_le(data, off + 8)?;
            if tag == DT_NULL {
                break;
            }
            match tag {
                DT_NEEDED => needed_offs.push(val),
                DT_STRTAB => strtab_vaddr = Some(val),
                DT_STRSZ => strsz = Some(val),
                _ => {}
            }
            off += 16;
        }
        if !needed_offs.is_empty() {
            let (Some(vaddr), Some(sz)) = (strtab_vaddr, strsz) else {
                return Err("DT_NEEDED present without DT_STRTAB/DT_STRSZ".to_string());
            };
            let st_off = vaddr_to_offset(&loads, vaddr, sz)?;
            let st_len = usize::try_from(sz).map_err(|_| "DT_STRSZ overflow")?;
            let st_end = st_off.checked_add(st_len).ok_or("dynstr overflow")?;
            let dynstr = data.get(st_off..st_end).ok_or("dynstr out of bounds")?;
            for noff in needed_offs {
                let idx = usize::try_from(noff).map_err(|_| "DT_NEEDED offset overflow")?;
                needed.insert(cstr_from_table(dynstr, idx)?);
            }
        }
    }

    let mut sections: Vec<(u32, usize, usize, usize, usize)> = Vec::with_capacity(shnum);
    for i in 0..shnum {
        let base = shoff + i * shentsize;
        let sh_type = read_u32_le(data, base + 4)?;
        let sh_offset =
            usize::try_from(read_u64_le(data, base + 24)?).map_err(|_| "sh_offset overflow")?;
        let sh_size =
            usize::try_from(read_u64_le(data, base + 32)?).map_err(|_| "sh_size overflow")?;
        let sh_link =
            usize::try_from(read_u32_le(data, base + 40)?).map_err(|_| "sh_link overflow")?;
        let sh_entsize =
            usize::try_from(read_u64_le(data, base + 56)?).map_err(|_| "sh_entsize overflow")?;
        if sh_type != SHT_NOBITS {
            let end = sh_offset
                .checked_add(sh_size)
                .ok_or("section range overflow")?;
            if end > data.len() {
                return Err("section extends past EOF".to_string());
            }
        }
        sections.push((sh_type, sh_offset, sh_size, sh_link, sh_entsize));
    }

    let dynsym = sections.iter().copied().find(|s| s.0 == SHT_DYNSYM);
    let versym = sections.iter().copied().find(|s| s.0 == SHT_GNU_VERSYM);
    let verneed = sections.iter().copied().find(|s| s.0 == SHT_GNU_VERNEED);

    let mut sym_rows: Vec<(String, String, String, BTreeMap<String, Json>)> = Vec::new();
    if let Some((_, sym_off, sym_size, sym_link, raw_entsize)) = dynsym {
        let sym_entsize = if raw_entsize == 0 { 24 } else { raw_entsize };
        if sym_entsize < 24 || !sym_size.is_multiple_of(sym_entsize) {
            return Err("invalid SHT_DYNSYM entry size".to_string());
        }
        let sym_count = sym_size
            .checked_div(sym_entsize)
            .ok_or("invalid SHT_DYNSYM entry size")?;
        if sym_count > ELF_MAX_SYMBOLS {
            return Err("SHT_DYNSYM entry count exceeds safety limit".to_string());
        }
        let &(_, str_off, str_size, _, _) = sections
            .get(sym_link)
            .ok_or("SHT_DYNSYM sh_link out of bounds")?;
        let sym_strtab = data
            .get(str_off..str_off.saturating_add(str_size))
            .ok_or("SHT_DYNSYM strtab out of bounds")?;

        let ver_map = if let Some((_, vn_off, vn_size, vn_link, _)) = verneed {
            let &(_, vns_off, vns_size, _, _) = sections
                .get(vn_link)
                .ok_or("SHT_GNU_VERNEED sh_link out of bounds")?;
            let vn_strtab = data
                .get(vns_off..vns_off.saturating_add(vns_size))
                .ok_or("SHT_GNU_VERNEED strtab out of bounds")?;
            parse_verneed_map(data, vn_off, vn_size, vn_strtab)?
        } else {
            BTreeMap::new()
        };

        let versym_off = if let Some((_, vs_off, vs_size, _, raw_vs_es)) = versym {
            let vs_es = if raw_vs_es == 0 { 2 } else { raw_vs_es };
            let min_vs = sym_count.checked_mul(2).ok_or("versym size overflow")?;
            if vs_es != 2 || vs_size < min_vs {
                return Err("invalid or truncated SHT_GNU_VERSYM section".to_string());
            }
            Some(vs_off)
        } else {
            None
        };

        for idx in 0..sym_count {
            let entry_off = sym_off
                .checked_add(idx.checked_mul(sym_entsize).ok_or("sym off overflow")?)
                .ok_or("sym off overflow")?;
            let st_name =
                usize::try_from(read_u32_le(data, entry_off)?).map_err(|_| "st_name overflow")?;
            let st_shndx = read_u16_le(data, entry_off + 6)?;
            if st_shndx != SHN_UNDEF || st_name == 0 {
                continue;
            }
            let name = cstr_from_table(sym_strtab, st_name)?;
            if name.is_empty() {
                continue;
            }
            let version = if let Some(vs_off) = versym_off {
                let raw_ver = read_u16_le(data, vs_off + idx * 2)?;
                ver_map
                    .get(&(raw_ver & 0x7FFF))
                    .cloned()
                    .unwrap_or_default()
            } else {
                String::new()
            };
            if is_relevant_openssl_symbol(&name, &version) {
                let cls = classify_openssl_symbol(&name, &version);
                let bucket = cls
                    .get("bucket")
                    .and_then(Json::as_str)
                    .unwrap_or("")
                    .to_string();
                sym_rows.push((bucket, version, name, cls));
            }
        }
    }

    sym_rows.sort_by(|a, b| (&a.0, &a.1, &a.2).cmp(&(&b.0, &b.1, &b.2)));
    let target_needed: Vec<Json> = needed
        .iter()
        .filter(|n| TARGET_OPENSSL_LIB_PREFIXES.iter().any(|p| n.starts_with(p)))
        .cloned()
        .map(Json::Str)
        .collect();
    let dt_needed: Vec<Json> = needed.into_iter().map(Json::Str).collect();
    let symbols: Vec<Json> = sym_rows
        .into_iter()
        .map(|(_, _, _, m)| Json::Object(m))
        .collect();

    let mut rec = BTreeMap::new();
    rec.insert("path".to_string(), Json::Str(path_label.to_string()));
    rec.insert("dt_needed".to_string(), Json::Array(dt_needed));
    rec.insert("target_needed".to_string(), Json::Array(target_needed));
    rec.insert("symbols".to_string(), Json::Array(symbols));
    Ok(rec)
}

/// Reads a bounded regular file, rejecting symlinks unless `follow_symlinks` is true.
pub fn read_regular_file_bounded(
    path: &Path,
    max_bytes: usize,
    follow_symlinks: bool,
) -> Result<Vec<u8>, String> {
    let meta = if follow_symlinks {
        fs::metadata(path)
    } else {
        fs::symlink_metadata(path)
    }
    .map_err(|e| format!("cannot stat {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() && !follow_symlinks {
        return Err(format!("refusing symlink input: {}", path.display()));
    }
    if !meta.is_file() {
        return Err(format!("refusing non-regular input: {}", path.display()));
    }
    let cap_u64 = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    if meta.len() > cap_u64 {
        return Err(format!(
            "input exceeds {max_bytes} bytes: {}",
            path.display()
        ));
    }
    let file = fs::File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let mut raw = Vec::new();
    file.take(cap_u64.saturating_add(1))
        .read_to_end(&mut raw)
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    if raw.len() > max_bytes {
        return Err(format!(
            "input grew past {max_bytes} bytes: {}",
            path.display()
        ));
    }
    Ok(raw)
}

/// Loads an offline JSON fixture for `audit-openssl-symbols`.
pub fn load_openssl_json_fixture(
    path: &Path,
    follow_symlinks: bool,
) -> Result<Vec<BTreeMap<String, Json>>, String> {
    let raw = read_regular_file_bounded(path, BATCH9_MAX_JSON_BYTES, follow_symlinks)?;
    let text = String::from_utf8(raw).map_err(|_| "fixture is not valid UTF-8".to_string())?;
    let parsed = parse_json(&text)?;
    let root = parsed
        .as_object()
        .ok_or("JSON fixture must be an object with a 'binaries' list")?;
    let binaries = root
        .get("binaries")
        .and_then(Json::as_array)
        .ok_or("JSON fixture must be an object with a 'binaries' list")?;

    let mut records = Vec::with_capacity(binaries.len());
    for raw_entry in binaries {
        let entry = raw_entry
            .as_object()
            .ok_or("each fixture binary requires a string 'path'")?;
        let bin_path = entry
            .get("path")
            .and_then(Json::as_str)
            .ok_or("each fixture binary requires a string 'path'")?;
        let empty = Json::Array(Vec::new());
        let needed_arr = entry
            .get("dt_needed")
            .unwrap_or(&empty)
            .as_array()
            .ok_or("dt_needed and symbols must be lists")?;
        let syms_arr = entry
            .get("symbols")
            .unwrap_or(&empty)
            .as_array()
            .ok_or("dt_needed and symbols must be lists")?;
        let needed_set: BTreeSet<String> = needed_arr
            .iter()
            .filter_map(Json::as_str)
            .map(str::to_string)
            .collect();
        let target_needed: Vec<Json> = needed_set
            .iter()
            .filter(|n| TARGET_OPENSSL_LIB_PREFIXES.iter().any(|p| n.starts_with(p)))
            .cloned()
            .map(Json::Str)
            .collect();
        let mut sym_rows = Vec::new();
        for raw_sym in syms_arr {
            let sym = raw_sym
                .as_object()
                .ok_or("each fixture symbol requires a string 'name'")?;
            let name = sym
                .get("name")
                .and_then(Json::as_str)
                .ok_or("each fixture symbol requires a string 'name'")?;
            let ver = sym.get("version").and_then(Json::as_str).unwrap_or("");
            if is_relevant_openssl_symbol(name, ver) {
                let cls = classify_openssl_symbol(name, ver);
                let bucket = cls
                    .get("bucket")
                    .and_then(Json::as_str)
                    .unwrap_or("")
                    .to_string();
                sym_rows.push((bucket, ver.to_string(), name.to_string(), cls));
            }
        }
        sym_rows.sort_by(|a, b| (&a.0, &a.1, &a.2).cmp(&(&b.0, &b.1, &b.2)));
        let mut rec = BTreeMap::new();
        rec.insert("path".to_string(), Json::Str(bin_path.to_string()));
        rec.insert(
            "dt_needed".to_string(),
            Json::Array(needed_set.into_iter().map(Json::Str).collect()),
        );
        rec.insert("target_needed".to_string(), Json::Array(target_needed));
        rec.insert(
            "symbols".to_string(),
            Json::Array(
                sym_rows
                    .into_iter()
                    .map(|(_, _, _, m)| Json::Object(m))
                    .collect(),
            ),
        );
        records.push(rec);
    }
    Ok(records)
}

/// Aggregates per-binary OpenSSL/auth symbol demand into an `M67.3` report.
#[must_use]
pub fn build_openssl_report(
    records: &[BTreeMap<String, Json>],
    backend: &str,
) -> BTreeMap<String, Json> {
    let mut openssl_versions = BTreeSet::new();
    let mut needed_libs = BTreeSet::new();
    let mut deprecated = BTreeSet::new();
    let mut unique_syms: BTreeMap<(String, String), BTreeMap<String, Json>> = BTreeMap::new();
    let mut bucket_counts: BTreeMap<String, i64> = BTreeMap::from([
        ("libssl".to_string(), 0),
        ("libcrypto".to_string(), 0),
        ("libpam".to_string(), 0),
        ("libcrypt".to_string(), 0),
        ("other".to_string(), 0),
    ]);

    for rec in records {
        if let Some(targets) = rec.get("target_needed").and_then(Json::as_array) {
            for t in targets.iter().filter_map(Json::as_str) {
                needed_libs.insert(t.to_string());
            }
        }
        if let Some(syms) = rec.get("symbols").and_then(Json::as_array) {
            for raw_sym in syms {
                let Some(sym) = raw_sym.as_object() else {
                    continue;
                };
                let name = sym.get("name").and_then(Json::as_str).unwrap_or("");
                let ver = sym.get("version").and_then(Json::as_str).unwrap_or("");
                let bucket = sym.get("bucket").and_then(Json::as_str).unwrap_or("other");
                if ver.starts_with("OPENSSL_3") {
                    openssl_versions.insert(ver.to_string());
                }
                let key = (name.to_string(), ver.to_string());
                if !unique_syms.contains_key(&key) {
                    *bucket_counts.entry(bucket.to_string()).or_insert(0) += 1;
                    unique_syms.insert(key, sym.clone());
                }
                if sym.get("deprecated") == Some(&Json::Bool(true)) {
                    deprecated.insert(name.to_string());
                }
            }
        }
    }

    let ordered: Vec<BTreeMap<String, Json>> = unique_syms.into_values().collect();
    let mut summary = BTreeMap::new();
    summary.insert(
        "binaries_scanned".to_string(),
        Json::Int(i64::try_from(records.len()).unwrap_or(i64::MAX)),
    );
    summary.insert(
        "target_libraries_needed".to_string(),
        Json::Array(needed_libs.into_iter().map(Json::Str).collect()),
    );
    summary.insert(
        "openssl_3_versions".to_string(),
        Json::Array(openssl_versions.into_iter().map(Json::Str).collect()),
    );
    summary.insert(
        "unique_symbol_count".to_string(),
        Json::Int(i64::try_from(ordered.len()).unwrap_or(i64::MAX)),
    );
    summary.insert(
        "bucket_counts".to_string(),
        Json::Object(
            bucket_counts
                .into_iter()
                .map(|(k, v)| (k, Json::Int(v)))
                .collect(),
        ),
    );
    summary.insert(
        "deprecated_symbols".to_string(),
        Json::Array(deprecated.into_iter().map(Json::Str).collect()),
    );
    if backend == "rustls-openssl-compat" || backend == "both" {
        let ssl = ordered
            .iter()
            .filter(|s| {
                s.get("rustls_openssl_compat").and_then(Json::as_str) == Some("ssl-surface")
            })
            .count();
        let gap = ordered
            .iter()
            .filter(|s| s.get("rustls_openssl_compat").and_then(Json::as_str) == Some("crypto-gap"))
            .count();
        summary.insert(
            "rustls_openssl_compat_ssl_surface".to_string(),
            Json::Int(i64::try_from(ssl).unwrap_or(i64::MAX)),
        );
        summary.insert(
            "rustls_openssl_compat_crypto_gap".to_string(),
            Json::Int(i64::try_from(gap).unwrap_or(i64::MAX)),
        );
    }
    if backend == "rustyssl" || backend == "both" {
        let ssl = ordered
            .iter()
            .filter(|s| s.get("rustyssl").and_then(Json::as_str) == Some("ssl-surface"))
            .count();
        let crypto = ordered
            .iter()
            .filter(|s| s.get("rustyssl").and_then(Json::as_str) == Some("crypto-surface"))
            .count();
        summary.insert(
            "rustyssl_ssl_surface".to_string(),
            Json::Int(i64::try_from(ssl).unwrap_or(i64::MAX)),
        );
        summary.insert(
            "rustyssl_crypto_surface".to_string(),
            Json::Int(i64::try_from(crypto).unwrap_or(i64::MAX)),
        );
    }

    let mut report = BTreeMap::new();
    report.insert(
        "schema".to_string(),
        Json::Str(OPENSSL_SCHEMA_VERSION.to_string()),
    );
    report.insert("ticket".to_string(), Json::Str("DAB-3672".to_string()));
    report.insert("backend".to_string(), Json::Str(backend.to_string()));
    report.insert(
        "measurement_mode".to_string(),
        Json::Str("static-demand-only".to_string()),
    );
    report.insert("summary".to_string(), Json::Object(summary));
    report.insert(
        "unique_symbols".to_string(),
        Json::Array(ordered.into_iter().map(Json::Object).collect()),
    );
    report.insert(
        "binaries".to_string(),
        Json::Array(records.iter().cloned().map(Json::Object).collect()),
    );
    report
}

/// Renders an OpenSSL/auth symbol demand report as Markdown.
#[must_use]
pub fn render_openssl_markdown(report: &BTreeMap<String, Json>) -> String {
    let summary = report.get("summary").and_then(Json::as_object);
    let backend = report
        .get("backend")
        .and_then(Json::as_str)
        .unwrap_or("both");
    let scanned = summary
        .and_then(|s| s.get("binaries_scanned"))
        .and_then(Json::as_non_neg_u64)
        .unwrap_or(0);
    let uniq = summary
        .and_then(|s| s.get("unique_symbol_count"))
        .and_then(Json::as_non_neg_u64)
        .unwrap_or(0);
    let join_code = |key: &str| -> String {
        let items: Vec<String> = summary
            .and_then(|s| s.get(key))
            .and_then(Json::as_array)
            .into_iter()
            .flatten()
            .filter_map(Json::as_str)
            .map(|v| format!("`{v}`"))
            .collect();
        if items.is_empty() {
            "none".to_string()
        } else {
            items.join(", ")
        }
    };
    let mut lines = vec![
        "# OpenSSL / Auth Symbol Demand Report (`M67.3`, `DAB-3672`)".to_string(),
        String::new(),
        format!("- **Schema**: `{OPENSSL_SCHEMA_VERSION}`"),
        format!("- **Backend view**: `{backend}`"),
        format!("- **Binaries scanned**: `{scanned}`"),
        format!("- **Unique symbols**: `{uniq}`"),
        format!(
            "- **Target `DT_NEEDED`**: {}",
            join_code("target_libraries_needed")
        ),
        format!(
            "- **`OPENSSL_3*` versions**: {}",
            join_code("openssl_3_versions")
        ),
        format!(
            "- **Deprecated symbols**: {}",
            join_code("deprecated_symbols")
        ),
        String::new(),
        "| Bucket | Unique Symbols |".to_string(),
        "| --- | ---: |".to_string(),
    ];
    if let Some(buckets) = summary
        .and_then(|s| s.get("bucket_counts"))
        .and_then(Json::as_object)
    {
        for (bucket, val) in buckets {
            let count = val.as_non_neg_u64().unwrap_or(0);
            lines.push(format!("| `{bucket}` | {count} |"));
        }
    }
    if let Some(syms) = report.get("unique_symbols").and_then(Json::as_array)
        && !syms.is_empty()
    {
        lines.push(String::new());
        lines.push(
            "| Symbol | Version | Bucket | `rustls-openssl-compat` | `rustyssl` | Deprecated |"
                .to_string(),
        );
        lines.push("| --- | --- | --- | --- | --- | --- |".to_string());
        for raw in syms {
            if let Some(sym) = raw.as_object() {
                let name = sym.get("name").and_then(Json::as_str).unwrap_or("");
                let ver = sym
                    .get("version")
                    .and_then(Json::as_str)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("-");
                let bucket = sym.get("bucket").and_then(Json::as_str).unwrap_or("");
                let r1 = sym
                    .get("rustls_openssl_compat")
                    .and_then(Json::as_str)
                    .unwrap_or("");
                let r2 = sym.get("rustyssl").and_then(Json::as_str).unwrap_or("");
                let dep = if sym.get("deprecated") == Some(&Json::Bool(true)) {
                    "yes"
                } else {
                    "no"
                };
                lines.push(format!(
                    "| `{name}` | `{ver}` | `{bucket}` | `{r1}` | `{r2}` | {dep} |"
                ));
            }
        }
    }
    lines.push(String::new());
    lines.join("\n")
}

/// Parses systemd duration strings such as `1min 2.345s` or `412ms` into milliseconds.
#[must_use]
pub fn parse_duration_ms(expr: &str) -> Option<f64> {
    let bytes = expr.as_bytes();
    let mut i = 0;
    let mut total_ms = 0.0;
    let mut found = false;

    while i < bytes.len() {
        if !bytes[i].is_ascii_digit() {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i < bytes.len() && bytes[i] == b'.' {
            let dot = i;
            i += 1;
            if i < bytes.len() && bytes[i].is_ascii_digit() {
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
            } else {
                i = dot;
            }
        }
        let num_str = &expr[start..i];
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let unit_start = i;
        while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
            i += 1;
        }
        let unit = &expr[unit_start..i];
        let Ok(val) = num_str.parse::<f64>() else {
            continue;
        };
        match unit {
            "min" => {
                total_ms += val * 60_000.0;
                found = true;
            }
            "s" => {
                total_ms += val * 1_000.0;
                found = true;
            }
            "ms" => {
                total_ms += val;
                found = true;
            }
            "us" => {
                total_ms += val / 1_000.0;
                found = true;
            }
            _ => {}
        }
    }
    found.then(|| (total_ms * 1_000.0).round() / 1_000.0)
}

/// Parses `systemd-analyze` summary text into phase timings and total milliseconds.
#[must_use]
pub fn parse_systemd_analyze(text: &str) -> BTreeMap<String, Json> {
    let trimmed = text.trim();
    let mut out = BTreeMap::new();
    if trimmed.is_empty() || trimmed.contains("PENDING_UNAVAILABLE") {
        out.insert("status".to_string(), Json::Str("PendingLive".to_string()));
        out.insert("raw".to_string(), Json::Null);
        out.insert("phases_ms".to_string(), Json::Object(BTreeMap::new()));
        out.insert("total_ms".to_string(), Json::Null);
        return out;
    }
    let first = trimmed.lines().next().unwrap_or("");
    let mut phases = BTreeMap::new();
    for label in ["firmware", "loader", "kernel", "initrd", "userspace"] {
        let needle = format!("({label})");
        if let Some((before, _)) = first.split_once(&needle)
            && let Some(ms) =
                parse_duration_ms(before.rsplit_once('+').map_or(before, |(_, tail)| tail))
        {
            phases.insert(label.to_string(), Json::Float(ms));
        }
    }
    let total_ms = first
        .split_once('=')
        .and_then(|(_, rhs)| parse_duration_ms(rhs));
    let status = if !phases.is_empty() || total_ms.is_some() {
        "ok"
    } else {
        "PendingLive"
    };
    out.insert("status".to_string(), Json::Str(status.to_string()));
    out.insert("raw".to_string(), Json::Str(first.to_string()));
    out.insert("phases_ms".to_string(), Json::Object(phases));
    out.insert(
        "total_ms".to_string(),
        total_ms.map_or(Json::Null, Json::Float),
    );
    out
}

/// Parses `systemd-analyze blame --no-pager` lines into unit/duration entries.
#[must_use]
pub fn parse_systemd_blame(text: &str) -> Vec<Json> {
    let mut units = Vec::new();
    for line in text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 2 {
            continue;
        }
        let Some(unit) = parts.last() else {
            continue;
        };
        let dur_expr = parts[..parts.len() - 1].join(" ");
        if let Some(ms) = parse_duration_ms(&dur_expr) {
            let mut row = BTreeMap::new();
            row.insert("unit".to_string(), Json::Str((*unit).to_string()));
            row.insert("duration_ms".to_string(), Json::Float(ms));
            units.push(Json::Object(row));
        }
    }
    units
}

/// Parses `systemctl --failed --no-legend --plain` output.
#[must_use]
pub fn parse_systemctl_failed(text: &str, probe_failed: bool) -> BTreeMap<String, Json> {
    let mut out = BTreeMap::new();
    if probe_failed {
        out.insert("status".to_string(), Json::Str("error".to_string()));
        out.insert("failed_count".to_string(), Json::Null);
        out.insert("failed_units".to_string(), Json::Array(Vec::new()));
        return out;
    }
    let trimmed = text.trim();
    if trimmed.contains("PENDING_UNAVAILABLE") {
        out.insert("status".to_string(), Json::Str("PendingLive".to_string()));
        out.insert("failed_count".to_string(), Json::Null);
        out.insert("failed_units".to_string(), Json::Array(Vec::new()));
        return out;
    }
    let units: Vec<Json> = trimmed
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .map(|u| Json::Str(u.to_string()))
        .collect();
    let count = units.len();
    out.insert(
        "status".to_string(),
        Json::Str(if count == 0 { "ok" } else { "degraded" }.to_string()),
    );
    out.insert(
        "failed_count".to_string(),
        Json::Int(i64::try_from(count).unwrap_or(i64::MAX)),
    );
    out.insert("failed_units".to_string(), Json::Array(units));
    out
}

/// Parses tracked key/value entries from `/proc/meminfo` (KiB).
#[must_use]
pub fn parse_proc_meminfo(text: &str) -> BTreeMap<String, Json> {
    let allowed = [
        "MemTotal",
        "MemFree",
        "MemAvailable",
        "Buffers",
        "Cached",
        "SwapTotal",
        "SwapFree",
    ];
    let mut out = BTreeMap::new();
    for line in text.lines() {
        let Some((k, rest)) = line.split_once(':') else {
            continue;
        };
        let key = k.trim();
        if !allowed.contains(&key) {
            continue;
        }
        if let Some(num) = rest
            .split_whitespace()
            .next()
            .and_then(|s| s.parse::<i64>().ok())
        {
            out.insert(key.to_string(), Json::Int(num));
        }
    }
    out
}

/// Parses tracked integer counters from `/proc/vmstat`.
#[must_use]
pub fn parse_proc_vmstat(text: &str) -> BTreeMap<String, Json> {
    let allowed = [
        "pgfault",
        "pgmajfault",
        "pgpgin",
        "pgpgout",
        "pswpin",
        "pswpout",
    ];
    let mut out = BTreeMap::new();
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        if let (Some(key), Some(val_str), None) = (parts.next(), parts.next(), parts.next())
            && allowed.contains(&key)
            && let Ok(val) = val_str.parse::<i64>()
        {
            out.insert(key.to_string(), Json::Int(val));
        }
    }
    out
}

/// Parses aggregate CPU jiffies and counters from `/proc/stat`.
#[must_use]
pub fn parse_proc_stat(text: &str) -> BTreeMap<String, Json> {
    let scalar_keys = [
        "ctxt",
        "intr",
        "processes",
        "procs_running",
        "procs_blocked",
    ];
    let fields = [
        "user", "nice", "system", "idle", "iowait", "irq", "softirq", "steal",
    ];
    let mut cpu = BTreeMap::new();
    let mut counters = BTreeMap::new();
    for line in text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        let Some(&head) = parts.first() else {
            continue;
        };
        if head == "cpu" && parts.len() >= 5 {
            for (field, raw) in fields.iter().zip(parts.iter().skip(1)) {
                if let Ok(n) = raw.parse::<i64>() {
                    cpu.insert((*field).to_string(), Json::Int(n));
                }
            }
        } else if scalar_keys.contains(&head)
            && let Some(raw) = parts.get(1)
            && let Ok(n) = raw.parse::<i64>()
        {
            counters.insert(head.to_string(), Json::Int(n));
        }
    }
    let mut out = BTreeMap::new();
    out.insert("cpu_jiffies".to_string(), Json::Object(cpu));
    out.insert("counters".to_string(), Json::Object(counters));
    out
}

/// Parses tracked filesystem mounts from `/proc/mounts`.
#[must_use]
pub fn parse_proc_mounts(text: &str) -> BTreeMap<String, Json> {
    let tracked = ["ext4", "zfs", "vfat", "tmpfs", "proc", "sysfs", "devtmpfs"];
    let mut mounts = Vec::new();
    let mut ext4_count: i64 = 0;
    let mut ext4_ro_count: i64 = 0;
    for line in text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 4 {
            continue;
        }
        let (dev, mnt, fstype, opts) = (parts[0], parts[1], parts[2], parts[3]);
        let ro = opts.split(',').any(|o| o == "ro");
        if fstype == "ext4" {
            ext4_count += 1;
            if ro {
                ext4_ro_count += 1;
            }
        }
        if tracked.contains(&fstype) {
            let mut row = BTreeMap::new();
            row.insert("device".to_string(), Json::Str(dev.to_string()));
            row.insert("mountpoint".to_string(), Json::Str(mnt.to_string()));
            row.insert("fstype".to_string(), Json::Str(fstype.to_string()));
            row.insert("read_only".to_string(), Json::Bool(ro));
            mounts.push(Json::Object(row));
        }
    }
    let mut out = BTreeMap::new();
    out.insert(
        "mount_count".to_string(),
        Json::Int(i64::try_from(mounts.len()).unwrap_or(i64::MAX)),
    );
    out.insert("ext4_count".to_string(), Json::Int(ext4_count));
    out.insert("ext4_ro_count".to_string(), Json::Int(ext4_ro_count));
    out.insert("mounts".to_string(), Json::Array(mounts));
    out
}

/// Parses optional JSON VFS microbenchmark output from a remote L1 probe.
#[must_use]
pub fn parse_vfs_microbench(text: &str) -> BTreeMap<String, Json> {
    let trimmed = text.trim();
    let mut out = BTreeMap::new();
    if trimmed.is_empty() || trimmed.contains("PENDING_NO_PYTHON3") {
        out.insert("status".to_string(), Json::Str("PendingLive".to_string()));
        out.insert("getpid_avg_ns".to_string(), Json::Null);
        out.insert("stat_proc_avg_ns".to_string(), Json::Null);
        return out;
    }
    let last = trimmed.lines().last().unwrap_or("");
    let Ok(Json::Object(map)) = parse_json(last) else {
        out.insert("status".to_string(), Json::Str("error".to_string()));
        out.insert("getpid_avg_ns".to_string(), Json::Null);
        out.insert("stat_proc_avg_ns".to_string(), Json::Null);
        return out;
    };
    out.insert("status".to_string(), Json::Str("ok".to_string()));
    out.insert(
        "getpid_avg_ns".to_string(),
        map.get("getpid_avg_ns").cloned().unwrap_or(Json::Null),
    );
    out.insert(
        "stat_proc_avg_ns".to_string(),
        map.get("stat_proc_avg_ns").cloned().unwrap_or(Json::Null),
    );
    out
}

/// Builds a structured `profile-l1-runtime` report from captured raw probe outputs.
#[must_use]
pub fn parse_raw_l1_snapshot(
    raw: &BTreeMap<String, String>,
    provenance: &str,
    systemctl_probe_failed: bool,
) -> BTreeMap<String, Json> {
    let get = |k: &str| raw.get(k).map_or("", String::as_str);
    let uname = get("uname").trim();
    let mut report = BTreeMap::new();
    report.insert(
        "schema_version".to_string(),
        Json::Str(PROFILE_SCHEMA_VERSION.to_string()),
    );
    report.insert("provenance".to_string(), Json::Str(provenance.to_string()));
    report.insert("status".to_string(), Json::Str("ok".to_string()));
    report.insert(
        "uname".to_string(),
        if uname.is_empty() {
            Json::Null
        } else {
            Json::Str(uname.to_string())
        },
    );
    report.insert(
        "boot_timing".to_string(),
        Json::Object(parse_systemd_analyze(get("systemd_analyze"))),
    );
    report.insert(
        "slowest_units".to_string(),
        Json::Array(parse_systemd_blame(get("systemd_blame"))),
    );
    report.insert(
        "failed_services".to_string(),
        Json::Object(parse_systemctl_failed(
            get("systemctl_failed"),
            systemctl_probe_failed,
        )),
    );
    report.insert(
        "meminfo_kb".to_string(),
        Json::Object(parse_proc_meminfo(get("proc_meminfo"))),
    );
    report.insert(
        "vmstat".to_string(),
        Json::Object(parse_proc_vmstat(get("proc_vmstat"))),
    );
    report.insert(
        "proc_stat".to_string(),
        Json::Object(parse_proc_stat(get("proc_stat"))),
    );
    report.insert(
        "mounts".to_string(),
        Json::Object(parse_proc_mounts(get("proc_mounts"))),
    );
    report.insert(
        "vfs_microbench".to_string(),
        Json::Object(parse_vfs_microbench(get("vfs_microbench"))),
    );
    report
}

/// Builds an honest `PendingLive` dry-run report without fabricated metrics.
#[must_use]
pub fn build_pending_profile_report(
    provenance: &str,
    status: &str,
    reason: Option<&str>,
) -> BTreeMap<String, Json> {
    let mut report = BTreeMap::new();
    report.insert(
        "schema_version".to_string(),
        Json::Str(PROFILE_SCHEMA_VERSION.to_string()),
    );
    report.insert("provenance".to_string(), Json::Str(provenance.to_string()));
    report.insert("status".to_string(), Json::Str(status.to_string()));
    report.insert(
        "reason".to_string(),
        reason.map_or(Json::Null, |r| Json::Str(r.to_string())),
    );
    report.insert("uname".to_string(), Json::Null);
    report.insert(
        "boot_timing".to_string(),
        Json::Object(parse_systemd_analyze("")),
    );
    report.insert("slowest_units".to_string(), Json::Array(Vec::new()));
    report.insert(
        "failed_services".to_string(),
        Json::Object(parse_systemctl_failed("PENDING_UNAVAILABLE", false)),
    );
    report.insert("meminfo_kb".to_string(), Json::Object(BTreeMap::new()));
    report.insert("vmstat".to_string(), Json::Object(BTreeMap::new()));
    report.insert("proc_stat".to_string(), Json::Object(parse_proc_stat("")));
    report.insert("mounts".to_string(), Json::Object(parse_proc_mounts("")));
    report.insert(
        "vfs_microbench".to_string(),
        Json::Object(parse_vfs_microbench("")),
    );
    report
}

/// Renders a `profile-l1-runtime` report as concise Markdown.
#[must_use]
pub fn render_profile_markdown(report: &BTreeMap<String, Json>) -> String {
    let status = report
        .get("status")
        .and_then(Json::as_str)
        .unwrap_or("PendingLive");
    let prov = report
        .get("provenance")
        .and_then(Json::as_str)
        .unwrap_or("");
    let failed_obj = report.get("failed_services").and_then(Json::as_object);
    let failed_status = failed_obj
        .and_then(|o| o.get("status"))
        .and_then(Json::as_str)
        .unwrap_or("PendingLive");
    let failed_count = failed_obj
        .and_then(|o| o.get("failed_count"))
        .and_then(Json::as_non_neg_u64)
        .map_or_else(|| "PendingLive".to_string(), |n| n.to_string());
    let mounts_obj = report.get("mounts").and_then(Json::as_object);
    let mount_count = mounts_obj
        .and_then(|o| o.get("mount_count"))
        .and_then(Json::as_non_neg_u64)
        .unwrap_or(0);
    let ext4_count = mounts_obj
        .and_then(|o| o.get("ext4_count"))
        .and_then(Json::as_non_neg_u64)
        .unwrap_or(0);
    let ext4_ro = mounts_obj
        .and_then(|o| o.get("ext4_ro_count"))
        .and_then(Json::as_non_neg_u64)
        .unwrap_or(0);
    let vfs_obj = report.get("vfs_microbench").and_then(Json::as_object);
    let vfs_status = vfs_obj
        .and_then(|o| o.get("status"))
        .and_then(Json::as_str)
        .unwrap_or("PendingLive");
    [
        "# L1 Runtime Profile Report".to_string(),
        String::new(),
        format!("- **Status**: `{status}`"),
        format!("- **Provenance**: `{prov}`"),
        String::new(),
        "## Failed Services".to_string(),
        String::new(),
        format!("- **Status**: `{failed_status}`"),
        format!("- **Failed count**: `{failed_count}`"),
        String::new(),
        "## Mounts & ext4 Check".to_string(),
        String::new(),
        format!("- **Tracked mounts**: `{mount_count}`"),
        format!("- **ext4 mounts**: `{ext4_count}` (`read_only={ext4_ro}`)"),
        String::new(),
        "## Syscall / VFS Micro-Latencies".to_string(),
        String::new(),
        format!("- **Status**: `{vfs_status}`"),
        String::new(),
    ]
    .join("\n")
}

/// Strips ANSI CSI escape sequences (`ESC [ ... <alpha>`) from serial log text.
#[must_use]
pub fn strip_ansi_csi(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == 0x1b && bytes.get(i + 1) == Some(&b'[') {
            i += 2;
            while i < bytes.len()
                && (bytes[i].is_ascii_digit() || bytes[i] == b';' || bytes[i] == b'?')
            {
                i += 1;
            }
            if i < bytes.len() && bytes[i].is_ascii_alphabetic() {
                i += 1;
            }
            continue;
        }
        if bytes[i] != b'\r' {
            out.push(bytes[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Evaluates raw OVMF/PhiLia093/Elysia serial log bytes into a smoke report JSON object.
#[must_use]
pub fn evaluate_smoke_serial(
    raw: &[u8],
    philia_sha256: &str,
    elysia_sha256: &str,
    qemu_rc: i32,
    timed_out: bool,
    elapsed_secs: f64,
) -> BTreeMap<String, Json> {
    let decoded = String::from_utf8_lossy(raw);
    let clean = strip_ansi_csi(&decoded);
    let lines: Vec<&str> = clean.lines().filter(|l| !l.trim().is_empty()).collect();
    let philia_seen = lines
        .iter()
        .any(|l| l.to_ascii_lowercase().contains("philia"));
    let elysia_seen = lines
        .iter()
        .any(|l| l.to_ascii_lowercase().contains("elysia"));
    let exit_seen = lines.iter().any(|l| l.contains("ELYSIA_EXIT=0"));
    let svm_seen = lines
        .iter()
        .any(|l| l.contains("Zen5/AMD SVM online on /dev/kvm"));
    let passed = philia_seen && elysia_seen && exit_seen && svm_seen && !timed_out && qemu_rc == 0;
    let banner_keys = [
        "PhiLia",
        "philia",
        "ExitBootServices OK",
        "Zen5/AMD SVM",
        "SMEP=on",
        "SMP + APIC verification PASSED",
        "ElyMalloc SMP stress PASSED",
        "ALL TESTS PASSED",
        "ELYSIA_EXIT=0",
    ];
    let sample_banners: Vec<Json> = lines
        .iter()
        .filter(|l| banner_keys.iter().any(|k| l.contains(k)))
        .take(16)
        .map(|l| {
            let truncated: String = l.chars().take(160).collect();
            Json::Str(truncated)
        })
        .collect();

    let mut report = BTreeMap::new();
    report.insert(
        "schema".to_string(),
        Json::Str("elysian-l1-elysia-root-smoke/v1".to_string()),
    );
    report.insert("ticket".to_string(), Json::Str("DAB-1631".to_string()));
    report.insert("milestone".to_string(), Json::Str("M34".to_string()));
    report.insert("track".to_string(), Json::Str("93A".to_string()));
    report.insert(
        "boot_chain".to_string(),
        Json::Str("OVMF+swtpm->PhiLia093->Elysia".to_string()),
    );
    report.insert(
        "philia_efi_sha256".to_string(),
        Json::Str(philia_sha256.to_string()),
    );
    report.insert(
        "elysia_efi_sha256".to_string(),
        Json::Str(elysia_sha256.to_string()),
    );
    report.insert("qemu_rc".to_string(), Json::Int(i64::from(qemu_rc)));
    report.insert("timed_out".to_string(), Json::Bool(timed_out));
    report.insert(
        "elapsed_secs".to_string(),
        Json::Float((elapsed_secs * 10_000.0).round() / 10_000.0),
    );
    report.insert(
        "serial_bytes".to_string(),
        Json::Int(i64::try_from(raw.len()).unwrap_or(i64::MAX)),
    );
    report.insert(
        "serial_lines".to_string(),
        Json::Int(i64::try_from(lines.len()).unwrap_or(i64::MAX)),
    );
    report.insert("philia_banner_seen".to_string(), Json::Bool(philia_seen));
    report.insert("elysia_banner_seen".to_string(), Json::Bool(elysia_seen));
    report.insert("svm_banner_seen".to_string(), Json::Bool(svm_seen));
    report.insert("elysia_exit_zero".to_string(), Json::Bool(exit_seen));
    report.insert(
        "status".to_string(),
        Json::Str(if passed { "pass" } else { "partial" }.to_string()),
    );
    report.insert("sample_banners".to_string(), Json::Array(sample_banners));
    report
}

struct ChildGuard(Option<Child>);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Runs headless OVMF + `swtpm` -> PhiLia093 -> Elysia boot smoke test (argv-only).
pub fn run_smoke_l1_elysia_root(
    philia_efi: &Path,
    elysia_efi: &Path,
    ovmf_code: &Path,
    ovmf_vars: &Path,
    timeout_secs: u64,
    work_root: &Path,
) -> Result<BTreeMap<String, Json>, String> {
    if work_root
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err("parent traversal rejected in work_root".to_string());
    }
    fs::create_dir_all(work_root).map_err(|e| format!("mkdir {}: {e}", work_root.display()))?;
    let seq = SMOKE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let work_dir = work_root.join(format!("w93a-philia-{}-{seq}-{nanos}", std::process::id()));
    fs::create_dir(&work_dir).map_err(|e| format!("create temp dir: {e}"))?;
    let _tmp_guard = TempDirGuard(work_dir.clone());

    let esp = work_dir.join("esp");
    let boot_dir = esp.join("EFI/BOOT");
    let philia_dir = esp.join("EFI/philia093");
    let elysia_dir = esp.join("EFI/elysia");
    let swtpm_dir = work_dir.join("swtpm");
    let tmp_dir = work_dir.join("tmp");
    for dir in [&boot_dir, &philia_dir, &elysia_dir, &swtpm_dir, &tmp_dir] {
        fs::create_dir_all(dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
    }

    fs::copy(philia_efi, boot_dir.join("BOOTX64.EFI")).map_err(|e| format!("copy BOOTX64: {e}"))?;
    fs::copy(philia_efi, philia_dir.join("philia093-x86_64.efi"))
        .map_err(|e| format!("copy philia093: {e}"))?;
    fs::copy(elysia_efi, elysia_dir.join("elysia-x86_64.efi"))
        .map_err(|e| format!("copy elysia: {e}"))?;
    let toml_cfg = concat!(
        "version = 1\n\n",
        "[options]\n",
        "menu-style = \"basic\"\n",
        "menu-timeout = 1\n",
        "default-entry = \"elysia\"\n\n",
        "[actions.boot-elysia.chainload]\n",
        "path = \"\\\\EFI\\\\elysia\\\\elysia-x86_64.efi\"\n",
        "options = [\"elysia.uefi=philia093-l1\"]\n\n",
        "[entries.elysia]\n",
        "title = \"Elysia (Default)\"\n",
        "sort-key = \"00-elysia\"\n",
        "actions = [\"boot-elysia\"]\n",
    );
    fs::write(philia_dir.join("philia093.toml"), toml_cfg)
        .map_err(|e| format!("write philia093.toml: {e}"))?;
    let ovmf_vars_rw = work_dir.join("OVMF_VARS_rw.fd");
    fs::copy(ovmf_vars, &ovmf_vars_rw).map_err(|e| format!("copy OVMF_VARS: {e}"))?;

    let serial_log = work_dir.join("serial.log");
    let swtpm_sock = swtpm_dir.join("swtpm-sock");
    let swtpm_child = Command::new("swtpm")
        .args([
            "socket",
            "--tpm2",
            "--tpmstate",
            &format!("dir={}", swtpm_dir.display()),
            "--ctrl",
            &format!("type=unixio,path={}", swtpm_sock.display()),
            "--log",
            "level=0",
        ])
        .env("TMPDIR", &tmp_dir)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("spawn swtpm: {e}"))?;
    let _swtpm_guard = ChildGuard(Some(swtpm_child));

    for _ in 0..40 {
        if swtpm_sock.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    let t0 = Instant::now();
    let mut qemu = Command::new("qemu-system-x86_64")
        .args([
            "-machine",
            "q35,accel=kvm",
            "-cpu",
            "host",
            "-smp",
            "2",
            "-m",
            "1024M",
            "-display",
            "none",
            "-no-reboot",
            "-serial",
            &format!("file:{}", serial_log.display()),
            "-monitor",
            "none",
            "-chardev",
            &format!("socket,id=chrtpm,path={}", swtpm_sock.display()),
            "-tpmdev",
            "emulator,id=tpm0,chardev=chrtpm",
            "-device",
            "tpm-tis,tpmdev=tpm0",
            "-drive",
            &format!(
                "if=pflash,format=raw,readonly=on,file={}",
                ovmf_code.display()
            ),
            "-drive",
            &format!("if=pflash,format=raw,file={}", ovmf_vars_rw.display()),
            "-drive",
            &format!("format=raw,file=fat:ro:{},snapshot=on", esp.display()),
            "-device",
            "isa-debug-exit,iobase=0xf4,iosize=0x04",
        ])
        .env("TMPDIR", &tmp_dir)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("spawn qemu-system-x86_64: {e}"))?;

    let deadline = Duration::from_secs(timeout_secs);
    let (qemu_rc, timed_out) = loop {
        match qemu.try_wait() {
            Ok(Some(status)) => break (status.code().unwrap_or(1), false),
            Ok(None) => {
                if t0.elapsed() >= deadline {
                    let _ = qemu.kill();
                    let _ = qemu.wait();
                    break (124, true);
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => {
                let _ = qemu.kill();
                let _ = qemu.wait();
                return Err(format!("wait qemu: {e}"));
            }
        }
    };
    let elapsed = t0.elapsed().as_secs_f64();
    let raw = fs::read(&serial_log).unwrap_or_default();
    let philia_sha = fs::read(philia_efi)
        .map(|b| sha256_hex(&b))
        .map_err(|e| format!("read philia efi: {e}"))?;
    let elysia_sha = fs::read(elysia_efi)
        .map(|b| sha256_hex(&b))
        .map_err(|e| format!("read elysia efi: {e}"))?;
    Ok(evaluate_smoke_serial(
        &raw,
        &philia_sha,
        &elysia_sha,
        qemu_rc,
        timed_out,
        elapsed,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_synthetic_elf64() -> Vec<u8> {
        let mut buf = vec![0u8; 4096];
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2; // ELFCLASS64
        buf[5] = 1; // ELFDATA2LSB
        buf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        buf[40..48].copy_from_slice(&1024u64.to_le_bytes()); // e_shoff
        buf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        buf[56..58].copy_from_slice(&2u16.to_le_bytes()); // e_phnum
        buf[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
        buf[60..62].copy_from_slice(&4u16.to_le_bytes()); // e_shnum

        // PH0: PT_LOAD covering [0..4096]
        let p0 = 64;
        buf[p0..p0 + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
        buf[p0 + 8..p0 + 16].copy_from_slice(&0u64.to_le_bytes());
        buf[p0 + 16..p0 + 24].copy_from_slice(&0u64.to_le_bytes());
        buf[p0 + 32..p0 + 40].copy_from_slice(&4096u64.to_le_bytes());

        // PH1: PT_DYNAMIC at 512..608 (6 entries)
        let p1 = 120;
        buf[p1..p1 + 4].copy_from_slice(&PT_DYNAMIC.to_le_bytes());
        buf[p1 + 8..p1 + 16].copy_from_slice(&512u64.to_le_bytes());
        buf[p1 + 16..p1 + 24].copy_from_slice(&512u64.to_le_bytes());
        buf[p1 + 32..p1 + 40].copy_from_slice(&96u64.to_le_bytes());

        // dynstr at 2048
        let dynstr = b"\0libssl.so.3\0SSL_connect\0MD5_Init\0OPENSSL_3.0.0\0";
        buf[2048..2048 + dynstr.len()].copy_from_slice(dynstr);

        // dynamic entries at 512
        let dyn_entries: [(u64, u64); 5] = [
            (DT_NEEDED, 1),
            (DT_STRTAB, 2048),
            (DT_STRSZ, dynstr.len() as u64),
            (DT_NULL, 0),
            (DT_NULL, 0),
        ];
        for (idx, (tag, val)) in dyn_entries.iter().enumerate() {
            let off = 512 + idx * 16;
            buf[off..off + 8].copy_from_slice(&tag.to_le_bytes());
            buf[off + 8..off + 16].copy_from_slice(&val.to_le_bytes());
        }

        // dynsym at 2200: 3 symbols (NULL, SSL_connect, MD5_Init)
        let sym1 = 2200 + 24;
        buf[sym1..sym1 + 4].copy_from_slice(&13u32.to_le_bytes()); // "SSL_connect"
        buf[sym1 + 6..sym1 + 8].copy_from_slice(&SHN_UNDEF.to_le_bytes());
        let sym2 = 2200 + 48;
        buf[sym2..sym2 + 4].copy_from_slice(&25u32.to_le_bytes()); // "MD5_Init"
        buf[sym2 + 6..sym2 + 8].copy_from_slice(&SHN_UNDEF.to_le_bytes());

        // versym at 2400
        buf[2400..2402].copy_from_slice(&0u16.to_le_bytes());
        buf[2402..2404].copy_from_slice(&2u16.to_le_bytes());
        buf[2404..2406].copy_from_slice(&2u16.to_le_bytes());

        // verneed at 2500
        buf[2500..2502].copy_from_slice(&1u16.to_le_bytes()); // vn_version
        buf[2502..2504].copy_from_slice(&1u16.to_le_bytes()); // vn_cnt
        buf[2508..2512].copy_from_slice(&16u32.to_le_bytes()); // vn_aux
        buf[2512..2516].copy_from_slice(&0u32.to_le_bytes()); // vn_next
        buf[2516 + 6..2516 + 8].copy_from_slice(&2u16.to_le_bytes()); // vna_other = 2
        buf[2516 + 8..2516 + 12].copy_from_slice(&34u32.to_le_bytes()); // "OPENSSL_3.0.0"
        buf[2516 + 12..2516 + 16].copy_from_slice(&0u32.to_le_bytes()); // vna_next

        // SH0: SHT_STRTAB (dynstr at 2048)
        let s0 = 1024;
        buf[s0 + 4..s0 + 8].copy_from_slice(&3u32.to_le_bytes());
        buf[s0 + 24..s0 + 32].copy_from_slice(&2048u64.to_le_bytes());
        buf[s0 + 32..s0 + 40].copy_from_slice(&(dynstr.len() as u64).to_le_bytes());

        // SH1: SHT_DYNSYM
        let s1 = 1088;
        buf[s1 + 4..s1 + 8].copy_from_slice(&SHT_DYNSYM.to_le_bytes());
        buf[s1 + 24..s1 + 32].copy_from_slice(&2200u64.to_le_bytes());
        buf[s1 + 32..s1 + 40].copy_from_slice(&72u64.to_le_bytes());
        buf[s1 + 40..s1 + 44].copy_from_slice(&0u32.to_le_bytes());
        buf[s1 + 56..s1 + 64].copy_from_slice(&24u64.to_le_bytes());

        // SH2: SHT_GNU_VERSYM
        let s2 = 1152;
        buf[s2 + 4..s2 + 8].copy_from_slice(&SHT_GNU_VERSYM.to_le_bytes());
        buf[s2 + 24..s2 + 32].copy_from_slice(&2400u64.to_le_bytes());
        buf[s2 + 32..s2 + 40].copy_from_slice(&6u64.to_le_bytes());
        buf[s2 + 56..s2 + 64].copy_from_slice(&2u64.to_le_bytes());

        // SH3: SHT_GNU_VERNEED
        let s3 = 1216;
        buf[s3 + 4..s3 + 8].copy_from_slice(&SHT_GNU_VERNEED.to_le_bytes());
        buf[s3 + 24..s3 + 32].copy_from_slice(&2500u64.to_le_bytes());
        buf[s3 + 32..s3 + 40].copy_from_slice(&32u64.to_le_bytes());
        buf[s3 + 40..s3 + 44].copy_from_slice(&0u32.to_le_bytes());

        buf
    }

    #[test]
    fn elf64_openssl_extraction_classification_and_malformed_reject() {
        let elf = build_synthetic_elf64();
        let rec = parse_elf64_openssl_demand(&elf, "/bin/mock-tls").expect("parse elf64");
        let report = build_openssl_report(&[rec], "both");
        assert_eq!(
            report.get("schema").and_then(Json::as_str),
            Some(OPENSSL_SCHEMA_VERSION)
        );
        let summary = report["summary"].as_object().expect("summary");
        assert_eq!(
            summary
                .get("unique_symbol_count")
                .and_then(Json::as_non_neg_u64),
            Some(2)
        );
        assert_eq!(
            summary["openssl_3_versions"].as_array().expect("vers"),
            &[Json::Str("OPENSSL_3.0.0".to_string())]
        );
        assert_eq!(
            summary["deprecated_symbols"].as_array().expect("dep"),
            &[Json::Str("MD5_Init".to_string())]
        );
        let md = render_openssl_markdown(&report);
        assert!(md.contains("`SSL_connect`"));
        assert!(md.contains("`MD5_Init`"));
        assert!(!md.contains('\u{2014}'));

        assert!(parse_elf64_openssl_demand(b"not-an-elf", "bad").is_err());
        assert!(parse_elf64_openssl_demand(&elf[..32], "short").is_err());
    }

    #[test]
    fn profile_l1_parsers_and_pending_report() {
        assert_eq!(parse_duration_ms("1min 2.345s"), Some(62_345.0));
        assert_eq!(parse_duration_ms("412ms"), Some(412.0));
        let sa = parse_systemd_analyze(
            "Startup finished in 2.942s (kernel) + 13.136s (userspace) = 16.079s",
        );
        assert_eq!(sa.get("status").and_then(Json::as_str), Some("ok"));
        let blame = parse_systemd_blame("  2.935s firewall.service\n  1.100s dbus.service\n");
        assert_eq!(blame.len(), 2);
        let failed = parse_systemctl_failed("dhcpcd.service loaded failed failed DHCP\n", false);
        assert_eq!(
            failed.get("status").and_then(Json::as_str),
            Some("degraded")
        );
        assert_eq!(
            failed.get("failed_count").and_then(Json::as_non_neg_u64),
            Some(1)
        );
        let mem = parse_proc_meminfo("MemTotal:       4096000 kB\nIgnored: 123 kB\n");
        assert_eq!(
            mem.get("MemTotal").and_then(Json::as_non_neg_u64),
            Some(4_096_000)
        );
        assert!(!mem.contains_key("Ignored"));
        let mounts = parse_proc_mounts("/dev/vda1 / ext4 ro,relatime 0 0\n");
        assert_eq!(
            mounts.get("ext4_count").and_then(Json::as_non_neg_u64),
            Some(1)
        );
        assert_eq!(
            mounts.get("ext4_ro_count").and_then(Json::as_non_neg_u64),
            Some(1)
        );
        let vfs =
            parse_vfs_microbench("{\"getpid_avg_ns\": 60.9, \"stat_proc_avg_ns\": 19106.1}\n");
        assert_eq!(vfs.get("status").and_then(Json::as_str), Some("ok"));
        let pending = build_pending_profile_report("dry_run", "PendingLive", None);
        assert_eq!(
            pending.get("status").and_then(Json::as_str),
            Some("PendingLive")
        );
        let md = render_profile_markdown(&pending);
        assert!(md.contains("PendingLive"));
    }

    #[test]
    fn smoke_serial_strips_ansi_and_checks_banners() {
        let raw = b"\x1b[32mPhiLia093 boot\x1b[0m\r\nElysia ExitBootServices OK\r\nZen5/AMD SVM online on /dev/kvm\r\nELYSIA_EXIT=0\r\n";
        let report = evaluate_smoke_serial(raw, "aa", "bb", 0, false, 1.25);
        assert_eq!(report.get("status").and_then(Json::as_str), Some("pass"));
        assert_eq!(report.get("philia_banner_seen"), Some(&Json::Bool(true)));
        assert_eq!(report.get("elysia_exit_zero"), Some(&Json::Bool(true)));
        let partial = evaluate_smoke_serial(b"PhiLia093 only\n", "aa", "bb", 124, true, 20.0);
        assert_eq!(
            partial.get("status").and_then(Json::as_str),
            Some("partial")
        );
    }
}

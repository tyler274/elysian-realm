//! Hybrid UEFI LiveUSB builder, guarded flasher, and SHA-256 verifier.

use crate::json::Value;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::process::Command;

#[cfg(unix)]
use std::os::unix::fs::FileTypeExt;

const SYSTEM_MOUNT_PREFIXES: &[&str] = &["/", "/boot", "/home", "/nix", "/var", "/usr", "/etc"];

/// Build plan for `elysian-realm live-usb {plan,build}`.
#[derive(Debug, Clone)]
pub struct LiveUsbBuildPlan {
    pub flake_ref: String,
    pub elysia_efi: Option<String>,
    pub argv: Vec<String>,
    pub notes: Vec<String>,
}

impl LiveUsbBuildPlan {
    pub fn new(flake_ref: impl Into<String>, elysia_efi: Option<String>) -> Self {
        let flake_ref = flake_ref.into();
        let attr = format!("{flake_ref}#elysian-live-iso");
        let mut argv = vec!["nix".into(), "build".into(), attr];
        let mut notes = vec![
            "Builds a hybrid BIOS+UEFI ISO image (volumeID ELYSIAN_LIVE, hostId c0de1001).".into(),
            "zswap (zstd/zsmalloc, 25%) + vm.swappiness=10 enabled; no ZVOL swap.".into(),
        ];
        if let Some(efi) = &elysia_efi {
            argv.push("--impure".into());
            notes.push(format!(
                "Stage Elysia demo EFI binary `{efi}` at /EFI/elysia/elysia-demo.efi via elysian.liveUsb.elysiaDemoEfi."
            ));
        }
        Self {
            flake_ref,
            elysia_efi,
            argv,
            notes,
        }
    }

    pub fn to_json(&self) -> Value {
        Value::obj([
            ("flake_ref", Value::str(&self.flake_ref)),
            (
                "elysia_efi",
                self.elysia_efi.as_deref().map_or(Value::Null, Value::str),
            ),
            (
                "argv",
                Value::Array(self.argv.iter().map(Value::str).collect()),
            ),
            (
                "notes",
                Value::Array(self.notes.iter().map(Value::str).collect()),
            ),
        ])
    }

    pub fn format_text(&self) -> String {
        let mut out = format!("LiveUSB build plan:\n  {}\n", self.argv.join(" "));
        for note in &self.notes {
            out.push_str(&format!("  # {note}\n"));
        }
        out
    }
}

/// Execute `nix build` when `apply` is true.
pub fn run_build(plan: &LiveUsbBuildPlan, apply: bool) -> Result<(), String> {
    if !apply {
        return Ok(());
    }
    let (prog, args) = plan.argv.split_first().ok_or("empty build command")?;
    let status = Command::new(prog)
        .args(args)
        .status()
        .map_err(|e| format!("failed to run `{prog}`: {e}"))?;
    if !status.success() {
        return Err(format!(
            "`{}` failed with status {status}",
            plan.argv.join(" ")
        ));
    }
    Ok(())
}

/// Check whether `target` or any partition prefix matches a mounted source in `mounts_text`.
pub fn is_mounted_target(target: &str, mounts_text: &str) -> Option<String> {
    let norm = if target == "/" {
        "/"
    } else {
        let trimmed = target.trim_end_matches('/');
        if trimmed.is_empty() { "/" } else { trimmed }
    };
    for line in mounts_text.lines() {
        let mut parts = line.split_whitespace();
        let (Some(src), Some(mp)) = (parts.next(), parts.next()) else {
            continue;
        };
        if src == norm
            || (norm != "/"
                && src.starts_with(norm)
                && src
                    .as_bytes()
                    .get(norm.len())
                    .is_some_and(|b| b.is_ascii_digit() || *b == b'p'))
        {
            return Some(format!("{src} is mounted at {mp}"));
        }
        if mp == norm && SYSTEM_MOUNT_PREFIXES.contains(&mp) {
            return Some(format!("target {norm} is a mounted system path"));
        }
    }
    None
}

/// Guard checks before writing an ISO image to `target`.
pub fn validate_flash_target(
    iso: &Path,
    target: &Path,
    apply: bool,
    yes_erase_target: bool,
    allow_image_file: bool,
) -> Result<(), String> {
    if !iso.is_file() {
        return Err(format!("ISO file does not exist: {}", iso.display()));
    }
    let target_str = target.to_string_lossy();
    if SYSTEM_MOUNT_PREFIXES.contains(&target_str.as_ref()) {
        return Err(format!("refusing system path target: {target_str}"));
    }
    if let Ok(mounts) = fs::read_to_string("/proc/mounts") {
        let resolved = fs::canonicalize(target).unwrap_or_else(|_| target.to_path_buf());
        if let Some(reason) = is_mounted_target(&resolved.to_string_lossy(), &mounts)
            .or_else(|| is_mounted_target(&target_str, &mounts))
        {
            return Err(format!("refusing mounted target: {reason}"));
        }
    }
    if !allow_image_file {
        let meta = fs::metadata(target)
            .map_err(|e| format!("cannot inspect target {}: {e}", target.display()))?;
        #[cfg(unix)]
        {
            if !meta.file_type().is_block_device() {
                return Err(format!(
                    "refusing non-block target {} (pass --allow-image-file for image mode)",
                    target.display()
                ));
            }
        }
        #[cfg(not(unix))]
        let _ = meta;
    }
    if apply && !yes_erase_target {
        return Err("refusing destructive flash without --apply --yes-erase-target".into());
    }
    Ok(())
}

/// Copy `iso` to `target` when `apply && yes_erase_target` and all guards pass.
pub fn flash_iso(
    iso: &Path,
    target: &Path,
    apply: bool,
    yes_erase_target: bool,
    allow_image_file: bool,
) -> Result<u64, String> {
    validate_flash_target(iso, target, apply, yes_erase_target, allow_image_file)?;
    let size = fs::metadata(iso)
        .map_err(|e| format!("stat {}: {e}", iso.display()))?
        .len();
    if !apply {
        return Ok(size);
    }
    let mut src = File::open(iso).map_err(|e| format!("open {}: {e}", iso.display()))?;
    let mut dst = File::create(target).map_err(|e| format!("open {}: {e}", target.display()))?;
    let written =
        io::copy(&mut src, &mut dst).map_err(|e| format!("copy to {}: {e}", target.display()))?;
    dst.flush()
        .map_err(|e| format!("flush {}: {e}", target.display()))?;
    dst.sync_all()
        .map_err(|e| format!("sync {}: {e}", target.display()))?;
    Ok(written)
}

/// Verification report for an ISO image.
#[derive(Debug, Clone)]
pub struct VerifyReport {
    pub path: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub iso9660_signature: bool,
    pub expected_sha256_match: Option<bool>,
}

impl VerifyReport {
    pub fn to_json(&self) -> Value {
        Value::obj([
            ("path", Value::str(&self.path)),
            ("size_bytes", Value::Int(self.size_bytes as i64)),
            ("sha256", Value::str(&self.sha256)),
            ("iso9660_signature", Value::Bool(self.iso9660_signature)),
            (
                "expected_sha256_match",
                self.expected_sha256_match.map_or(Value::Null, Value::Bool),
            ),
        ])
    }
}

/// Compute SHA-256 and check the ISO9660 Primary Volume Descriptor (`CD001` at `0x8001`).
pub fn verify_iso(path: &Path, expected_sha256: Option<&str>) -> Result<VerifyReport, String> {
    let mut file = File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let size_bytes = file
        .metadata()
        .map_err(|e| format!("stat {}: {e}", path.display()))?
        .len();
    let iso9660_signature = if size_bytes >= 0x8006 {
        file.seek(SeekFrom::Start(0x8001))
            .map_err(|e| format!("seek {}: {e}", path.display()))?;
        let mut magic = [0u8; 5];
        file.read_exact(&mut magic)
            .map_err(|e| format!("read magic {}: {e}", path.display()))?;
        file.seek(SeekFrom::Start(0))
            .map_err(|e| format!("rewind {}: {e}", path.display()))?;
        &magic == b"CD001"
    } else {
        false
    };
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("read {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let sha256 = hasher.finalize_hex();
    let expected_sha256_match = expected_sha256.map(|exp| sha256.eq_ignore_ascii_case(exp.trim()));
    Ok(VerifyReport {
        path: path.to_string_lossy().into_owned(),
        size_bytes,
        sha256,
        iso9660_signature,
        expected_sha256_match,
    })
}

/// Pure-Rust FIPS 180-4 SHA-256 implementation (zero external dependencies).
pub struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

const K256: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    pub fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_len += data.len() as u64;
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            self.compress(&block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            let block = self.buf;
            self.compress(&block);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        self.compress(&block);

        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    pub fn finalize_hex(self) -> String {
        let digest = self.finalize();
        let mut s = String::with_capacity(64);
        for b in digest {
            s.push_str(&format!("{b:02x}"));
        }
        s
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for (i, slot) in w.iter_mut().take(16).enumerate() {
            *slot = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K256[i])
                .wrapping_add(w[i]);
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
        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_nist_vectors() {
        let mut h = Sha256::new();
        h.update(b"");
        assert_eq!(
            h.finalize_hex(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        let mut h2 = Sha256::new();
        h2.update(b"abc");
        assert_eq!(
            h2.finalize_hex(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn mounted_target_guard_blocks_disks_and_partitions() {
        let mounts = "/dev/nvme0n1p2 / ext4 rw 0 0\n/dev/sda1 /mnt/usb vfat rw 0 0\n";
        assert!(is_mounted_target("/dev/nvme0n1", mounts).is_some());
        assert!(is_mounted_target("/dev/sda1", mounts).is_some());
        assert!(is_mounted_target("/dev/sda", mounts).is_some());
        assert!(is_mounted_target("/dev/sdb", mounts).is_none());
        assert!(is_mounted_target("/", mounts).is_some());
    }
}

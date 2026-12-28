//! Pure-safe decoupled L1 boot-slot update validation, SHA-256 manifest
//! hashing, argv builder, and absorbing fault latch (`DAB-3421`, `M45.24`).

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

use crate::commands::ArgvSpec;
use crate::policy::{
    POLKIT_ACTION_UPDATE_BOOT, PolicyError, contains_legacy_prefix, has_no_control_bytes,
    has_unsafe_path_tokens, matches_denied_prefix, validate_polkit_rule,
};

/// Maximum accepted kernel command-line length in bytes.
pub const MAX_CMDLINE_BYTES: usize = 4_096;
/// Exact lowercase hex character count for a SHA-256 digest.
pub const SHA256_HEX_LEN: usize = 64;
/// Maximum accepted kernel, initrd, or EFI image size (256 MiB).
pub const MAX_BOOT_IMAGE_BYTES: u64 = 256 * 1024 * 1024;
/// Maximum retained mutable boot generation counter.
pub const MAX_BOOT_GENERATIONS: u64 = 64;
/// Irreversible fault bit stored in the MSB of [`AtomicBootSlotLatch`].
pub const BOOT_SLOT_FAULT_BIT: u64 = 0x8000_0000_0000_0000;
/// Bit mask for the boot generation field inside [`AtomicBootSlotLatch`].
pub const BOOT_SLOT_GEN_MASK: u64 = 0x7FFF_FFFF_FFFF_FFFF;

/// Supported L1 boot strategies mirroring `services.elysianSubhostVm.bootMode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootMode {
    /// Backwards-compatible QEMU `extraQemuArgs` boot.
    LegacyExtraArgs,
    /// Direct boot from mutable ZFS-backed `${vmDir}/boot/current/{kernel,initrd,cmdline}`.
    DirectMutable,
    /// OVMF booting L1's writable GPT/ESP `PhiLia093` partition on `l1-root.raw`.
    UefiPhilia093,
}

impl BootMode {
    /// Parse a canonical `bootMode` string.
    pub fn parse(raw: &str) -> Result<Self, BootUpdateError> {
        match raw {
            "legacy-extra-args" => Ok(Self::LegacyExtraArgs),
            "direct-mutable" => Ok(Self::DirectMutable),
            "uefi-philia093" => Ok(Self::UefiPhilia093),
            _ => Err(BootUpdateError::InvalidBootMode),
        }
    }

    /// Return the canonical NixOS enum token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LegacyExtraArgs => "legacy-extra-args",
            Self::DirectMutable => "direct-mutable",
            Self::UefiPhilia093 => "uefi-philia093",
        }
    }
}

/// Errors produced by decoupled L1 boot-slot validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootUpdateError {
    /// Boot mode token is unrecognized.
    InvalidBootMode,
    /// Source kernel, initrd, or EFI path failed safety checks.
    InvalidSourcePath,
    /// Source path targets a denied host directory (e.g. `/boot`, `/etc/nixos`, `/tmp`).
    DeniedSourcePath,
    /// Kernel command line is empty, oversized, or contains unsafe characters.
    InvalidCmdline,
    /// SHA-256 digest is not exactly 64 lowercase ASCII hex digits.
    InvalidSha256,
    /// Boot artifact size is zero or exceeds [`MAX_BOOT_IMAGE_BYTES`].
    InvalidImageSize,
    /// Polkit helper pinning validation failed.
    Policy(PolicyError),
}

/// Validated metadata manifest for a single atomic L1 boot-slot update.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootUpdateManifest {
    /// Absolute path to the kernel image.
    pub kernel_path: String,
    /// Lowercase hex SHA-256 digest of the kernel image.
    pub kernel_sha256: String,
    /// Byte length of the kernel image.
    pub kernel_bytes: u64,
    /// Absolute path to the initrd image.
    pub initrd_path: String,
    /// Lowercase hex SHA-256 digest of the initrd image.
    pub initrd_sha256: String,
    /// Byte length of the initrd image.
    pub initrd_bytes: u64,
    /// Optional safe kernel command line (`<= MAX_CMDLINE_BYTES`).
    pub cmdline: Option<String>,
    /// Optional `PhiLia093` UEFI bootloader binary path.
    pub efi_path: Option<String>,
    /// Optional lowercase hex SHA-256 digest of the EFI binary.
    pub efi_sha256: Option<String>,
    /// Optional byte length of the EFI binary.
    pub efi_bytes: Option<u64>,
    /// Whether to restart `elysian-subhost-vm.service` after swapping.
    pub restart: bool,
}

/// Additional host prefixes denied as boot-artifact sources when running
/// a root-privileged Polkit copy helper (`#6470`).
pub const EXTRA_DENIED_BOOT_SOURCE_PREFIXES: [&str; 6] =
    ["/etc", "/root", "/proc", "/sys", "/dev", "/run"];

/// Validate that a source boot artifact path is absolute, traversal-free,
/// legacy-free, and outside denied host directories.
pub fn validate_boot_source_path(path: &str) -> Result<(), BootUpdateError> {
    if path.is_empty() || !path.starts_with('/') || path.ends_with('/') {
        return Err(BootUpdateError::InvalidSourcePath);
    }
    if has_unsafe_path_tokens(path) || path.contains("/./") || path.contains("//") {
        return Err(BootUpdateError::InvalidSourcePath);
    }
    if path.ends_with("/.") {
        return Err(BootUpdateError::InvalidSourcePath);
    }
    if contains_legacy_prefix(path) {
        return Err(BootUpdateError::InvalidSourcePath);
    }
    if matches_denied_prefix(path)
        || EXTRA_DENIED_BOOT_SOURCE_PREFIXES
            .iter()
            .any(|pfx| path == *pfx || path.starts_with(&format!("{pfx}/")))
    {
        return Err(BootUpdateError::DeniedSourcePath);
    }
    Ok(())
}

/// Validate that a single byte is permitted in a safe kernel command line.
#[must_use]
pub const fn is_safe_cmdline_byte(b: u8) -> bool {
    (b >= b'a' && b <= b'z')
        || (b >= b'A' && b <= b'Z')
        || (b >= b'0' && b <= b'9')
        || b == b' '
        || b == b'_'
        || b == b'.'
        || b == b'/'
        || b == b':'
        || b == b'='
        || b == b'+'
        || b == b','
        || b == b'-'
}

/// Validate a kernel command line: non-empty, `<= MAX_CMDLINE_BYTES`, and
/// strictly limited to safe printable characters (zero shell metacharacters,
/// quotes, backslashes, or control bytes).
pub fn validate_boot_cmdline(cmdline: &str) -> Result<(), BootUpdateError> {
    let bytes = cmdline.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_CMDLINE_BYTES {
        return Err(BootUpdateError::InvalidCmdline);
    }
    if !has_no_control_bytes(bytes) || !bytes.iter().copied().all(is_safe_cmdline_byte) {
        return Err(BootUpdateError::InvalidCmdline);
    }
    Ok(())
}

/// Validate that `hex` is exactly 64 lowercase ASCII hex digits.
pub fn validate_sha256_hex(hex: &str) -> Result<(), BootUpdateError> {
    let bytes = hex.as_bytes();
    if bytes.len() != SHA256_HEX_LEN {
        return Err(BootUpdateError::InvalidSha256);
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
    {
        return Err(BootUpdateError::InvalidSha256);
    }
    Ok(())
}

/// Validate that an image byte size is nonzero and within [`MAX_BOOT_IMAGE_BYTES`].
pub const fn validate_boot_image_size(bytes: u64) -> Result<(), BootUpdateError> {
    if bytes == 0 || bytes > MAX_BOOT_IMAGE_BYTES {
        return Err(BootUpdateError::InvalidImageSize);
    }
    Ok(())
}

/// Validate a complete [`BootUpdateManifest`] before invoking Polkit.
pub fn validate_update_manifest(manifest: &BootUpdateManifest) -> Result<(), BootUpdateError> {
    validate_boot_source_path(&manifest.kernel_path)?;
    validate_sha256_hex(&manifest.kernel_sha256)?;
    validate_boot_image_size(manifest.kernel_bytes)?;
    validate_boot_source_path(&manifest.initrd_path)?;
    validate_sha256_hex(&manifest.initrd_sha256)?;
    validate_boot_image_size(manifest.initrd_bytes)?;
    if let Some(ref cmdline) = manifest.cmdline {
        validate_boot_cmdline(cmdline)?;
    }
    match (&manifest.efi_path, &manifest.efi_sha256, manifest.efi_bytes) {
        (Some(path), Some(sha), Some(sz)) => {
            validate_boot_source_path(path)?;
            validate_sha256_hex(sha)?;
            validate_boot_image_size(sz)?;
        }
        (None, None, None) => {}
        _ => return Err(BootUpdateError::InvalidSha256),
    }
    Ok(())
}

/// Build the pinned Polkit argv specification invoking `elysian-subhost-update-boot`.
pub fn build_update_boot_cmd(
    helper_path: &str,
    manifest: &BootUpdateManifest,
) -> Result<ArgvSpec, BootUpdateError> {
    validate_polkit_rule(POLKIT_ACTION_UPDATE_BOOT, helper_path)
        .map_err(BootUpdateError::Policy)?;
    validate_update_manifest(manifest)?;

    let mut args = vec![
        helper_path.to_string(),
        String::from("--kernel"),
        manifest.kernel_path.clone(),
        String::from("--sha256-kernel"),
        manifest.kernel_sha256.clone(),
        String::from("--initrd"),
        manifest.initrd_path.clone(),
        String::from("--sha256-initrd"),
        manifest.initrd_sha256.clone(),
    ];
    if let Some(ref cmdline) = manifest.cmdline {
        args.push(String::from("--cmdline"));
        args.push(cmdline.clone());
    }
    if let (Some(efi), Some(sha)) = (&manifest.efi_path, &manifest.efi_sha256) {
        args.push(String::from("--efi"));
        args.push(efi.clone());
        args.push(String::from("--sha256-efi"));
        args.push(sha.clone());
    }
    if !manifest.restart {
        args.push(String::from("--no-restart"));
    }
    Ok(ArgvSpec {
        program: String::from("pkexec"),
        args,
        // Override non-/etc/shells login shells so pkexec accepts SHELL.
        env: vec![(String::from("SHELL"), String::from("/bin/sh"))],
    })
}

/// Pack `(faulted, generation)` into a single 64-bit boot-slot latch word.
#[must_use]
pub const fn pack_boot_slot(faulted: bool, generation: u64) -> u64 {
    let f = if faulted { BOOT_SLOT_FAULT_BIT } else { 0 };
    let clamped = if generation > MAX_BOOT_GENERATIONS {
        MAX_BOOT_GENERATIONS
    } else {
        generation
    };
    f | (clamped & BOOT_SLOT_GEN_MASK)
}

/// Unpack a 64-bit boot-slot latch word into `(faulted, generation)`.
#[must_use]
pub const fn unpack_boot_slot(word: u64) -> (bool, u64) {
    ((word & BOOT_SLOT_FAULT_BIT) != 0, word & BOOT_SLOT_GEN_MASK)
}

/// Single-word lock-free absorbing fault latch tracking mutable boot-slot swaps.
pub struct AtomicBootSlotLatch {
    word: AtomicU64,
}

impl Default for AtomicBootSlotLatch {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicBootSlotLatch {
    /// Create a clean unfaulted boot-slot latch at generation 0.
    #[must_use]
    pub fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Load the current `(faulted, generation)` snapshot.
    #[must_use]
    pub fn snapshot(&self) -> (bool, u64) {
        unpack_boot_slot(self.word.load(Ordering::Acquire))
    }

    /// Atomically advance the boot generation unless faulted or at [`MAX_BOOT_GENERATIONS`].
    pub fn try_swap(&self) -> Option<u64> {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (faulted, gen_num) = unpack_boot_slot(cur);
            if faulted || gen_num >= MAX_BOOT_GENERATIONS {
                return None;
            }
            let next_gen = gen_num + 1;
            let next = pack_boot_slot(false, next_gen);
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Some(next_gen),
                Err(obs) => cur = obs,
            }
        }
    }

    /// Irreversibly latch the fault bit while preserving the current generation.
    pub fn trip_fault(&self) {
        self.word.fetch_or(BOOT_SLOT_FAULT_BIT, Ordering::AcqRel);
    }
}

/// Zero-dependency pure-Rust FIPS 180-4 SHA-256 digest returned as lowercase hex.
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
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
    let mut h: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 64];
    for chunk in msg.as_chunks::<64>().0 {
        for (i, slot) in w.iter_mut().take(16).enumerate() {
            let off = i * 4;
            *slot =
                u32::from_be_bytes([chunk[off], chunk[off + 1], chunk[off + 2], chunk[off + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = String::with_capacity(SHA256_HEX_LEN);
    for word in h {
        use core::fmt::Write;
        let _ = write!(out, "{word:08x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const HELPER: &str =
        "/nix/store/abc123-elysian-subhost-update-boot/bin/elysian-subhost-update-boot";

    #[test]
    fn sha256_matches_nist_kat() {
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
    fn boot_update_validation_rejects_unsafe_inputs() {
        assert_eq!(
            validate_boot_source_path("/boot/vmlinuz"),
            Err(BootUpdateError::DeniedSourcePath)
        );
        assert_eq!(
            validate_boot_source_path("/tmp/bzImage"),
            Err(BootUpdateError::DeniedSourcePath)
        );
        for secret in [
            "/etc/shadow",
            "/root/.ssh/id_ed25519",
            "/proc/self/environ",
            "/sys/kernel/notes",
            "/dev/mem",
            "/run/secrets/token",
        ] {
            assert_eq!(
                validate_boot_source_path(secret),
                Err(BootUpdateError::DeniedSourcePath),
                "must deny {secret}"
            );
        }
        assert_eq!(
            validate_boot_source_path("/agents/elysian/../kernel"),
            Err(BootUpdateError::InvalidSourcePath)
        );
        assert_eq!(
            validate_boot_source_path("/agents/elysian/./kernel"),
            Err(BootUpdateError::InvalidSourcePath)
        );
        assert_eq!(
            validate_boot_source_path("/agents/elysian/kernel/."),
            Err(BootUpdateError::InvalidSourcePath)
        );
        assert_eq!(
            validate_boot_cmdline("console=ttyS0; rm -rf /"),
            Err(BootUpdateError::InvalidCmdline)
        );
        assert_eq!(
            validate_boot_cmdline("console=ttyS0 $(id)"),
            Err(BootUpdateError::InvalidCmdline)
        );
        assert!(validate_boot_cmdline("console=ttyS0,115200 root=/dev/nvme0n1p2").is_ok());
        assert_eq!(
            validate_sha256_hex("BADHEX"),
            Err(BootUpdateError::InvalidSha256)
        );
        assert_eq!(
            validate_boot_image_size(0),
            Err(BootUpdateError::InvalidImageSize)
        );
        assert_eq!(
            validate_boot_image_size(MAX_BOOT_IMAGE_BYTES + 1),
            Err(BootUpdateError::InvalidImageSize)
        );

        let digest = sha256_hex(b"kernel");
        let manifest = BootUpdateManifest {
            kernel_path: String::from("/agents/elysian/build/bzImage"),
            kernel_sha256: digest.clone(),
            kernel_bytes: 1024,
            initrd_path: String::from("/agents/elysian/build/initrd.img"),
            initrd_sha256: digest,
            initrd_bytes: 2048,
            cmdline: Some(String::from("console=ttyS0,115200 root=/dev/nvme0n1p2")),
            efi_path: None,
            efi_sha256: None,
            efi_bytes: None,
            restart: true,
        };
        let spec = build_update_boot_cmd(HELPER, &manifest).expect("valid update cmd");
        assert_eq!(spec.program, "pkexec");
        assert_eq!(spec.args[0], HELPER);
        assert!(spec.args.contains(&String::from("--sha256-kernel")));
        assert!(
            spec.env
                .contains(&(String::from("SHELL"), String::from("/bin/sh")))
        );
    }

    #[test]
    fn boot_slot_latch_is_monotonic_and_absorbing() {
        let latch = AtomicBootSlotLatch::new();
        assert_eq!(latch.snapshot(), (false, 0));
        assert_eq!(latch.try_swap(), Some(1));
        assert_eq!(latch.snapshot(), (false, 1));
        latch.trip_fault();
        assert_eq!(latch.try_swap(), None);
        assert_eq!(latch.snapshot(), (true, 1));
    }

    #[test]
    fn boot_mode_round_trips() {
        for mode in [
            BootMode::LegacyExtraArgs,
            BootMode::DirectMutable,
            BootMode::UefiPhilia093,
        ] {
            assert_eq!(BootMode::parse(mode.as_str()), Ok(mode));
        }
        assert_eq!(
            BootMode::parse("invalid"),
            Err(BootUpdateError::InvalidBootMode)
        );
    }
}

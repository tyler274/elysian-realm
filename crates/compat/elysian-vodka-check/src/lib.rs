//! Pure-safe readiness, integrity, and sandbox mount policy verifier for the
//! hardened `elysian.gaming.vodka` NixOS gaming stack.
//!
//! Zero external dependencies, `#![forbid(unsafe_code)]`, clean-room
//! `MIT OR Apache-2.0`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::collections::BTreeSet;

pub mod gui_launch;

/// Minimum dedicated GPU VRAM required (8 GiB).
pub const MIN_VRAM_BYTES: u64 = 8 * 1024 * 1024 * 1024;
/// Recommended Linux `vm.max_map_count` for modern Vulkan/DXVK/VKD3D titles.
pub const RECOMMENDED_MAX_MAP_COUNT: u64 = 2_147_483_642;
/// Recommended `RLIMIT_NOFILE` limit for Wine/Proton/ntsync workloads.
pub const RECOMMENDED_NOFILE: u64 = 524_288;
/// Required Vulkan wave/subgroup lane count.
pub const REQUIRED_SUBGROUP_LANES: u32 = 32;

/// Required Vulkan device extensions for the gaming stack.
pub const REQUIRED_VULKAN_EXTENSIONS: &[&str] = &[
    "VK_KHR_synchronization2",
    "VK_EXT_descriptor_indexing",
    "VK_EXT_mesh_shader",
    "VK_EXT_subgroup_size_control",
];

/// Optional DirectX Raytracing (DXR) Vulkan device extensions.
pub const OPTIONAL_DXR_EXTENSIONS: &[&str] = &[
    "VK_KHR_ray_tracing_pipeline",
    "VK_KHR_acceleration_structure",
];

/// Detected GPU vendor category.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GpuVendor {
    /// NVIDIA GPU (`0x10DE`).
    Nvidia,
    /// AMD GPU (`0x1002`).
    Amd,
    /// Intel GPU (`0x8086`).
    Intel,
    /// CPU software renderer (`llvmpipe`, `lavapipe`, `swiftshader`, etc.).
    Software,
    /// Any other Vulkan physical device vendor.
    Other,
}

/// Pure-safe input snapshot for [`evaluate_readiness`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadinessInput {
    /// Host CPU supports `x86-64-v3` (AVX2).
    pub has_x86_64_v3_avx2: bool,
    /// Largest `DEVICE_LOCAL` Vulkan memory heap in bytes.
    pub vram_bytes: u64,
    /// Detected GPU vendor.
    pub vendor: GpuVendor,
    /// Vulkan `deviceName` string.
    pub device_name: String,
    /// True when the device is a CPU software rasterizer.
    pub is_software_renderer: bool,
    /// Supports `VK_KHR_synchronization2`.
    pub has_sync2: bool,
    /// Supports `VK_EXT_descriptor_indexing`.
    pub has_descriptor_indexing: bool,
    /// Supports `VK_EXT_mesh_shader`.
    pub has_mesh_shader: bool,
    /// Supports `VK_EXT_subgroup_size_control`.
    pub has_subgroup_size_control: bool,
    /// Minimum subgroup size reported by Vulkan.
    pub subgroup_min_size: u32,
    /// Maximum subgroup size reported by Vulkan.
    pub subgroup_max_size: u32,
    /// Supports `VK_KHR_ray_tracing_pipeline`.
    pub has_dxr_rt_pipeline: bool,
    /// Supports `VK_KHR_acceleration_structure`.
    pub has_dxr_accel_struct: bool,
    /// `/dev/ntsync` device node is present and accessible.
    pub has_ntsync: bool,
    /// Active `vm.max_map_count` sysctl value.
    pub max_map_count: u64,
    /// Active `NOFILE` soft limit.
    pub nofile_limit: u64,
}

/// Specific readiness gate failure reason.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadinessFailure {
    /// Host CPU lacks `x86-64-v3` / AVX2 support.
    MissingAvx2,
    /// Software renderer (`llvmpipe`, `lavapipe`, `swiftshader`) rejected.
    SoftwareRenderer,
    /// Device-local VRAM is below [`MIN_VRAM_BYTES`].
    InsufficientVram,
    /// Missing `VK_KHR_synchronization2`.
    MissingSync2,
    /// Missing `VK_EXT_descriptor_indexing`.
    MissingDescriptorIndexing,
    /// Missing `VK_EXT_mesh_shader`.
    MissingMeshShader,
    /// Missing `VK_EXT_subgroup_size_control`.
    MissingSubgroupSizeControl,
    /// Device cannot execute 32-lane subgroup waves.
    UnsupportedSubgroup32,
    /// `/dev/ntsync` kernel interface unavailable.
    MissingNtsync,
    /// `vm.max_map_count` below [`RECOMMENDED_MAX_MAP_COUNT`].
    LowMaxMapCount,
    /// `RLIMIT_NOFILE` below [`RECOMMENDED_NOFILE`].
    LowNofileLimit,
}

/// Outcome returned by [`evaluate_readiness`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadinessReport {
    /// `true` only when every mandatory gate passed.
    pub ready: bool,
    /// `true` when optional DXR ray-tracing extensions are available.
    pub dxr_ready: bool,
    /// All mandatory failures encountered.
    pub failures: Vec<ReadinessFailure>,
}

/// Returns `true` if `device_name` matches a known software Vulkan renderer.
pub fn is_software_device_name(device_name: &str) -> bool {
    let lower = device_name.to_ascii_lowercase();
    lower.contains("llvmpipe")
        || lower.contains("lavapipe")
        || lower.contains("swiftshader")
        || lower.contains("software rasterizer")
}

/// Zero-allocation readiness bitmask helper used by [`evaluate_readiness`].
#[allow(clippy::too_many_arguments)]
pub const fn evaluate_readiness_mask(
    has_x86_64_v3_avx2: bool,
    is_software_renderer: bool,
    vram_bytes: u64,
    has_sync2: bool,
    has_descriptor_indexing: bool,
    has_mesh_shader: bool,
    has_subgroup_size_control: bool,
    subgroup_min_size: u32,
    subgroup_max_size: u32,
    has_ntsync: bool,
    max_map_count: u64,
    nofile_limit: u64,
) -> u16 {
    let mut mask = 0u16;
    if !has_x86_64_v3_avx2 {
        mask |= 1 << 0;
    }
    if is_software_renderer {
        mask |= 1 << 1;
    }
    if vram_bytes < MIN_VRAM_BYTES {
        mask |= 1 << 2;
    }
    if !has_sync2 {
        mask |= 1 << 3;
    }
    if !has_descriptor_indexing {
        mask |= 1 << 4;
    }
    if !has_mesh_shader {
        mask |= 1 << 5;
    }
    if !has_subgroup_size_control {
        mask |= 1 << 6;
    }
    if subgroup_min_size == 0
        || subgroup_max_size < subgroup_min_size
        || subgroup_min_size > REQUIRED_SUBGROUP_LANES
        || subgroup_max_size < REQUIRED_SUBGROUP_LANES
    {
        mask |= 1 << 7;
    }
    if !has_ntsync {
        mask |= 1 << 8;
    }
    if max_map_count < RECOMMENDED_MAX_MAP_COUNT {
        mask |= 1 << 9;
    }
    if nofile_limit < RECOMMENDED_NOFILE {
        mask |= 1 << 10;
    }
    mask
}

/// Evaluates GPU, Vulkan, and Linux kernel readiness fail-closed.
pub fn evaluate_readiness(input: &ReadinessInput) -> ReadinessReport {
    let is_sw = input.is_software_renderer
        || input.vendor == GpuVendor::Software
        || is_software_device_name(&input.device_name);
    let mask = evaluate_readiness_mask(
        input.has_x86_64_v3_avx2,
        is_sw,
        input.vram_bytes,
        input.has_sync2,
        input.has_descriptor_indexing,
        input.has_mesh_shader,
        input.has_subgroup_size_control,
        input.subgroup_min_size,
        input.subgroup_max_size,
        input.has_ntsync,
        input.max_map_count,
        input.nofile_limit,
    );
    let mut failures = Vec::new();
    const MAP: &[(u16, ReadinessFailure)] = &[
        (1 << 0, ReadinessFailure::MissingAvx2),
        (1 << 1, ReadinessFailure::SoftwareRenderer),
        (1 << 2, ReadinessFailure::InsufficientVram),
        (1 << 3, ReadinessFailure::MissingSync2),
        (1 << 4, ReadinessFailure::MissingDescriptorIndexing),
        (1 << 5, ReadinessFailure::MissingMeshShader),
        (1 << 6, ReadinessFailure::MissingSubgroupSizeControl),
        (1 << 7, ReadinessFailure::UnsupportedSubgroup32),
        (1 << 8, ReadinessFailure::MissingNtsync),
        (1 << 9, ReadinessFailure::LowMaxMapCount),
        (1 << 10, ReadinessFailure::LowNofileLimit),
    ];
    for &(bit, reason) in MAP {
        if (mask & bit) != 0 {
            failures.push(reason);
        }
    }
    let dxr_ready = input.has_dxr_rt_pipeline && input.has_dxr_accel_struct;
    ReadinessReport {
        ready: mask == 0,
        dxr_ready,
        failures,
    }
}

/// Summary extracted from `vulkaninfo` / `vulkaninfo --summary` text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VulkanInfoSummary {
    /// Reported `deviceName`.
    pub device_name: String,
    /// Detected vendor.
    pub vendor: GpuVendor,
    /// True if `PHYSICAL_DEVICE_TYPE_CPU` or software device name detected.
    pub is_software_renderer: bool,
    /// Largest parsed heap size in bytes (0 if absent in `--summary` output).
    pub vram_bytes: u64,
    /// Required extension flags.
    pub has_sync2: bool,
    /// Required extension flag.
    pub has_descriptor_indexing: bool,
    /// Required extension flag.
    pub has_mesh_shader: bool,
    /// Required extension flag.
    pub has_subgroup_size_control: bool,
    /// Optional DXR extension flag.
    pub has_dxr_rt_pipeline: bool,
    /// Optional DXR extension flag.
    pub has_dxr_accel_struct: bool,
    /// Minimum subgroup size (0 if omitted in text).
    pub subgroup_min_size: u32,
    /// Maximum subgroup size (0 if omitted in text).
    pub subgroup_max_size: u32,
}

fn is_gpu_section_header(line: &str) -> bool {
    let Some(rest) = line.strip_prefix("GPU").and_then(|s| s.strip_suffix(':')) else {
        return false;
    };
    !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit())
}

fn parse_single_gpu_section(lines: &[&str]) -> (VulkanInfoSummary, u8) {
    let mut summary = VulkanInfoSummary {
        device_name: String::new(),
        vendor: GpuVendor::Other,
        is_software_renderer: false,
        vram_bytes: 0,
        has_sync2: false,
        has_descriptor_indexing: false,
        has_mesh_shader: false,
        has_subgroup_size_control: false,
        has_dxr_rt_pipeline: false,
        has_dxr_accel_struct: false,
        subgroup_min_size: 0,
        subgroup_max_size: 0,
    };
    let mut rank: u8 = 1; // Other by default
    let mut last_heap_size: u64 = 0;

    for raw in lines {
        let line = raw.trim();
        if let Some((_, val)) = line.split_once("deviceName")
            && summary.device_name.is_empty()
            && let Some((_, rhs)) = val.split_once('=')
        {
            let name = rhs.trim();
            summary.device_name = name.to_owned();
            if is_software_device_name(name) {
                summary.is_software_renderer = true;
                summary.vendor = GpuVendor::Software;
                rank = 0;
            }
        }
        if line.contains("deviceType") {
            if line.contains("PHYSICAL_DEVICE_TYPE_DISCRETE_GPU") && !summary.is_software_renderer {
                rank = 4;
            } else if line.contains("PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU")
                && !summary.is_software_renderer
            {
                rank = 3;
            } else if line.contains("PHYSICAL_DEVICE_TYPE_VIRTUAL_GPU")
                && !summary.is_software_renderer
            {
                rank = 2;
            } else if line.contains("PHYSICAL_DEVICE_TYPE_CPU") {
                summary.is_software_renderer = true;
                summary.vendor = GpuVendor::Software;
                rank = 0;
            }
        }
        if line.contains("vendorID") && !summary.is_software_renderer {
            let lower = line.to_ascii_lowercase();
            if lower.contains("0x10de") {
                summary.vendor = GpuVendor::Nvidia;
            } else if lower.contains("0x1002") {
                summary.vendor = GpuVendor::Amd;
            } else if lower.contains("0x8086") {
                summary.vendor = GpuVendor::Intel;
            }
        }
        if line.starts_with("memoryHeaps[") {
            last_heap_size = 0;
        }
        if line.starts_with("size")
            && let Some((_, rhs)) = line.split_once('=')
        {
            let tok = rhs.split_whitespace().next().unwrap_or("");
            if let Ok(sz) = tok.parse::<u64>() {
                last_heap_size = sz;
            }
        }
        if line.contains("MEMORY_HEAP_DEVICE_LOCAL_BIT") {
            if last_heap_size > summary.vram_bytes {
                summary.vram_bytes = last_heap_size;
            }
            last_heap_size = 0;
        }
        if line.contains("VK_KHR_synchronization2") {
            summary.has_sync2 = true;
        }
        if line.contains("VK_EXT_descriptor_indexing") {
            summary.has_descriptor_indexing = true;
        }
        if line.contains("VK_EXT_mesh_shader") {
            summary.has_mesh_shader = true;
        }
        if line.contains("VK_EXT_subgroup_size_control") {
            summary.has_subgroup_size_control = true;
        }
        if line.contains("VK_KHR_ray_tracing_pipeline") {
            summary.has_dxr_rt_pipeline = true;
        }
        if line.contains("VK_KHR_acceleration_structure") {
            summary.has_dxr_accel_struct = true;
        }
        if line.starts_with("minSubgroupSize")
            && let Some((_, rhs)) = line.split_once('=')
            && let Ok(v) = rhs.trim().parse::<u32>()
        {
            summary.subgroup_min_size = v;
        }
        if line.starts_with("maxSubgroupSize")
            && let Some((_, rhs)) = line.split_once('=')
            && let Ok(v) = rhs.trim().parse::<u32>()
        {
            summary.subgroup_max_size = v;
        }
    }
    (summary, rank)
}

/// Parses key GPU fields from `vulkaninfo` output, scoping per `GPU<N>:`
/// section and selecting the highest-ranked physical device
/// (`Discrete > Integrated > Virtual > Other > CPU`).
pub fn parse_vulkaninfo_text(text: &str) -> VulkanInfoSummary {
    let mut sections: Vec<Vec<&str>> = Vec::new();
    let mut current: Vec<&str> = Vec::new();
    let mut saw_header = false;

    for line in text.lines() {
        let trimmed = line.trim();
        if is_gpu_section_header(trimmed) {
            if saw_header && !current.is_empty() {
                sections.push(core::mem::take(&mut current));
            }
            saw_header = true;
            current.clear();
        } else if saw_header {
            current.push(line);
        }
    }
    if saw_header {
        if !current.is_empty() {
            sections.push(current);
        }
    } else {
        sections.push(text.lines().collect());
    }

    let mut best: Option<(VulkanInfoSummary, u8)> = None;
    for sec in &sections {
        let candidate = parse_single_gpu_section(sec);
        if candidate.0.device_name.is_empty() && saw_header {
            continue;
        }
        match &best {
            None => best = Some(candidate),
            Some((_, best_rank)) if candidate.1 > *best_rank => best = Some(candidate),
            _ => {}
        }
    }
    best.map(|(s, _)| s)
        .unwrap_or_else(|| parse_single_gpu_section(&[]).0)
}

// ============================================================================
// Pure-Rust FIPS 180-4 SHA-256 + Fail-Closed SHA256SUMS.txt Verifier
// ============================================================================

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

/// Computes the FIPS 180-4 SHA-256 digest of `data`.
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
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

    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (i, slot) in w.iter_mut().take(16).enumerate() {
            let b = i * 4;
            *slot = u32::from_be_bytes([chunk[b], chunk[b + 1], chunk[b + 2], chunk[b + 3]]);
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
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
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

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Constant-time digest comparison.
pub const fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    let mut i = 0;
    while i < 32 {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    diff == 0
}

/// Errors produced by `SHA256SUMS.txt` parsing and verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sha256SumsError {
    /// Line does not match `<64-hex>  <path>` or `<64-hex> *<path>`.
    MalformedLine,
    /// Hex digest is wrong length or contains non-hex characters.
    InvalidDigest,
    /// Entry path is empty, absolute, contains `..`, backslash, NUL, or control chars.
    InvalidPath,
    /// Manifest lists the same relative path more than once.
    DuplicatePath,
    /// Computed SHA-256 digest does not match manifest entry.
    DigestMismatch,
    /// Manifest contained zero valid entries.
    EmptyManifest,
}

/// Parsed `SHA256SUMS.txt` entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sha256Entry {
    /// Expected 32-byte SHA-256 digest.
    pub digest: [u8; 32],
    /// Validated relative POSIX file path.
    pub rel_path: String,
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Validates raw path bytes from `SHA256SUMS.txt` against traversal and injection.
pub fn is_safe_manifest_path_bytes(bytes: &[u8]) -> bool {
    if bytes.is_empty() || bytes[0] == b'/' || bytes[bytes.len() - 1] == b'/' {
        return false;
    }
    let mut comp_len = 0usize;
    let mut dot_count = 0usize;
    for &b in bytes {
        if b == 0 || b == b'\\' || b < 0x20 || b == 0x7f {
            return false;
        }
        if b == b'/' {
            if comp_len == 0 || (dot_count == comp_len && (comp_len == 1 || comp_len == 2)) {
                return false;
            }
            comp_len = 0;
            dot_count = 0;
        } else {
            if b == b'.' {
                dot_count += 1;
            }
            comp_len += 1;
        }
    }
    !(comp_len == 0 || (dot_count == comp_len && (comp_len == 1 || comp_len == 2)))
}

/// Validates a relative path from `SHA256SUMS.txt` against traversal and injection.
pub fn is_safe_manifest_path(path: &str) -> bool {
    is_safe_manifest_path_bytes(path.as_bytes())
}

/// Parses a single `SHA256SUMS.txt` line fail-closed.
pub fn parse_sha256sums_line(line: &str) -> Result<Sha256Entry, Sha256SumsError> {
    let bytes = line.as_bytes();
    if bytes.len() < 67 {
        return Err(Sha256SumsError::MalformedLine);
    }
    let mut digest = [0u8; 32];
    for (i, slot) in digest.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[i * 2]).ok_or(Sha256SumsError::InvalidDigest)?;
        let lo = hex_nibble(bytes[i * 2 + 1]).ok_or(Sha256SumsError::InvalidDigest)?;
        *slot = (hi << 4) | lo;
    }
    if bytes[64] != b' ' || (bytes[65] != b' ' && bytes[65] != b'*') {
        return Err(Sha256SumsError::MalformedLine);
    }
    let rel_path = &line[66..];
    if !is_safe_manifest_path(rel_path) {
        return Err(Sha256SumsError::InvalidPath);
    }
    Ok(Sha256Entry {
        digest,
        rel_path: rel_path.to_owned(),
    })
}

/// Parses an entire `SHA256SUMS.txt` manifest fail-closed.
pub fn parse_sha256sums(manifest: &str) -> Result<Vec<Sha256Entry>, Sha256SumsError> {
    let mut entries = Vec::new();
    let mut seen = BTreeSet::new();
    for raw in manifest.lines() {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        if line.is_empty() {
            continue;
        }
        let entry = parse_sha256sums_line(line)?;
        if !seen.insert(entry.rel_path.clone()) {
            return Err(Sha256SumsError::DuplicatePath);
        }
        entries.push(entry);
    }
    if entries.is_empty() {
        return Err(Sha256SumsError::EmptyManifest);
    }
    Ok(entries)
}

/// Verifies `data` matches `expected` using constant-time SHA-256 comparison.
pub fn verify_sha256_bytes(expected: &[u8; 32], data: &[u8]) -> Result<(), Sha256SumsError> {
    let actual = sha256_bytes(data);
    if constant_time_eq_32(expected, &actual) {
        Ok(())
    } else {
        Err(Sha256SumsError::DigestMismatch)
    }
}

// ============================================================================
// Bubblewrap Sandbox Mount Policy Verifier
// ============================================================================

/// Access mode for a sandbox bind mount.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MountMode {
    /// Strictly read-only (`--ro-bind`).
    ReadOnly,
    /// Read-write (`--bind`).
    ReadWrite,
}

/// Mount policy rejection reasons.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SandboxPolicyError {
    /// Path is empty, relative, contains NUL, or contains `..` traversal.
    InvalidPath,
    /// The game installation directory must be mounted read-only.
    GameDirWritable,
    /// Sensitive host path is forbidden inside the sandbox.
    SensitiveHostPath,
}

/// Returns `true` if `path` contains NUL, is empty/relative, or includes `..`.
pub fn is_valid_abs_path(path: &str) -> bool {
    if path.is_empty() || !path.starts_with('/') || path.contains('\0') {
        return false;
    }
    !path.split('/').any(|c| c == "..")
}

/// Returns `true` if `path` exposes sensitive host credentials, keys, or boot state.
pub fn is_sensitive_host_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.split('/').any(|c| c == ".ssh" || c == ".gnupg")
        || lower == "/"
        || lower == "/etc/shadow"
        || lower == "/etc/gshadow"
        || lower == "/etc/sudoers"
        || lower.starts_with("/etc/sudoers.d")
        || lower == "/var/lib/sbctl"
        || lower.starts_with("/var/lib/sbctl/")
        || lower == "/boot"
        || lower.starts_with("/boot/")
        || lower == "/root"
        || lower.starts_with("/root/")
        || lower == "/proc/kcore"
}

/// Validates a bubblewrap mount policy for `game_dir` and additional bind mounts.
pub fn validate_mount_policy(
    game_dir: &str,
    game_dir_mode: MountMode,
    extra_mounts: &[(&str, MountMode)],
) -> Result<(), SandboxPolicyError> {
    if !is_valid_abs_path(game_dir) {
        return Err(SandboxPolicyError::InvalidPath);
    }
    if is_sensitive_host_path(game_dir) {
        return Err(SandboxPolicyError::SensitiveHostPath);
    }
    if game_dir_mode != MountMode::ReadOnly {
        return Err(SandboxPolicyError::GameDirWritable);
    }
    for &(host_path, mode) in extra_mounts {
        if !is_valid_abs_path(host_path) {
            return Err(SandboxPolicyError::InvalidPath);
        }
        if is_sensitive_host_path(host_path) {
            return Err(SandboxPolicyError::SensitiveHostPath);
        }
        let _ = mode;
    }
    Ok(())
}

/// Zero-allocation classification helper for bounded model checking.
pub const fn check_mount_policy_flags(
    game_dir_ro: bool,
    has_traversal: bool,
    exposes_sensitive: bool,
) -> Result<(), SandboxPolicyError> {
    if has_traversal {
        return Err(SandboxPolicyError::InvalidPath);
    }
    if exposes_sensitive {
        return Err(SandboxPolicyError::SensitiveHostPath);
    }
    if !game_dir_ro {
        return Err(SandboxPolicyError::GameDirWritable);
    }
    Ok(())
}

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn good_input() -> ReadinessInput {
        ReadinessInput {
            has_x86_64_v3_avx2: true,
            vram_bytes: 12 * 1024 * 1024 * 1024,
            vendor: GpuVendor::Nvidia,
            device_name: "NVIDIA GeForce RTX".to_owned(),
            is_software_renderer: false,
            has_sync2: true,
            has_descriptor_indexing: true,
            has_mesh_shader: true,
            has_subgroup_size_control: true,
            subgroup_min_size: 32,
            subgroup_max_size: 32,
            has_dxr_rt_pipeline: true,
            has_dxr_accel_struct: true,
            has_ntsync: true,
            max_map_count: RECOMMENDED_MAX_MAP_COUNT,
            nofile_limit: RECOMMENDED_NOFILE,
        }
    }

    #[test]
    fn readiness_accepts_good_gpu_and_rejects_llvmpipe_and_gaps() {
        let ok = evaluate_readiness(&good_input());
        assert!(ok.ready);
        assert!(ok.dxr_ready);
        assert!(ok.failures.is_empty());

        let mut sw = good_input();
        sw.device_name = "llvmpipe (LLVM 21.1.8, 256 bits)".to_owned();
        let sw_rep = evaluate_readiness(&sw);
        assert!(!sw_rep.ready);
        assert!(
            sw_rep
                .failures
                .contains(&ReadinessFailure::SoftwareRenderer)
        );

        let mut low = good_input();
        low.vram_bytes = 4 * 1024 * 1024 * 1024;
        low.has_mesh_shader = false;
        low.has_ntsync = false;
        low.subgroup_min_size = 64;
        low.subgroup_max_size = 64;
        let low_rep = evaluate_readiness(&low);
        assert!(!low_rep.ready);
        assert!(
            low_rep
                .failures
                .contains(&ReadinessFailure::InsufficientVram)
        );
        assert!(
            low_rep
                .failures
                .contains(&ReadinessFailure::MissingMeshShader)
        );
        assert!(low_rep.failures.contains(&ReadinessFailure::MissingNtsync));
        assert!(
            low_rep
                .failures
                .contains(&ReadinessFailure::UnsupportedSubgroup32)
        );
    }

    #[test]
    fn parse_vulkaninfo_detects_llvmpipe_and_extensions() {
        let sample = r#"
GPU0:
    deviceName = llvmpipe (LLVM 21.1.8, 256 bits)
    deviceType = PHYSICAL_DEVICE_TYPE_CPU
    vendorID = 0x10005
    VK_KHR_synchronization2 : extension revision 1
    VK_EXT_descriptor_indexing : extension revision 2
    minSubgroupSize = 4
    maxSubgroupSize = 8
    size = 17179869184 (0x400000000)
    MEMORY_HEAP_DEVICE_LOCAL_BIT
"#;
        let s = parse_vulkaninfo_text(sample);
        assert!(s.is_software_renderer);
        assert_eq!(s.vendor, GpuVendor::Software);
        assert!(s.has_sync2);
        assert!(s.has_descriptor_indexing);
        assert!(!s.has_mesh_shader);
        assert_eq!(s.vram_bytes, 17_179_869_184);
        assert_eq!(s.subgroup_min_size, 4);
        assert_eq!(s.subgroup_max_size, 8);
    }

    #[test]
    fn parse_vulkaninfo_multi_gpu_prefers_discrete_over_igpu_and_llvmpipe() {
        let multi = r#"
GPU0:
    vendorID = 0x10de
    deviceType = PHYSICAL_DEVICE_TYPE_DISCRETE_GPU
    deviceName = NVIDIA GeForce RTX 4090
    minSubgroupSize = 32
    maxSubgroupSize = 32
    VK_KHR_synchronization2 : extension revision 1
    VK_EXT_descriptor_indexing : extension revision 2
    VK_EXT_mesh_shader : extension revision 1
    VK_EXT_subgroup_size_control : extension revision 2
    VK_KHR_ray_tracing_pipeline : extension revision 1
    VK_KHR_acceleration_structure : extension revision 13
    memoryHeaps[0]:
        size = 25757220864 (0x5ff400000) (23.99 GiB)
        flags: count = 1
            MEMORY_HEAP_DEVICE_LOCAL_BIT
    memoryHeaps[1]:
        size = 48664166400 (0xb549c4000) (45.32 GiB)
GPU1:
    vendorID = 0x1002
    deviceType = PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU
    deviceName = AMD RADV RAPHAEL_MENDOCINO
    minSubgroupSize = 32
    maxSubgroupSize = 64
    memoryHeaps[0]:
        size = 11530084352
        MEMORY_HEAP_DEVICE_LOCAL_BIT
GPU2:
    vendorID = 0x10005
    deviceType = PHYSICAL_DEVICE_TYPE_CPU
    deviceName = llvmpipe (LLVM 21.1.8, 256 bits)
    minSubgroupSize = 8
    maxSubgroupSize = 8
    memoryHeaps[0]:
        size = 64885555200
        MEMORY_HEAP_DEVICE_LOCAL_BIT
"#;
        let s = parse_vulkaninfo_text(multi);
        assert_eq!(s.device_name, "NVIDIA GeForce RTX 4090");
        assert_eq!(s.vendor, GpuVendor::Nvidia);
        assert!(!s.is_software_renderer);
        assert_eq!(s.vram_bytes, 25_757_220_864);
        assert_eq!(s.subgroup_min_size, 32);
        assert_eq!(s.subgroup_max_size, 32);
        assert!(s.has_sync2 && s.has_descriptor_indexing && s.has_mesh_shader);
        assert!(s.has_subgroup_size_control && s.has_dxr_rt_pipeline && s.has_dxr_accel_struct);

        // Order independence: CPU first, discrete GPU second must still pick discrete GPU.
        let reversed = r#"
GPU0:
    vendorID = 0x10005
    deviceType = PHYSICAL_DEVICE_TYPE_CPU
    deviceName = llvmpipe (LLVM 21.1.8, 256 bits)
GPU1:
    vendorID = 0x10de
    deviceType = PHYSICAL_DEVICE_TYPE_DISCRETE_GPU
    deviceName = NVIDIA GeForce RTX 4090
    memoryHeaps[0]:
        size = 25757220864
        MEMORY_HEAP_DEVICE_LOCAL_BIT
"#;
        let sr = parse_vulkaninfo_text(reversed);
        assert_eq!(sr.device_name, "NVIDIA GeForce RTX 4090");
        assert_eq!(sr.vendor, GpuVendor::Nvidia);
        assert!(!sr.is_software_renderer);
        assert_eq!(sr.vram_bytes, 25_757_220_864);
    }

    #[test]
    fn sha256_matches_nist_vectors_and_manifest_fails_closed() {
        let empty = sha256_bytes(b"");
        assert_eq!(
            empty,
            [
                0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f,
                0xb9, 0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b,
                0x78, 0x52, 0xb8, 0x55
            ]
        );
        let abc = sha256_bytes(b"abc");
        let abc_hex = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        let manifest = format!("{abc_hex}  bin/game.exe\n");
        let entries = parse_sha256sums(&manifest).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(verify_sha256_bytes(&entries[0].digest, b"abc"), Ok(()));
        assert_eq!(
            verify_sha256_bytes(&entries[0].digest, b"abd"),
            Err(Sha256SumsError::DigestMismatch)
        );
        assert_eq!(entries[0].digest, abc);

        // Negative cases
        assert_eq!(
            parse_sha256sums(&format!("{abc_hex}  ../evil.exe\n")),
            Err(Sha256SumsError::InvalidPath)
        );
        assert_eq!(
            parse_sha256sums(&format!("{abc_hex}  /etc/shadow\n")),
            Err(Sha256SumsError::InvalidPath)
        );
        assert_eq!(
            parse_sha256sums("zzzz  file.bin\n"),
            Err(Sha256SumsError::MalformedLine)
        );
        assert_eq!(
            parse_sha256sums(&format!("{abc_hex}  a.bin\n{abc_hex}  a.bin\n")),
            Err(Sha256SumsError::DuplicatePath)
        );
    }

    #[test]
    fn mount_policy_enforces_ro_game_dir_and_blocks_sensitive_paths() {
        assert_eq!(
            validate_mount_policy(
                "/games/title",
                MountMode::ReadOnly,
                &[("/usr", MountMode::ReadOnly)]
            ),
            Ok(())
        );
        assert_eq!(
            validate_mount_policy("/games/title", MountMode::ReadWrite, &[]),
            Err(SandboxPolicyError::GameDirWritable)
        );
        assert_eq!(
            validate_mount_policy(
                "/games/title",
                MountMode::ReadOnly,
                &[("/home/user/.ssh", MountMode::ReadOnly)]
            ),
            Err(SandboxPolicyError::SensitiveHostPath)
        );
        assert_eq!(
            validate_mount_policy(
                "/games/title",
                MountMode::ReadOnly,
                &[("/etc/shadow", MountMode::ReadOnly)]
            ),
            Err(SandboxPolicyError::SensitiveHostPath)
        );
        assert_eq!(
            validate_mount_policy(
                "/games/title",
                MountMode::ReadOnly,
                &[("/var/lib/sbctl", MountMode::ReadOnly)]
            ),
            Err(SandboxPolicyError::SensitiveHostPath)
        );
        assert_eq!(
            validate_mount_policy("/games/../etc", MountMode::ReadOnly, &[]),
            Err(SandboxPolicyError::InvalidPath)
        );
    }
}

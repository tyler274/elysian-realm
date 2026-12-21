//! Zero-C static `eyra` / `c-ward` / `rustix` build profile and ELF64 linkage
//! auditor (`DAB-615`, `M7.14`).
//!
//! Pure-safe (`#![forbid(unsafe_code)]`), zero external dependencies.

/// Supported libc / runtime profiles for Elysia userspace and initrd builds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LibcProfile {
    /// Zero-C Rust runtime via `eyra` + `c-ward` + `rustix` (`linux_raw`).
    Eyra,
    /// Zero-C C-ABI compatibility layer via `c-ward`.
    CWard,
    /// Elysia native pure-Rust `relibc` ABI target.
    ElysianRelibc,
    /// Static `musl` reference profile (contains C runtime code).
    Musl,
    /// Dynamic `glibc` reference profile (contains C runtime code).
    Glibc,
}

impl LibcProfile {
    /// Canonical identifier used in manifests and differential oracle reports.
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Eyra => "eyra",
            Self::CWard => "c-ward",
            Self::ElysianRelibc => "elysian-relibc",
            Self::Musl => "musl",
            Self::Glibc => "glibc",
        }
    }

    /// Returns `true` for profiles containing zero C libc runtime code.
    #[inline]
    pub const fn is_zero_c(self) -> bool {
        matches!(self, Self::Eyra | Self::CWard | Self::ElysianRelibc)
    }

    /// Returns `true` if the profile emits statically linked binaries without `PT_INTERP`.
    #[inline]
    pub const fn is_static(self) -> bool {
        !matches!(self, Self::Glibc)
    }

    /// Expected `PT_INTERP` path, or `None` for static executables.
    #[inline]
    pub const fn expected_interp(self) -> Option<&'static str> {
        match self {
            Self::Glibc => Some("/lib64/ld-linux-x86-64.so.2"),
            Self::Eyra | Self::CWard | Self::ElysianRelibc | Self::Musl => None,
        }
    }
}

/// Userspace component class governed by the zero-C policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ComponentClass {
    /// Core stack CLIs (`elysian-realm`, `elysian-ctr`, `elysian-guest-agent`).
    CoreCli,
    /// Stage-1 initrd binaries (`elysia-init`, recovery shell, LUKS/PCR helper).
    Initrd,
    /// Pure-Rust ZFS userspace CLI (`elysian-zfs-cli`).
    ZfsCli,
    /// Background daemons with optional dynamic compatibility.
    Daemon,
    /// Desktop applications (may use `glibc` / Wayland / Vulkan).
    Desktop,
}

impl ComponentClass {
    /// Canonical identifier.
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CoreCli => "core-cli",
            Self::Initrd => "initrd",
            Self::ZfsCli => "zfs-cli",
            Self::Daemon => "daemon",
            Self::Desktop => "desktop",
        }
    }

    /// Returns `true` if this class mandates zero-C static linkage (`eyra`/`c-ward`/`elysian-relibc`).
    #[inline]
    pub const fn requires_zero_c_static(self) -> bool {
        matches!(self, Self::CoreCli | Self::Initrd | Self::ZfsCli)
    }
}

/// Forbidden C shared-library prefixes for zero-C static artifacts.
pub const FORBIDDEN_C_DT_NEEDED: &[&str] = &[
    "libc.so",
    "libm.so",
    "libpthread.so",
    "libdl.so",
    "librt.so",
    "libgcc_s.so",
    "libstdc++.so",
    "ld-linux",
    "ld-musl",
];

/// Recommended Cargo/rustc settings for zero-C static `eyra` + `rustix` builds.
pub const ZERO_C_RUSTFLAGS: &str =
    "-C target-feature=+crt-static -C relocation-model=static -C link-arg=-Wl,--as-needed";

/// Declarative specification of one component target in the zero-C profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ComponentTarget {
    pub binary: &'static str,
    pub class: ComponentClass,
    pub profile: LibcProfile,
    pub rustix_backend: &'static str,
    pub features: &'static str,
}

/// Canonical zero-C build matrix for Elysia core CLIs, initrd, and ZFS CLI.
pub const DEFAULT_TARGETS: &[ComponentTarget] = &[
    ComponentTarget {
        binary: "elysian-realm",
        class: ComponentClass::CoreCli,
        profile: LibcProfile::Eyra,
        rustix_backend: "linux_raw",
        features: "zero-c,eyra,rustix-linux-raw",
    },
    ComponentTarget {
        binary: "elysian-ctr",
        class: ComponentClass::CoreCli,
        profile: LibcProfile::Eyra,
        rustix_backend: "linux_raw",
        features: "zero-c,eyra,rustix-linux-raw",
    },
    ComponentTarget {
        binary: "elysia-init",
        class: ComponentClass::Initrd,
        profile: LibcProfile::Eyra,
        rustix_backend: "linux_raw",
        features: "zero-c,eyra,no-libc-auxv",
    },
    ComponentTarget {
        binary: "elysian-zfs-cli",
        class: ComponentClass::ZfsCli,
        profile: LibcProfile::Eyra,
        rustix_backend: "linux_raw",
        features: "zero-c,eyra,c-ward",
    },
];

/// Errors returned while parsing ELF64 headers or checking zero-C invariants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZeroCError {
    /// Input buffer is too short or truncated.
    Truncated,
    /// Not a valid little-endian ELF64 binary.
    InvalidElf64,
    /// Program header offset/size overflows or lies outside the file.
    InvalidProgramHeaders,
    /// Dynamic section (`PT_DYNAMIC` / `DT_STRTAB`) is malformed or out of bounds.
    InvalidDynamicTable,
}

const ELF_MAGIC: [u8; 4] = [0x7F, b'E', b'L', b'F'];
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_INTERP: u32 = 3;
const PT_LOAD: u32 = 1;
const DT_NULL: u64 = 0;
const DT_NEEDED: u64 = 1;
const DT_STRTAB: u64 = 5;
const DT_STRSZ: u64 = 10;

/// Parsed ELF64 linkage summary produced by [`parse_elf64_link_info`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElfLinkInfo {
    /// Value of `PT_INTERP` if present.
    pub interp: Option<String>,
    /// Shared library sonames listed in `DT_NEEDED`.
    pub needed: Vec<String>,
}

/// Audit verdict produced by [`verify_zero_c_artifact`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditVerdict {
    pub ok: bool,
    pub reasons: Vec<String>,
}

#[inline]
fn read_u16_le(bytes: &[u8], off: usize) -> Result<u16, ZeroCError> {
    let end = off.checked_add(2).ok_or(ZeroCError::Truncated)?;
    let slice = bytes.get(off..end).ok_or(ZeroCError::Truncated)?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

#[inline]
fn read_u32_le(bytes: &[u8], off: usize) -> Result<u32, ZeroCError> {
    let end = off.checked_add(4).ok_or(ZeroCError::Truncated)?;
    let slice = bytes.get(off..end).ok_or(ZeroCError::Truncated)?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

#[inline]
fn read_u64_le(bytes: &[u8], off: usize) -> Result<u64, ZeroCError> {
    let end = off.checked_add(8).ok_or(ZeroCError::Truncated)?;
    let slice = bytes.get(off..end).ok_or(ZeroCError::Truncated)?;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

fn cstr_from_slice(slice: &[u8]) -> String {
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    String::from_utf8_lossy(&slice[..end]).into_owned()
}

/// Validates the 64-byte little-endian ELF64 header and program header table
/// bounds without heap allocation, returning `(phoff, phentsize, phnum)`.
pub fn validate_elf64_header(bytes: &[u8]) -> Result<(usize, usize, usize), ZeroCError> {
    if bytes.len() < 64 {
        return Err(ZeroCError::Truncated);
    }
    if bytes[0..4] != ELF_MAGIC || bytes[4] != ELFCLASS64 || bytes[5] != ELFDATA2LSB {
        return Err(ZeroCError::InvalidElf64);
    }

    let phoff =
        usize::try_from(read_u64_le(bytes, 32)?).map_err(|_| ZeroCError::InvalidProgramHeaders)?;
    let phentsize = usize::from(read_u16_le(bytes, 54)?);
    let phnum = usize::from(read_u16_le(bytes, 56)?);
    if phnum > 0 && phentsize < 56 {
        return Err(ZeroCError::InvalidProgramHeaders);
    }
    let ph_table_len = phentsize
        .checked_mul(phnum)
        .ok_or(ZeroCError::InvalidProgramHeaders)?;
    let ph_table_end = phoff
        .checked_add(ph_table_len)
        .ok_or(ZeroCError::InvalidProgramHeaders)?;
    if ph_table_end > bytes.len() {
        return Err(ZeroCError::InvalidProgramHeaders);
    }
    Ok((phoff, phentsize, phnum))
}

/// Parses `PT_INTERP` and `DT_NEEDED` entries from an ELF64 little-endian binary.
pub fn parse_elf64_link_info(bytes: &[u8]) -> Result<ElfLinkInfo, ZeroCError> {
    let (phoff, phentsize, phnum) = validate_elf64_header(bytes)?;

    let mut interp: Option<String> = None;
    let mut dynamic_range: Option<(usize, usize)> = None;
    let mut loads: Vec<(u64, u64, usize)> = Vec::new(); // (vaddr, filesz, offset)

    for i in 0..phnum {
        let base = phoff + i * phentsize;
        let p_type = read_u32_le(bytes, base)?;
        let p_offset = usize::try_from(read_u64_le(bytes, base + 8)?)
            .map_err(|_| ZeroCError::InvalidProgramHeaders)?;
        let p_vaddr = read_u64_le(bytes, base + 16)?;
        let p_filesz = usize::try_from(read_u64_le(bytes, base + 32)?)
            .map_err(|_| ZeroCError::InvalidProgramHeaders)?;
        let seg_end = p_offset
            .checked_add(p_filesz)
            .ok_or(ZeroCError::InvalidProgramHeaders)?;
        if seg_end > bytes.len() {
            return Err(ZeroCError::InvalidProgramHeaders);
        }

        match p_type {
            PT_INTERP => {
                interp = Some(cstr_from_slice(&bytes[p_offset..seg_end]));
            }
            PT_DYNAMIC => {
                dynamic_range = Some((p_offset, seg_end));
            }
            PT_LOAD => {
                loads.push((p_vaddr, p_filesz as u64, p_offset));
            }
            _ => {}
        }
    }

    let mut needed = Vec::new();
    if let Some((dyn_start, dyn_end)) = dynamic_range {
        if (dyn_end - dyn_start) % 16 != 0 {
            return Err(ZeroCError::InvalidDynamicTable);
        }
        let mut strtab_vaddr: Option<u64> = None;
        let mut strsz: Option<usize> = None;
        let mut needed_offsets: Vec<usize> = Vec::new();

        let mut off = dyn_start;
        while off < dyn_end {
            let tag = read_u64_le(bytes, off)?;
            let val = read_u64_le(bytes, off + 8)?;
            off += 16;
            match tag {
                DT_NULL => break,
                DT_NEEDED => {
                    needed_offsets
                        .push(usize::try_from(val).map_err(|_| ZeroCError::InvalidDynamicTable)?);
                }
                DT_STRTAB => strtab_vaddr = Some(val),
                DT_STRSZ => {
                    strsz =
                        Some(usize::try_from(val).map_err(|_| ZeroCError::InvalidDynamicTable)?);
                }
                _ => {}
            }
        }

        if !needed_offsets.is_empty() {
            let vaddr = strtab_vaddr.ok_or(ZeroCError::InvalidDynamicTable)?;
            let size = strsz.ok_or(ZeroCError::InvalidDynamicTable)?;
            let str_file_off =
                vaddr_to_offset(&loads, vaddr).ok_or(ZeroCError::InvalidDynamicTable)?;
            let str_end = str_file_off
                .checked_add(size)
                .ok_or(ZeroCError::InvalidDynamicTable)?;
            if str_end > bytes.len() {
                return Err(ZeroCError::InvalidDynamicTable);
            }
            let strtab = &bytes[str_file_off..str_end];
            for n_off in needed_offsets {
                if n_off >= strtab.len() {
                    return Err(ZeroCError::InvalidDynamicTable);
                }
                needed.push(cstr_from_slice(&strtab[n_off..]));
            }
        }
    }

    Ok(ElfLinkInfo { interp, needed })
}

fn vaddr_to_offset(loads: &[(u64, u64, usize)], vaddr: u64) -> Option<usize> {
    for &(seg_vaddr, seg_filesz, seg_off) in loads {
        let seg_end = seg_vaddr.checked_add(seg_filesz)?;
        if vaddr >= seg_vaddr && vaddr < seg_end {
            let rel = usize::try_from(vaddr - seg_vaddr).ok()?;
            return seg_off.checked_add(rel);
        }
    }
    None
}

/// Returns `true` if `soname` matches a forbidden C runtime shared library.
#[inline]
pub fn is_forbidden_c_library(soname: &str) -> bool {
    FORBIDDEN_C_DT_NEEDED
        .iter()
        .any(|prefix| soname.starts_with(prefix))
}

/// Pure policy check deciding whether linkage flags are permitted for `class`.
#[inline]
pub const fn is_zero_c_link_allowed(
    class: ComponentClass,
    has_interp: bool,
    has_forbidden_needed: bool,
) -> bool {
    if !class.requires_zero_c_static() {
        return true;
    }
    !has_interp && !has_forbidden_needed
}

/// Checks parsed ELF64 linkage information against the component class policy.
pub fn verify_zero_c_artifact(class: ComponentClass, info: &ElfLinkInfo) -> AuditVerdict {
    let has_interp = info.interp.is_some();
    let has_forbidden = info.needed.iter().any(|lib| is_forbidden_c_library(lib));
    if is_zero_c_link_allowed(class, has_interp, has_forbidden) {
        return AuditVerdict {
            ok: true,
            reasons: Vec::new(),
        };
    }

    let mut reasons = Vec::new();
    if let Some(interp) = &info.interp {
        reasons.push(format!("forbidden PT_INTERP present: {interp}"));
    }
    for lib in &info.needed {
        if is_forbidden_c_library(lib) {
            reasons.push(format!("forbidden C DT_NEEDED library: {lib}"));
        }
    }
    AuditVerdict { ok: false, reasons }
}

/// Renders the canonical zero-C static build matrix as JSON.
pub fn default_profile_json() -> String {
    let mut out =
        String::from("{\n  \"schema\": \"elysia-zero-c-profile/v1\",\n  \"rustflags\": \"");
    out.push_str(ZERO_C_RUSTFLAGS);
    out.push_str("\",\n  \"targets\": [\n");
    for (idx, t) in DEFAULT_TARGETS.iter().enumerate() {
        if idx > 0 {
            out.push_str(",\n");
        }
        out.push_str(&format!(
            "    {{\"binary\": \"{}\", \"class\": \"{}\", \"profile\": \"{}\", \"rustix_backend\": \"{}\", \"features\": \"{}\"}}",
            t.binary,
            t.class.as_str(),
            t.profile.as_str(),
            t.rustix_backend,
            t.features
        ));
    }
    out.push_str("\n  ]\n}\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_minimal_elf64(interp: Option<&[u8]>, needed: &[&[u8]]) -> Vec<u8> {
        let mut ph_count: u16 = 0;
        if interp.is_some() {
            ph_count += 1;
        }
        let mut strtab = vec![0u8];
        let mut needed_offs = Vec::new();
        for lib in needed {
            needed_offs.push(strtab.len() as u64);
            strtab.extend_from_slice(lib);
            strtab.push(0);
        }
        let has_dyn = !needed.is_empty();
        if has_dyn {
            ph_count += 2; // PT_LOAD + PT_DYNAMIC
        }

        let phoff = 64usize;
        let header_end = phoff + (ph_count as usize) * 56;
        let mut buf = vec![0u8; header_end];
        buf[0..4].copy_from_slice(&ELF_MAGIC);
        buf[4] = ELFCLASS64;
        buf[5] = ELFDATA2LSB;
        buf[32..40].copy_from_slice(&(phoff as u64).to_le_bytes());
        buf[54..56].copy_from_slice(&56u16.to_le_bytes());
        buf[56..58].copy_from_slice(&ph_count.to_le_bytes());

        let mut ph_idx = 0usize;
        if let Some(interp_bytes) = interp {
            let off = buf.len();
            buf.extend_from_slice(interp_bytes);
            buf.push(0);
            let p = phoff + ph_idx * 56;
            buf[p..p + 4].copy_from_slice(&PT_INTERP.to_le_bytes());
            buf[p + 8..p + 16].copy_from_slice(&(off as u64).to_le_bytes());
            buf[p + 32..p + 40].copy_from_slice(&((interp_bytes.len() + 1) as u64).to_le_bytes());
            ph_idx += 1;
        }

        if has_dyn {
            let str_off = buf.len();
            let str_vaddr = 0x4000u64 + str_off as u64;
            buf.extend_from_slice(&strtab);

            let dyn_off = buf.len();
            for n_off in needed_offs {
                buf.extend_from_slice(&DT_NEEDED.to_le_bytes());
                buf.extend_from_slice(&n_off.to_le_bytes());
            }
            buf.extend_from_slice(&DT_STRTAB.to_le_bytes());
            buf.extend_from_slice(&str_vaddr.to_le_bytes());
            buf.extend_from_slice(&DT_STRSZ.to_le_bytes());
            buf.extend_from_slice(&(strtab.len() as u64).to_le_bytes());
            buf.extend_from_slice(&DT_NULL.to_le_bytes());
            buf.extend_from_slice(&0u64.to_le_bytes());
            let dyn_sz = buf.len() - dyn_off;

            // PT_LOAD covering strtab
            let p_load = phoff + ph_idx * 56;
            buf[p_load..p_load + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
            buf[p_load + 8..p_load + 16].copy_from_slice(&(str_off as u64).to_le_bytes());
            buf[p_load + 16..p_load + 24].copy_from_slice(&str_vaddr.to_le_bytes());
            buf[p_load + 32..p_load + 40].copy_from_slice(&(strtab.len() as u64).to_le_bytes());
            ph_idx += 1;

            // PT_DYNAMIC
            let p_dyn = phoff + ph_idx * 56;
            buf[p_dyn..p_dyn + 4].copy_from_slice(&PT_DYNAMIC.to_le_bytes());
            buf[p_dyn + 8..p_dyn + 16].copy_from_slice(&(dyn_off as u64).to_le_bytes());
            buf[p_dyn + 32..p_dyn + 40].copy_from_slice(&(dyn_sz as u64).to_le_bytes());
        }

        buf
    }

    #[test]
    fn profile_and_component_policy() {
        assert!(LibcProfile::Eyra.is_zero_c());
        assert!(LibcProfile::CWard.is_zero_c());
        assert!(LibcProfile::ElysianRelibc.is_zero_c());
        assert!(!LibcProfile::Musl.is_zero_c());
        assert!(!LibcProfile::Glibc.is_zero_c());
        assert!(LibcProfile::Eyra.is_static());
        assert!(!LibcProfile::Glibc.is_static());
        assert_eq!(LibcProfile::Eyra.expected_interp(), None);
        assert!(LibcProfile::Glibc.expected_interp().is_some());

        assert!(ComponentClass::CoreCli.requires_zero_c_static());
        assert!(ComponentClass::Initrd.requires_zero_c_static());
        assert!(ComponentClass::ZfsCli.requires_zero_c_static());
        assert!(!ComponentClass::Desktop.requires_zero_c_static());
    }

    #[test]
    fn static_zero_c_elf_passes_audit() {
        let elf = build_minimal_elf64(None, &[]);
        let info = parse_elf64_link_info(&elf).expect("valid static elf64");
        assert_eq!(info.interp, None);
        assert!(info.needed.is_empty());
        let verdict = verify_zero_c_artifact(ComponentClass::Initrd, &info);
        assert!(verdict.ok, "unexpected failure: {:?}", verdict.reasons);
    }

    #[test]
    fn dynamic_glibc_elf_rejected_for_core_cli_and_allowed_for_desktop() {
        let elf = build_minimal_elf64(
            Some(b"/lib64/ld-linux-x86-64.so.2"),
            &[b"libc.so.6", b"libm.so.6"],
        );
        let info = parse_elf64_link_info(&elf).expect("valid dynamic elf64");
        assert_eq!(info.interp.as_deref(), Some("/lib64/ld-linux-x86-64.so.2"));
        assert_eq!(info.needed, vec!["libc.so.6", "libm.so.6"]);

        let v_cli = verify_zero_c_artifact(ComponentClass::CoreCli, &info);
        assert!(!v_cli.ok);
        assert_eq!(v_cli.reasons.len(), 3);

        let v_desk = verify_zero_c_artifact(ComponentClass::Desktop, &info);
        assert!(v_desk.ok);
    }

    #[test]
    fn malformed_and_truncated_elf_fail_closed() {
        assert_eq!(
            parse_elf64_link_info(&[0u8; 16]),
            Err(ZeroCError::Truncated)
        );
        assert_eq!(
            parse_elf64_link_info(&[0u8; 64]),
            Err(ZeroCError::InvalidElf64)
        );
        let mut bad_ph = build_minimal_elf64(None, &[]);
        bad_ph[56..58].copy_from_slice(&4u16.to_le_bytes());
        assert_eq!(
            parse_elf64_link_info(&bad_ph),
            Err(ZeroCError::InvalidProgramHeaders)
        );
    }

    #[test]
    fn default_profile_json_contains_all_targets() {
        let json = default_profile_json();
        assert!(json.contains("elysia-zero-c-profile/v1"));
        assert!(json.contains("elysian-realm"));
        assert!(json.contains("elysia-init"));
        assert!(json.contains("elysian-zfs-cli"));
        assert!(json.contains("linux_raw"));
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::solver(cadical)]
    fn zero_c_profile_static_invariants() {
        let kind: u8 = kani::any();
        let profile = match kind % 5 {
            0 => LibcProfile::Eyra,
            1 => LibcProfile::CWard,
            2 => LibcProfile::ElysianRelibc,
            3 => LibcProfile::Musl,
            _ => LibcProfile::Glibc,
        };
        if profile.is_zero_c() {
            assert!(profile.is_static());
            assert!(profile.expected_interp().is_none());
        }
    }

    #[kani::proof]
    #[kani::solver(cadical)]
    fn parse_elf64_header_bounds_checked() {
        let buf: [u8; 64] = kani::any();
        if let Ok((phoff, phentsize, phnum)) = validate_elf64_header(&buf) {
            assert!(buf[0..4] == ELF_MAGIC);
            assert!(phnum == 0 || phentsize >= 56);
            assert!(phoff + phentsize * phnum <= buf.len());
        }
    }

    #[kani::proof]
    #[kani::solver(cadical)]
    fn verify_rejects_interp_or_c_dep_for_core_classes() {
        let class_idx: u8 = kani::any();
        let has_interp: bool = kani::any();
        let has_forbidden: bool = kani::any();
        let class = match class_idx % 5 {
            0 => ComponentClass::CoreCli,
            1 => ComponentClass::Initrd,
            2 => ComponentClass::ZfsCli,
            3 => ComponentClass::Daemon,
            _ => ComponentClass::Desktop,
        };
        let allowed = is_zero_c_link_allowed(class, has_interp, has_forbidden);
        if class.requires_zero_c_static() && (has_interp || has_forbidden) {
            assert!(!allowed);
        } else {
            assert!(allowed);
        }
    }
}

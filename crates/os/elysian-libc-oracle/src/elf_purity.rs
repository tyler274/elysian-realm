//! Zero-C ELF `DT_NEEDED` and `PT_INTERP` static-purity verifier for core
//! CLIs, initrd binaries, and ZFS tooling.

use alloc::string::String;
use alloc::vec::Vec;

use crate::LibcOracleError;

/// Maximum allowed identifier length for a binary name.
pub const MAX_BINARY_NAME_LEN: usize = 96;

/// Known C runtime and dynamic-loader shared object names rejected under zero-C purity.
pub const FORBIDDEN_C_DT_NEEDED: [&str; 11] = [
    "libc.so.6",
    "libm.so.6",
    "libpthread.so.0",
    "libdl.so.2",
    "librt.so.1",
    "libgcc_s.so.1",
    "libstdc++.so.6",
    "ld-linux-x86-64.so.2",
    "ld-linux-aarch64.so.1",
    "ld-musl-x86_64.so.1",
    "ld-musl-aarch64.so.1",
];

/// Classification of a binary checked by the static zero-C purity verifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BinaryClass {
    /// Core userspace CLI binary.
    CoreCli,
    /// Early boot initrd executable.
    Initrd,
    /// ZFS storage management executable.
    ZfsBinary,
}

/// Extracted ELF header/dynamic metadata for zero-C static purity checking.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ElfPurityRecord {
    /// Binary basename (strictly validated).
    pub name: String,
    /// Workload classification.
    pub class: BinaryClass,
    /// Whether the ELF contains a `PT_INTERP` program header.
    pub has_pt_interp: bool,
    /// Optional `PT_INTERP` string value.
    pub interp_path: Option<String>,
    /// All `DT_NEEDED` entries recorded in `.dynamic`.
    pub dt_needed: Vec<String>,
    /// Whether any undefined C runtime symbols remain unresolved.
    pub has_undefined_c_symbols: bool,
}

/// Summary of a batch zero-C purity audit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PuritySummary {
    /// Total binaries examined.
    pub total: usize,
    /// Binaries verified strictly static zero-C.
    pub pure_static_zero_c: usize,
    /// Binaries failing purity checks.
    pub rejected: usize,
    /// `true` iff `rejected == 0 && total > 0`.
    pub all_pass: bool,
}

/// Validates a binary identifier (rejects empty, `..`, `.zfs`, slashes, and control chars).
pub fn is_valid_binary_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_BINARY_NAME_LEN {
        return false;
    }
    if bytes.eq_ignore_ascii_case(b".zfs") || name == "." || name == ".." || name.contains("..") {
        return false;
    }
    if bytes[0] == b'-' {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
}

/// Returns `true` iff `entry` matches a known C runtime library or dynamic linker.
#[must_use]
pub fn is_forbidden_c_needed(entry: &str) -> bool {
    let lower_bytes = entry.as_bytes();
    FORBIDDEN_C_DT_NEEDED.iter().any(|&needle| {
        let nb = needle.as_bytes();
        lower_bytes
            .windows(nb.len())
            .any(|w| w.eq_ignore_ascii_case(nb))
    })
}

/// Verifies strict static zero-C purity for a single binary record.
pub fn verify_zero_c_purity(record: &ElfPurityRecord) -> Result<(), LibcOracleError> {
    if !is_valid_binary_name(&record.name) {
        return Err(LibcOracleError::InvalidIdentifier);
    }
    if record.has_pt_interp {
        return Err(LibcOracleError::ZeroCPurityViolation);
    }
    if let Some(interp) = &record.interp_path
        && !interp.is_empty()
    {
        return Err(LibcOracleError::ZeroCPurityViolation);
    }
    if !record.dt_needed.is_empty() || record.has_undefined_c_symbols {
        return Err(LibcOracleError::ZeroCPurityViolation);
    }
    for entry in &record.dt_needed {
        if is_forbidden_c_needed(entry) {
            return Err(LibcOracleError::ZeroCPurityViolation);
        }
    }
    Ok(())
}

/// Verifies a slice of ELF records and returns an aggregate [`PuritySummary`].
#[must_use]
pub fn verify_elf_purity_suite(records: &[ElfPurityRecord]) -> PuritySummary {
    let mut pure = 0usize;
    let mut rejected = 0usize;
    for rec in records {
        if verify_zero_c_purity(rec).is_ok() {
            pure += 1;
        } else {
            rejected += 1;
        }
    }
    PuritySummary {
        total: records.len(),
        pure_static_zero_c: pure,
        rejected,
        all_pass: !records.is_empty() && rejected == 0,
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;

    fn clean_rec(name: &str, class: BinaryClass) -> ElfPurityRecord {
        ElfPurityRecord {
            name: String::from(name),
            class,
            has_pt_interp: false,
            interp_path: None,
            dt_needed: Vec::new(),
            has_undefined_c_symbols: false,
        }
    }

    #[test]
    fn accepts_pure_static_zero_c_and_rejects_c_runtime() {
        let suite = vec![
            clean_rec("elysian-init", BinaryClass::Initrd),
            clean_rec("zpool-verify", BinaryClass::ZfsBinary),
            clean_rec("core-cli", BinaryClass::CoreCli),
        ];
        let summary = verify_elf_purity_suite(&suite);
        assert!(summary.all_pass);
        assert_eq!(summary.pure_static_zero_c, 3);

        let mut with_interp = clean_rec("dyn-cli", BinaryClass::CoreCli);
        with_interp.has_pt_interp = true;
        assert_eq!(
            verify_zero_c_purity(&with_interp),
            Err(LibcOracleError::ZeroCPurityViolation)
        );

        let mut with_libc = clean_rec("libc-cli", BinaryClass::CoreCli);
        with_libc.dt_needed.push(String::from("LIBC.SO.6"));
        assert!(is_forbidden_c_needed("LIBC.SO.6"));
        assert_eq!(
            verify_zero_c_purity(&with_libc),
            Err(LibcOracleError::ZeroCPurityViolation)
        );

        let mut bad_name = clean_rec("../evil", BinaryClass::CoreCli);
        assert_eq!(
            verify_zero_c_purity(&bad_name),
            Err(LibcOracleError::InvalidIdentifier)
        );
        bad_name.name = String::from(".ZFS");
        assert_eq!(
            verify_zero_c_purity(&bad_name),
            Err(LibcOracleError::InvalidIdentifier)
        );
    }
}

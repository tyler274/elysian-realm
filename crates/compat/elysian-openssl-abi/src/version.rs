//! OpenSSL 3.x GNU symbol-version graph (`OPENSSL_3.{0,2,3,4,5}.0`) and linker
//! version-script generator/validator for `libssl.so.3` and `libcrypto.so.3`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

/// Target shared object SONAME tracked by this ABI contract.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TargetSoname {
    /// `libssl.so.3`.
    LibSsl3,
    /// `libcrypto.so.3`.
    LibCrypto3,
    /// `libpam.so.0`.
    LibPam0,
}

impl TargetSoname {
    /// Returns the ELF SONAME string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LibSsl3 => "libssl.so.3",
            Self::LibCrypto3 => "libcrypto.so.3",
            Self::LibPam0 => "libpam.so.0",
        }
    }
}

/// OpenSSL 3.x GNU symbol-version nodes observed in the live L0/L1 census.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OpensslVersion {
    /// `OPENSSL_3.0.0`.
    V3_0_0,
    /// `OPENSSL_3.2.0`.
    V3_2_0,
    /// `OPENSSL_3.3.0`.
    V3_3_0,
    /// `OPENSSL_3.4.0`.
    V3_4_0,
    /// `OPENSSL_3.5.0`.
    V3_5_0,
}

impl OpensslVersion {
    /// Ordered list of all tracked `OPENSSL_3.*` version nodes.
    pub const ALL: [Self; 5] = [
        Self::V3_0_0,
        Self::V3_2_0,
        Self::V3_3_0,
        Self::V3_4_0,
        Self::V3_5_0,
    ];

    /// Returns the canonical GNU version-node label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::V3_0_0 => "OPENSSL_3.0.0",
            Self::V3_2_0 => "OPENSSL_3.2.0",
            Self::V3_3_0 => "OPENSSL_3.3.0",
            Self::V3_4_0 => "OPENSSL_3.4.0",
            Self::V3_5_0 => "OPENSSL_3.5.0",
        }
    }

    /// Parses an `OPENSSL_3.*` version-node label.
    #[must_use]
    pub fn parse(label: &str) -> Option<Self> {
        match label {
            "OPENSSL_3.0.0" => Some(Self::V3_0_0),
            "OPENSSL_3.2.0" => Some(Self::V3_2_0),
            "OPENSSL_3.3.0" => Some(Self::V3_3_0),
            "OPENSSL_3.4.0" => Some(Self::V3_4_0),
            "OPENSSL_3.5.0" => Some(Self::V3_5_0),
            _ => None,
        }
    }

    /// Returns the immediate parent node in the linear `OPENSSL_3.*` chain.
    #[must_use]
    pub const fn parent(self) -> Option<Self> {
        match self {
            Self::V3_0_0 => None,
            Self::V3_2_0 => Some(Self::V3_0_0),
            Self::V3_3_0 => Some(Self::V3_2_0),
            Self::V3_4_0 => Some(Self::V3_3_0),
            Self::V3_5_0 => Some(Self::V3_4_0),
        }
    }

    /// Returns `true` when `self` satisfies a consumer requiring `required`.
    #[must_use]
    pub const fn is_compatible_with(self, required: Self) -> bool {
        (self as u8) >= (required as u8)
    }
}

/// Summary node recording live-census symbol demand for one `(soname, version)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VersionNode {
    /// OpenSSL 3.x symbol-version node.
    pub version: OpensslVersion,
    /// Owning ELF SONAME.
    pub soname: TargetSoname,
    /// Count of unique demanded symbols recorded in the live census.
    pub symbol_count: usize,
}

/// Live-census `libssl.so.3` version distribution (`122 + 1 + 1 + 1 = 125`).
pub const LIBSSL_VERSION_GRAPH: [VersionNode; 4] = [
    VersionNode {
        version: OpensslVersion::V3_0_0,
        soname: TargetSoname::LibSsl3,
        symbol_count: 122,
    },
    VersionNode {
        version: OpensslVersion::V3_2_0,
        soname: TargetSoname::LibSsl3,
        symbol_count: 1,
    },
    VersionNode {
        version: OpensslVersion::V3_3_0,
        soname: TargetSoname::LibSsl3,
        symbol_count: 1,
    },
    VersionNode {
        version: OpensslVersion::V3_5_0,
        soname: TargetSoname::LibSsl3,
        symbol_count: 1,
    },
];

/// Live-census `libcrypto.so.3` version distribution (`405 + 1 + 1 = 407`).
pub const LIBCRYPTO_VERSION_GRAPH: [VersionNode; 3] = [
    VersionNode {
        version: OpensslVersion::V3_0_0,
        soname: TargetSoname::LibCrypto3,
        symbol_count: 405,
    },
    VersionNode {
        version: OpensslVersion::V3_3_0,
        soname: TargetSoname::LibCrypto3,
        symbol_count: 1,
    },
    VersionNode {
        version: OpensslVersion::V3_4_0,
        soname: TargetSoname::LibCrypto3,
        symbol_count: 1,
    },
];

/// Versioned symbol descriptor used for linker version-script generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VersionedSymbol<'a> {
    /// Exported C symbol identifier.
    pub name: &'a str,
    /// GNU symbol version node.
    pub version: OpensslVersion,
    /// Target ELF SONAME.
    pub soname: TargetSoname,
}

/// Errors produced when generating or validating GNU linker version scripts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VersionScriptError {
    /// Symbol descriptor belongs to a different SONAME than requested.
    SonameMismatch,
    /// Symbol name is empty or contains non-identifier characters.
    InvalidSymbolName,
    /// Duplicate symbol entry encountered.
    DuplicateSymbol,
    /// Input script has mismatched braces or missing `local: *;`.
    MalformedScript,
    /// Required `OPENSSL_3.*` version node is absent from the script.
    MissingRequiredVersion,
}

/// Returns `true` if `name` is a valid C ELF symbol identifier.
#[must_use]
pub fn is_valid_c_symbol(name: &str) -> bool {
    let bytes = name.as_bytes();
    let Some(&first) = bytes.first() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

/// Generates a GNU linker version script for `soname` covering `symbols`.
///
/// Always emits the full inheritance chain up to the highest referenced
/// `OPENSSL_3.*` node and terminates the base node with `local: *;`.
pub fn generate_version_script(
    soname: TargetSoname,
    symbols: &[VersionedSymbol<'_>],
) -> Result<String, VersionScriptError> {
    if soname == TargetSoname::LibPam0 {
        return Err(VersionScriptError::SonameMismatch);
    }

    let mut seen = BTreeSet::new();
    let mut grouped: BTreeMap<OpensslVersion, Vec<&str>> = BTreeMap::new();
    let mut max_ver = OpensslVersion::V3_0_0;

    for sym in symbols {
        if sym.soname != soname {
            return Err(VersionScriptError::SonameMismatch);
        }
        if !is_valid_c_symbol(sym.name) {
            return Err(VersionScriptError::InvalidSymbolName);
        }
        if !seen.insert(sym.name) {
            return Err(VersionScriptError::DuplicateSymbol);
        }
        grouped.entry(sym.version).or_default().push(sym.name);
        if sym.version > max_ver {
            max_ver = sym.version;
        }
    }

    let mut out = String::new();
    for ver in OpensslVersion::ALL {
        if ver > max_ver {
            break;
        }
        let _ = writeln!(out, "{} {{", ver.as_str());
        if let Some(names) = grouped.get_mut(&ver) {
            names.sort_unstable();
            out.push_str("    global:\n");
            for name in names.iter() {
                let _ = writeln!(out, "        {name};");
            }
        }
        if ver == OpensslVersion::V3_0_0 {
            out.push_str("    local:\n        *;\n};\n");
        } else if let Some(parent) = ver.parent() {
            let _ = writeln!(out, "}} {};", parent.as_str());
        }
    }
    Ok(out)
}

/// Validates a GNU linker version script and returns the sorted list of
/// exported symbols. Fails closed if `required_version` is missing or if the
/// script lacks `local: *;`.
pub fn validate_version_script(
    script: &str,
    required_version: OpensslVersion,
) -> Result<Vec<String>, VersionScriptError> {
    let mut depth: usize = 0;
    let mut saw_local_star = false;
    let mut saw_required = false;
    let mut in_global = false;
    let mut in_local = false;
    let mut symbols = BTreeSet::new();

    for raw_line in script.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(header) = line.strip_suffix('{') {
            if depth != 0 {
                return Err(VersionScriptError::MalformedScript);
            }
            let node = header.trim();
            if let Some(ver) = OpensslVersion::parse(node)
                && ver.is_compatible_with(required_version)
            {
                saw_required = true;
            }
            depth = 1;
            in_global = false;
            in_local = false;
            continue;
        }
        if line.starts_with('}') {
            if depth != 1 || !line.ends_with(';') {
                return Err(VersionScriptError::MalformedScript);
            }
            depth = 0;
            in_global = false;
            in_local = false;
            continue;
        }
        if depth != 1 {
            return Err(VersionScriptError::MalformedScript);
        }
        if line == "global:" {
            in_global = true;
            in_local = false;
            continue;
        }
        if line == "local:" {
            in_local = true;
            in_global = false;
            continue;
        }
        let Some(token) = line.strip_suffix(';') else {
            return Err(VersionScriptError::MalformedScript);
        };
        let token = token.trim();
        if in_local && token == "*" {
            saw_local_star = true;
        } else if in_global {
            if !is_valid_c_symbol(token) {
                return Err(VersionScriptError::InvalidSymbolName);
            }
            if !symbols.insert(token.to_owned()) {
                return Err(VersionScriptError::DuplicateSymbol);
            }
        } else {
            return Err(VersionScriptError::MalformedScript);
        }
    }

    if depth != 0 || !saw_local_star {
        return Err(VersionScriptError::MalformedScript);
    }
    if !saw_required {
        return Err(VersionScriptError::MissingRequiredVersion);
    }
    Ok(symbols.into_iter().collect())
}

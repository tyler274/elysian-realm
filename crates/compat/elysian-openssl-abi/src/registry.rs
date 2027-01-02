//! Live 534-symbol census family coverage registry and fail-closed
//! deprecation policy for OpenSSL 3.x legacy symbols (`M67.3`, `DAB-3672`).

use crate::version::TargetSoname;

/// Target adopt-and-extend Rust backend route for a symbol family.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackendRoute {
    /// ISRG/Prossimo `rustls/rustls-openssl-compat` (`rustls-libssl`).
    RustlsOpensslCompat,
    /// `zebra-rs/rustyssl` (`libssl.so.3` + `libcrypto.so.3`).
    RustySsl,
    /// RustCrypto crates behind a thin C-ABI adapter.
    RustCrypto,
    /// Separate non-OpenSSL drop-in hook (e.g., `libpam.so.0`).
    HookSeparate,
    /// Deprecated legacy symbol rejected under fail-closed policy.
    DeprecatedRejected,
}

/// Policy controlling how deprecated legacy symbols are handled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeprecationPolicy {
    /// Refuse deprecated symbols with [`RegistryError::DeprecatedSymbol`].
    FailClosedReject,
    /// Return [`BackendRoute::DeprecatedRejected`] for audit reporting only.
    WarnAuditOnly,
}

/// Error returned by [`resolve_symbol_route`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegistryError {
    /// Symbol name is empty.
    EmptySymbol,
    /// Symbol belongs to a deprecated legacy OpenSSL surface.
    DeprecatedSymbol,
    /// Symbol prefix is not covered by the live-census registry.
    UnknownFamily,
}

/// Live-census coverage metadata for a single OpenSSL symbol family prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FamilyCoverage {
    /// Symbol prefix (for example `"SSL_"`, `"EVP_"`).
    pub prefix: &'static str,
    /// Unique symbol count observed in the live L0/L1 census.
    pub census_count: usize,
    /// Owning shared-object SONAME.
    pub soname: TargetSoname,
    /// Primary adopt-and-extend backend route.
    pub primary_backend: BackendRoute,
    /// Secondary/fallback backend route.
    pub fallback_backend: BackendRoute,
}

/// Live-census family table covering the 13 requested OpenSSL families from
/// `m67-openssl-symbol-census.json` (Cyrene L0: 79 binaries, Elysian L1: 29
/// binaries, union: 534 unique symbols).
pub const LIVE_CENSUS_FAMILIES: [FamilyCoverage; 13] = [
    FamilyCoverage {
        prefix: "SSL_",
        census_count: 121,
        soname: TargetSoname::LibSsl3,
        primary_backend: BackendRoute::RustlsOpensslCompat,
        fallback_backend: BackendRoute::RustySsl,
    },
    FamilyCoverage {
        prefix: "TLS_",
        census_count: 3,
        soname: TargetSoname::LibSsl3,
        primary_backend: BackendRoute::RustlsOpensslCompat,
        fallback_backend: BackendRoute::RustySsl,
    },
    FamilyCoverage {
        prefix: "EVP_",
        census_count: 84,
        soname: TargetSoname::LibCrypto3,
        primary_backend: BackendRoute::RustySsl,
        fallback_backend: BackendRoute::RustCrypto,
    },
    FamilyCoverage {
        prefix: "X509_",
        census_count: 63,
        soname: TargetSoname::LibCrypto3,
        primary_backend: BackendRoute::RustySsl,
        fallback_backend: BackendRoute::RustCrypto,
    },
    FamilyCoverage {
        prefix: "BIO_",
        census_count: 29,
        soname: TargetSoname::LibCrypto3,
        primary_backend: BackendRoute::RustySsl,
        fallback_backend: BackendRoute::RustCrypto,
    },
    FamilyCoverage {
        prefix: "EC_",
        census_count: 27,
        soname: TargetSoname::LibCrypto3,
        primary_backend: BackendRoute::RustySsl,
        fallback_backend: BackendRoute::RustCrypto,
    },
    FamilyCoverage {
        prefix: "BN_",
        census_count: 20,
        soname: TargetSoname::LibCrypto3,
        primary_backend: BackendRoute::RustySsl,
        fallback_backend: BackendRoute::RustCrypto,
    },
    FamilyCoverage {
        prefix: "UI_",
        census_count: 15,
        soname: TargetSoname::LibCrypto3,
        primary_backend: BackendRoute::RustySsl,
        fallback_backend: BackendRoute::RustCrypto,
    },
    FamilyCoverage {
        prefix: "OSSL_",
        census_count: 14,
        soname: TargetSoname::LibCrypto3,
        primary_backend: BackendRoute::RustySsl,
        fallback_backend: BackendRoute::RustCrypto,
    },
    FamilyCoverage {
        prefix: "ERR_",
        census_count: 12,
        soname: TargetSoname::LibCrypto3,
        primary_backend: BackendRoute::RustySsl,
        fallback_backend: BackendRoute::RustCrypto,
    },
    FamilyCoverage {
        prefix: "OCSP_",
        census_count: 12,
        soname: TargetSoname::LibCrypto3,
        primary_backend: BackendRoute::RustySsl,
        fallback_backend: BackendRoute::RustCrypto,
    },
    FamilyCoverage {
        prefix: "PEM_",
        census_count: 10,
        soname: TargetSoname::LibCrypto3,
        primary_backend: BackendRoute::RustySsl,
        fallback_backend: BackendRoute::RustCrypto,
    },
    FamilyCoverage {
        prefix: "RSA_",
        census_count: 10,
        soname: TargetSoname::LibCrypto3,
        primary_backend: BackendRoute::RustySsl,
        fallback_backend: BackendRoute::RustCrypto,
    },
];

/// Exact 14 deprecated legacy OpenSSL symbols observed in the live L0/L1 census
/// (`ENGINE_*` x11, `MD5_*` x3, all tagged `OPENSSL_3.0.0`).
pub const DEPRECATED_LEGACY_SYMBOLS: [&str; 14] = [
    "ENGINE_by_id",
    "ENGINE_ctrl",
    "ENGINE_ctrl_cmd",
    "ENGINE_finish",
    "ENGINE_free",
    "ENGINE_get_first",
    "ENGINE_get_id",
    "ENGINE_get_next",
    "ENGINE_init",
    "ENGINE_load_private_key",
    "ENGINE_set_default",
    "MD5_Final",
    "MD5_Init",
    "MD5_Update",
];

const DEPRECATED_PREFIXES: [&str; 6] = ["ENGINE_", "MD5_", "DES_", "RC4_", "SSLv2", "SSLv3"];

/// Returns `true` when `symbol` matches the exact 14-entry legacy list or any
/// deprecated OpenSSL prefix (`ENGINE_`, `MD5_`, `DES_`, `RC4_`, `SSLv2`, `SSLv3`).
#[must_use]
pub fn is_deprecated_legacy(symbol: &str) -> bool {
    if DEPRECATED_LEGACY_SYMBOLS.contains(&symbol) {
        return true;
    }
    DEPRECATED_PREFIXES.iter().any(|p| symbol.starts_with(p))
}

/// Looks up the live-census [`FamilyCoverage`] entry for `symbol`.
#[must_use]
pub fn lookup_family(symbol: &str) -> Option<&'static FamilyCoverage> {
    LIVE_CENSUS_FAMILIES
        .iter()
        .find(|fam| symbol.starts_with(fam.prefix))
}

/// Resolves the adopt-and-extend backend route for `symbol` under `policy`.
///
/// Deprecated legacy symbols always fail closed under
/// [`DeprecationPolicy::FailClosedReject`].
pub fn resolve_symbol_route(
    symbol: &str,
    policy: DeprecationPolicy,
) -> Result<BackendRoute, RegistryError> {
    if symbol.is_empty() {
        return Err(RegistryError::EmptySymbol);
    }
    if is_deprecated_legacy(symbol) {
        return match policy {
            DeprecationPolicy::FailClosedReject => Err(RegistryError::DeprecatedSymbol),
            DeprecationPolicy::WarnAuditOnly => Ok(BackendRoute::DeprecatedRejected),
        };
    }
    if symbol.starts_with("pam_") {
        return Ok(BackendRoute::HookSeparate);
    }
    let Some(family) = lookup_family(symbol) else {
        return Err(RegistryError::UnknownFamily);
    };
    Ok(family.primary_backend)
}

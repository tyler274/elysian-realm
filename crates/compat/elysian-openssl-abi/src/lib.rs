//! Clean-room OpenSSL 3.x ABI version graph, live 534-symbol census registry,
//! and pure-Rust `ERR_`, `BIO`, and `SSL_CTX`/`SSL` config state machines
//! (`DAB-3672`, Milestone `M67.3`).
//!
//! This crate intentionally contains no cryptographic primitives and no custom
//! TLS wire protocol. Cryptographic and TLS execution is delegated to audited
//! upstream Rust backends (`rustls/rustls-openssl-compat`, `zebra-rs/rustyssl`,
//! and RustCrypto).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod bio;
pub mod err;
pub mod registry;
pub mod tls;
pub mod version;

#[cfg(kani)]
mod kani_proofs;

/// Total unique dynamic symbols observed in the live Cyrene L0 (79 binaries)
/// and Elysian L1 (29 binaries) census (`m67-openssl-symbol-census.json`).
pub const CENSUS_UNIQUE_SYMBOLS: usize = 534;
/// Unique `libssl.so.3` symbols observed in the live census.
pub const CENSUS_LIBSSL_SYMBOLS: usize = 125;
/// Unique `libcrypto.so.3` symbols observed in the live census.
pub const CENSUS_LIBCRYPTO_SYMBOLS: usize = 407;
/// Unique `libpam.so.0` symbols observed in the live census.
pub const CENSUS_LIBPAM_SYMBOLS: usize = 2;
/// Unique deprecated legacy symbols (`ENGINE_*` x11, `MD5_*` x3) observed.
pub const CENSUS_DEPRECATED_SYMBOLS: usize = 14;
/// Fixed capacity of the pure-Rust `ERR_` ring buffer.
pub const ERR_RING_CAPACITY: usize = 64;
/// Maximum allowed capacity in bytes for a single [`bio::BioMemBuf`].
pub const BIO_MAX_BUFFER_BYTES: usize = 65536;
/// Maximum ALPN protocol entries accepted on [`tls::SslContextConfig`].
pub const MAX_ALPN_PROTOCOLS: usize = 16;
/// Maximum cipher suite entries accepted on [`tls::SslContextConfig`].
pub const MAX_CIPHER_SUITES: usize = 32;

pub use bio::{BioError, BioMemBuf, BioState};
pub use err::{ErrEntry, ErrRing, pack_error_code, unpack_error_lib, unpack_error_reason};
pub use registry::{
    BackendRoute, DEPRECATED_LEGACY_SYMBOLS, DeprecationPolicy, FamilyCoverage,
    LIVE_CENSUS_FAMILIES, RegistryError, is_deprecated_legacy, lookup_family, resolve_symbol_route,
};
pub use tls::{
    CipherSuite, SslContextConfig, SslSession, SslState, TlsError, TlsVersion, encode_alpn_wire,
    parse_alpn_wire, validate_sni_hostname,
};
pub use version::{
    LIBCRYPTO_VERSION_GRAPH, LIBSSL_VERSION_GRAPH, OpensslVersion, TargetSoname, VersionNode,
    VersionScriptError, VersionedSymbol, generate_version_script, validate_version_script,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn census_partition_matches_manifest() {
        assert_eq!(
            CENSUS_LIBSSL_SYMBOLS + CENSUS_LIBCRYPTO_SYMBOLS + CENSUS_LIBPAM_SYMBOLS,
            CENSUS_UNIQUE_SYMBOLS
        );
        assert_eq!(DEPRECATED_LEGACY_SYMBOLS.len(), CENSUS_DEPRECATED_SYMBOLS);
    }
}

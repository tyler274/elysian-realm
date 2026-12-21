//! Pure-safe `#![forbid(unsafe_code)]` `rkmod`-inspired Linux/Elysia kernel module
//! loader primitives (`kmod` / `modprobe` / `depmod`, Track `23J-er`, `DAB-657`).
//!
//! Design pattern inspired by `rkmod` (Apache-2.0); clean-room pure-Rust
//! implementation with zero `unsafe` and zero external runtime dependencies.
//!
//! Submodules:
//! - [`elf`]: strict bounds-checked ELF64 `ET_REL` parser and `.modinfo` extractor.
//! - [`sig`]: mandatory `module.sig_enforce=1` trailer, ASN.1 DER PKCS#7/CMS
//!   `id-signedData` envelope & `SignerInfo` parser, pure-Rust Ed25519
//!   cryptographic verifier (`ed25519-dalek`), and FIPS 180-4 SHA-256 hasher.
//! - [`zstd_codec`]: RFC 8878 ZSTD frame header & bounded Raw/RLE/Compressed
//!   block decoder with XXH64 checksum verification for `.ko.zst`.
//! - [`zstd_compressed`]: pure-Rust RFC 8878 `type = 2` Huffman/FSE block
//!   decoder and XXH64 hasher.
//! - [`depmod`]: deterministic `modules.dep` generator, alias lookup, 3-color DFS
//!   topological load-order resolver, and end-to-end `modprobe` plan validator.

pub mod depmod;
pub mod elf;
pub mod sig;
pub mod zstd_codec;
pub mod zstd_compressed;

#[cfg(kani)]
mod kani_proofs;

pub use depmod::{LoadPlan, ModuleDatabase, ModuleMeta, ProbeRequest, build_modprobe_plan};
pub use elf::{
    ELF_MACHINE_AARCH64, ELF_MACHINE_RISCV, ELF_MACHINE_X86_64, Elf64Module, ModInfo,
    parse_elf64_module,
};
pub use sig::{
    Ed25519Pkcs7Verifier, MODULE_SIG_STRING, ModuleCryptoVerifier, ModuleSigHeader, OID_ED25519,
    OID_MESSAGE_DIGEST, OID_SHA256, PKEY_ID_PKCS7, ParsedModuleSignature, ParsedSignerInfo,
    Pkcs7Envelope, SigPolicy, parse_module_signature, parse_pkcs7_signer_info, sha256_digest,
    verify_module_signature, verify_pkcs7_signed_data_envelope,
};
pub use zstd_codec::{
    ZSTD_FRAME_MAGIC, ZstdFrameHeader, decode_zstd_bounded, parse_zstd_frame_header,
};
pub use zstd_compressed::xxh64;

use core::fmt;

/// Unified error type returned by `elysian_realm::rkmod` validators and planners.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RkmodError {
    /// Input buffer is too short or truncated.
    Truncated,
    /// Offset/length arithmetic overflowed or referenced bytes outside input.
    OutOfBounds,
    /// Invalid ELF64 magic, class, endianness, or header layout.
    InvalidElf,
    /// ELF object is not relocatable (`ET_REL`).
    NotRelocatable,
    /// ELF machine architecture is unsupported.
    UnsupportedArch,
    /// Malformed or non-UTF-8 `.modinfo` section.
    InvalidModInfo,
    /// Module lacks the required `~Module signature appended~\n` trailer.
    UnsignedModule,
    /// `struct module_signature` fields or padding bytes are invalid.
    InvalidSignatureHeader,
    /// Signature format is not `PKEY_ID_PKCS7` (`2`).
    UnsupportedSignatureFormat,
    /// PKCS#7/CMS ASN.1 DER envelope is malformed or not `id-signedData`.
    InvalidPkcs7Envelope,
    /// `SigPolicy::Enforce` refused because no cryptographic verifier was supplied.
    CryptoVerifierRequired,
    /// Cryptographic signature verification rejected the payload digest.
    SignatureRejected,
    /// Signer key fingerprint is not in the trusted keyring set.
    UntrustedSigner,
    /// Invalid ZSTD magic or malformed frame header.
    InvalidZstdFrame,
    /// ZSTD frame window or content size exceeds configured safety cap.
    ZstdLimitExceeded,
    /// Reserved for unsupported ZSTD block types (retained for error enum stability).
    UnsupportedZstdBlock,
    /// Module `vermagic` string does not match the target kernel release.
    VermagicMismatch,
    /// Requested module name or alias was not found in the database.
    ModuleNotFound,
    /// Module is blocked by policy blacklist.
    ModuleBlacklisted,
    /// A declared module dependency is missing from the database.
    MissingDependency,
    /// Module dependency graph contains a cycle.
    DependencyCycle,
}

impl fmt::Display for RkmodError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("input truncated"),
            Self::OutOfBounds => f.write_str("offset or length out of bounds"),
            Self::InvalidElf => f.write_str("invalid ELF64 header or section table"),
            Self::NotRelocatable => f.write_str("ELF object is not ET_REL"),
            Self::UnsupportedArch => f.write_str("unsupported ELF machine architecture"),
            Self::InvalidModInfo => f.write_str("invalid .modinfo section"),
            Self::UnsignedModule => f.write_str("module is unsigned (module.sig_enforce=1)"),
            Self::InvalidSignatureHeader => f.write_str("invalid module signature trailer header"),
            Self::UnsupportedSignatureFormat => f.write_str("signature is not PKEY_ID_PKCS7"),
            Self::InvalidPkcs7Envelope => f.write_str("malformed PKCS#7/CMS SignedData DER"),
            Self::CryptoVerifierRequired => {
                f.write_str("cryptographic signature verifier required under enforce policy")
            }
            Self::SignatureRejected => f.write_str("module signature verification failed"),
            Self::UntrustedSigner => f.write_str("module signer fingerprint is not trusted"),
            Self::InvalidZstdFrame => f.write_str("invalid ZSTD frame"),
            Self::ZstdLimitExceeded => f.write_str("ZSTD frame exceeds configured size cap"),
            Self::UnsupportedZstdBlock => {
                f.write_str("ZSTD compressed block type 2 requires full Huffman/FSE codec")
            }
            Self::VermagicMismatch => f.write_str("module vermagic does not match target kernel"),
            Self::ModuleNotFound => f.write_str("module not found in database"),
            Self::ModuleBlacklisted => f.write_str("module is blacklisted"),
            Self::MissingDependency => f.write_str("missing module dependency"),
            Self::DependencyCycle => f.write_str("module dependency cycle detected"),
        }
    }
}

impl std::error::Error for RkmodError {}

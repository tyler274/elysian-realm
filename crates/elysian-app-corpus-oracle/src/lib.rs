//! Cross-OS real-world binary corpus and automated L1/L2 app integration oracle
//! (`DAB-3411`, Milestone M49.4).
//!
//! Zero GPL/LGPL source code, copyrighted binaries, or vendor blobs are
//! committed in Git.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod compatibility;
pub mod latch;
pub mod parsers;
pub mod runner;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use compatibility::{
    CorpusReport, CorpusVerdict, LinuxCompatSpec, MacOsCompatSpec, OsDomain, WindowsPrefixSpec,
    WorkloadKind, evaluate_linux_workload, evaluate_macos_workload, evaluate_windows_workload,
};
pub use latch::{
    AtomicCorpusLatch, CORPUS_COUNT_MASK, CORPUS_EPOCH_MASK, CORPUS_EPOCH_SHIFT, CORPUS_FAULT_BIT,
    pack_corpus_latch, unpack_corpus_latch,
};
pub use parsers::{
    BinaryFormat, ELF_MACHINE_AARCH64, ELF_MACHINE_X86_64, FAT_MAGIC, MAX_ELF_PHDRS,
    MAX_FAT_SLICES, MAX_MACHO_CMDS, MAX_PE_SECTIONS, MAX_SIZEOFCMDS, MH_MAGIC_64, PE_MACHINE_AMD64,
    PE_MACHINE_ARM64, ParsedBinary, parse_elf64, parse_macho_or_fat, parse_pe64,
};
pub use runner::{
    ExternalRunRequest, ExternalRunnerPolicy, MAX_RUNNER_ARGS, MAX_RUNNER_MEM_MIB,
    MAX_RUNNER_PATH_BYTES, MAX_RUNNER_RUNTIME_MS, RunnerOutcome, evaluate_external_run,
    validate_confined_path,
};

/// Errors returned by binary parsers and oracle checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CorpusError {
    /// Input buffer was shorter than the required header or table.
    Truncated,
    /// File magic did not match the expected binary format.
    BadMagic,
    /// CPU architecture identifier is unsupported.
    UnsupportedArch,
    /// Segment/section count or command size exceeded safety bounds.
    LimitExceeded,
    /// Offset or size arithmetic overflowed or exceeded buffer length.
    InvalidBounds,
    /// Executable segment/section violated strict W^X enforcement.
    WxViolation,
}

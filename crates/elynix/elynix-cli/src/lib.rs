//! Pure-safe drop-in CLI dispatcher for `nix`, `nix-*`, and `nixos-*`
//! personalities backed by the ElyNix crate stack (`DAB-746`).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod dispatch;
pub mod exec;
pub mod parity;
pub mod scheduler;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, feature = "loom"))]
mod loom_tests;

pub use dispatch::{
    CliError, CliPersonality, Command, EXIT_GENERAL, EXIT_IO, EXIT_OK, EXIT_UNSUPPORTED,
    EXIT_USAGE, EXIT_VERIFY, EnvAction, HashAlgo, HashMode, MAX_ARG_LEN, MAX_JOBS, RebuildAction,
    argv0_basename, is_valid_jobs, parse_args, personality_from_argv0, usage_for,
    validate_cli_arg_bytes, validate_flake_ref, validate_flake_ref_bytes, validate_jobs,
    validate_nixos_root, validate_nixos_root_bytes,
};
pub use exec::{CliOutput, execute_command, run_cli};
pub use parity::{
    CacheProbeResult, ClosureEntry, ClosureManifest, ParityError, ParityReport,
    evaluate_cache_probe, has_cycle_3, hashes_equal_const, verify_closure_parity,
    verify_narinfo_cache_entry,
};
pub use scheduler::{
    JOB_DONE, JOB_FAILED, JOB_PENDING, JOB_RUNNING, JobLedger, JobState, JobSummary,
};

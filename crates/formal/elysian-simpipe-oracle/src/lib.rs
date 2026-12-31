//! Clean-room confined black-box `simpipe` oracle harness (`DAB-3443`,
//! Milestone M51.5).
//!
//! No source code, headers, binaries, or microarchitectural presets are copied
//! or derived from `leondavi/simpipe` (`GPL-3.0-or-later`). Mode 1 validates
//! manifests, confinement policies, JSON metrics, non-regressing baseline
//! budgets, and differential `riscv_hwprobe`/RVV 1.0 parity against
//! `elysian-riscv64-model` with zero external binary required. Mode 2 executes
//! an unmodified user-supplied external binary strictly as a confined
//! black-box subprocess.

#![cfg_attr(not(any(test, loom, feature = "std")), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod confinement;
pub mod error;
pub mod latch;
pub mod metrics;
pub mod parity;
pub mod preset;
#[cfg(feature = "std")]
pub mod runner;
pub mod trace;

#[cfg(kani)]
mod kani_proofs;
#[cfg(all(test, loom))]
mod loom_tests;

pub use confinement::{
    ALLOWLISTED_BIN_DIRS, ALLOWLISTED_BIN_NAMES, ConfinementPolicy, DEFAULT_OUTPUT_BYTES,
    DEFAULT_TIMEOUT_SECS, DENIED_PATH_PREFIXES, MAX_ENV_ALLOWLIST, MAX_OUTPUT_BYTES, MAX_PATH_LEN,
    MAX_TIMEOUT_SECS, MIN_OUTPUT_BYTES, MIN_TIMEOUT_SECS, is_denied_prefix, is_safe_arg,
    is_safe_workload_id, validate_binary_path_policy, validate_isolated_abs_path,
    validate_workload_mount,
};
pub use error::OracleError;
pub use latch::{AtomicOracleLatch, ORACLE_EPOCH_STEP, ORACLE_FAULT_BIT, ORACLE_READY_BIT};
pub use metrics::{
    BaselineBudget, BaselineFile, MAX_BASELINE_ENTRIES, MAX_BASELINE_JSON_BYTES,
    MAX_IPC_MILLI_DRIFT, MAX_METRICS_JSON_BYTES, RegressionReport, SimpipeMetrics,
    compare_against_baseline, compute_ipc_milli, parse_baseline_json, parse_metrics_json,
    validate_metrics,
};
pub use parity::{
    expected_hwprobe_ima_ext_0, verify_full_parity, verify_hwprobe_parity, verify_rvv_parity,
};
pub use preset::{
    MAX_ARG_LEN, MAX_ARGS, MAX_MANIFEST_BYTES, MAX_WORKLOAD_NAME_LEN, OracleManifest, PRESET_COUNT,
    SCHEMA_VERSION, SimpipePreset, WorkloadArch,
};
#[cfg(feature = "std")]
pub use runner::{RunOutcome, RunRequest, run_external_oracle};
pub use trace::{
    MAX_TRACE_JSON_BYTES, MAX_TRACE_STEPS, TRACE_FNV1A_OFFSET, TRACE_FNV1A_PRIME,
    TRACE_SCHEMA_VERSION, TraceDiffReport, TraceInsnKind, TraceMismatch, TraceRecord, TraceStep,
    fnv1a_update_u64, parse_trace_json, trace_digest_fnv1a64, trace_step_header_valid,
    user_initial_state, verify_rv64_trace,
};

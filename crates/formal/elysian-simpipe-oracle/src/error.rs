//! Typed fail-closed error codes for the clean-room `simpipe` oracle harness.

/// Fail-closed error returned by manifest validation, confinement checks,
/// JSON metrics parsing, baseline comparison, parity checking, or Mode 2 execution.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OracleError {
    /// Preset identifier is unknown.
    InvalidPreset,
    /// Workload architecture identifier is unknown.
    InvalidWorkloadArch,
    /// Workload identifier is empty, too long, or contains disallowed characters.
    InvalidWorkloadId,
    /// Binary path is not an absolute canonical path or contains disallowed characters.
    InvalidBinaryPath,
    /// Binary or workload path is a symbolic link.
    SymlinkRejected,
    /// Binary path is not a regular file.
    NotRegularFile,
    /// Binary path does not reside under an allowlisted directory.
    DisallowedBinaryDir,
    /// Binary basename is not allowlisted.
    DisallowedBinaryName,
    /// Path contains traversal (`..`), redundant separators, or denied prefix.
    PathTraversal,
    /// Subprocess argument count exceeded or empty.
    InvalidArg,
    /// Subprocess argument contains a disallowed or shell-metacharacter byte.
    UnsafeArgChar,
    /// Subprocess environment was not cleared prior to execution.
    EnvNotCleared,
    /// Subprocess timeout lies outside `[MIN_TIMEOUT_SECS, MAX_TIMEOUT_SECS]`.
    TimeoutOutOfRange,
    /// Subprocess output cap lies outside `[MIN_OUTPUT_BYTES, MAX_OUTPUT_BYTES]`.
    OutputLimitOutOfRange,
    /// Workload path is invalid or resides under a denied root.
    WorkloadPathInvalid,
    /// Workload mount is not marked read-only.
    WorkloadNotReadOnly,
    /// Subprocess stdout or stderr exceeded the configured byte cap.
    OutputTooLarge,
    /// Output buffer supplied for manifest rendering is too small.
    BufferTooSmall,
    /// Cycle budget must be non-zero.
    InvalidCycleBudget,
    /// JSON payload is malformed, oversized, nested, or contains control bytes.
    InvalidJson,
    /// JSON payload omitted a required field.
    MissingField,
    /// JSON payload contained a duplicate key.
    DuplicateKey,
    /// JSON payload contained an unknown key.
    UnknownField,
    /// Numeric metric field failed range or consistency validation.
    InvalidMetricValue,
    /// Arithmetic overflow occurred while computing a metric or budget check.
    IntegerOverflow,
    /// Observed metrics regressed relative to the baseline budget.
    RegressionDetected,
    /// Observed `riscv_hwprobe` or RVV 1.0 state diverged from `elysian-riscv64-model`.
    ParityMismatch,
    /// External black-box subprocess exited with a non-zero status or spawn error.
    SubprocessFailed,
    /// External black-box subprocess exceeded its wall-clock timeout and was killed.
    SubprocessTimedOut,
}

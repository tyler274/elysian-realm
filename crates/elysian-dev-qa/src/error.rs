//! Error definitions for `elysian-dev-qa`.

/// Tagged error returned by QA spec, JSON parsing, baseline scoring, and Mode 2 runner checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DevQaError {
    /// Input payload exceeded the configured byte ceiling.
    InputTooLarge,
    /// Input was not valid UTF-8.
    InvalidUtf8,
    /// Input JSON was syntactically malformed or not a flat object.
    MalformedJson,
    /// A JSON object contained a duplicate key.
    DuplicateKey,
    /// A JSON object contained an unrecognized key.
    UnknownKey,
    /// A required JSON field was missing.
    MissingField,
    /// A JSON field had the wrong type or invalid string value.
    InvalidFieldValue,
    /// A string contained ASCII control characters or disallowed bytes.
    InvalidControlChar,
    /// An unsigned integer overflowed `u64` or `u32`.
    IntegerOverflow,
    /// Schema version did not match [`crate::SCHEMA_VERSION`].
    SchemaMismatch,
    /// Baseline file contained zero entries or exceeded [`crate::MAX_BASELINE_ENTRIES`].
    InvalidBaselineCount,
    /// Baseline file contained duplicate `(suite, target)` entries.
    DuplicateBaselineEntry,
    /// Requested `(suite, target)` pair had no matching baseline entry.
    BaselineNotFound,
    /// Runner configuration failed confinement validation.
    InvalidRunnerConfig,
    /// Executable path was not canonical, absolute, or in an allowlisted directory/name.
    DisallowedBinaryPath,
    /// Path contained traversal segments, symlinks, or a denied host prefix.
    DeniedPath,
    /// Argument contained shell metacharacters, whitespace, or control bytes.
    DisallowedArgument,
    /// Subprocess failed to spawn or exited non-zero.
    SubprocessFailed,
    /// Subprocess exceeded the configured wall-clock timeout and was terminated.
    SubprocessTimeout,
    /// Subprocess output exceeded the bounded capture limit.
    OutputTooLarge,
}

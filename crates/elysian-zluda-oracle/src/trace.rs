//! Bounded differential CUDA driver API trace comparator for `vosen/ZLUDA`
//! (`zluda_trace*`) vs `elysian-cuda-vk`.

/// Maximum number of trace events compared in one differential run.
pub const MAX_TRACE_EVENTS: usize = 10_000;

/// Maximum permitted length of a CUDA driver API symbol name in bytes.
pub const MAX_SYMBOL_LEN: usize = 128;

/// All-ones 64-bit poison handle sentinel rejected on trace records.
pub const CUDA_POISON_HANDLE: u64 = 0xFFFF_FFFF_FFFF_FFFF;

/// One normalized CUDA driver API call captured in a differential trace.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TraceCallRecord<'a> {
    /// Monotonic zero-based sequence index.
    pub seq: u32,
    /// Validated ASCII CUDA driver symbol name (e.g. `cuInit`, `cuLaunchKernel`).
    pub symbol: &'a str,
    /// Returned `CUresult` status code (`0` = `CUDA_SUCCESS`).
    pub return_code: u32,
    /// Output handle or pointer digest (`CUDA_POISON_HANDLE` rejected).
    pub handle_digest: u64,
}

/// Verdict produced by [`compare_trace_sequences`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DifferentialVerdict {
    /// Both traces match exactly across all events.
    ExactMatch {
        /// Number of events compared.
        events: usize,
    },
    /// Trace exceeded [`MAX_TRACE_EVENTS`] or contained an invalid symbol/poison handle.
    InvalidTrace {
        /// Zero-based index where validation failed.
        index: usize,
    },
    /// Reference and candidate traces had different event counts.
    LengthMismatch {
        /// Event count in reference (`zluda_trace`) trace.
        expected: usize,
        /// Event count in candidate (`elysian-cuda-vk`) trace.
        actual: usize,
    },
    /// Symbol name differed at `index`.
    SymbolMismatch {
        /// Zero-based index of divergence.
        index: usize,
    },
    /// Return code (`CUresult`) differed at `index`.
    ReturnCodeMismatch {
        /// Zero-based index of divergence.
        index: usize,
        /// Reference return code.
        expected: u32,
        /// Candidate return code.
        actual: u32,
    },
}

/// Returns `true` if `symbol` is a safe ASCII identifier (`[A-Za-z_][A-Za-z0-9_]{0,127}`).
#[must_use]
pub fn is_safe_api_symbol(symbol: &str) -> bool {
    let bytes = symbol.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_SYMBOL_LEN {
        return false;
    }
    let first = bytes[0];
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

/// Compares a reference `zluda_trace` sequence against an `elysian-cuda-vk`
/// candidate trace with strict bounds, poison, and ordering checks.
#[must_use]
pub fn compare_trace_sequences(
    reference: &[TraceCallRecord<'_>],
    candidate: &[TraceCallRecord<'_>],
) -> DifferentialVerdict {
    if reference.len() > MAX_TRACE_EVENTS {
        return DifferentialVerdict::InvalidTrace {
            index: MAX_TRACE_EVENTS,
        };
    }
    if candidate.len() > MAX_TRACE_EVENTS {
        return DifferentialVerdict::InvalidTrace {
            index: MAX_TRACE_EVENTS,
        };
    }
    if reference.len() != candidate.len() {
        return DifferentialVerdict::LengthMismatch {
            expected: reference.len(),
            actual: candidate.len(),
        };
    }
    for (idx, (r, c)) in reference.iter().zip(candidate.iter()).enumerate() {
        if r.seq as usize != idx
            || c.seq as usize != idx
            || !is_safe_api_symbol(r.symbol)
            || !is_safe_api_symbol(c.symbol)
            || r.handle_digest == CUDA_POISON_HANDLE
            || c.handle_digest == CUDA_POISON_HANDLE
        {
            return DifferentialVerdict::InvalidTrace { index: idx };
        }
        if r.symbol != c.symbol {
            return DifferentialVerdict::SymbolMismatch { index: idx };
        }
        if r.return_code != c.return_code {
            return DifferentialVerdict::ReturnCodeMismatch {
                index: idx,
                expected: r.return_code,
                actual: c.return_code,
            };
        }
    }
    DifferentialVerdict::ExactMatch {
        events: reference.len(),
    }
}

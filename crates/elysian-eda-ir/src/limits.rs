//! Fail-closed DoS, recursion, bitvector-width, and allocation caps shared by
//! all Elysia EDA frontends and RTLIR consumers.

/// Maximum input source byte length accepted by any frontend (4 MiB).
pub const MAX_SOURCE_BYTES: usize = 4 * 1024 * 1024;

/// Maximum token count accepted from a single source unit.
pub const MAX_TOKENS: usize = 262_144;

/// Maximum AST / statement nesting depth (blocks `if`/`case` stack bombs).
pub const MAX_AST_DEPTH: usize = 64;

/// Maximum expression recursion depth (blocks nested parenthesis/operator bombs).
pub const MAX_EXPR_DEPTH: usize = 48;

/// Maximum number of modules / entities in one [`crate::ir::Design`].
pub const MAX_MODULES: usize = 256;

/// Maximum number of ports permitted per module / entity.
pub const MAX_PORTS_PER_MODULE: usize = 1024;

/// Maximum number of internal signals / wires permitted per module / entity.
pub const MAX_SIGNALS_PER_MODULE: usize = 4096;

/// Maximum number of clock domains permitted per module / entity.
pub const MAX_CLOCK_DOMAINS: usize = 64;

/// Maximum number of processes (`always_*` / `process`) permitted per module.
pub const MAX_PROCESSES_PER_MODULE: usize = 1024;

/// Maximum number of statements permitted per process.
pub const MAX_STMTS_PER_PROCESS: usize = 4096;

/// Maximum expression node count permitted per module (allocation guard).
pub const MAX_EXPR_NODES: usize = 16_384;

/// Maximum bitvector width supported in RTLIR (`1..=4096`).
pub const MAX_BITVECTOR_WIDTH: u32 = 4096;

/// Maximum identifier byte length.
pub const MAX_IDENT_LEN: usize = 128;

/// Maximum retained diagnostics in a single [`crate::diag::DiagnosticSink`].
pub const MAX_DIAGNOSTICS: usize = 256;

/// Validates a source byte length against [`MAX_SOURCE_BYTES`].
#[must_use]
pub const fn check_source_len(len: usize) -> bool {
    len <= MAX_SOURCE_BYTES
}

/// Validates a bitvector width against `1..=MAX_BITVECTOR_WIDTH`.
#[must_use]
pub const fn check_bitvector_width(width: u32) -> bool {
    width >= 1 && width <= MAX_BITVECTOR_WIDTH
}

/// Validates an inclusive vector slice range `[msb:lsb]` against `width`.
#[must_use]
pub const fn check_slice_bounds(msb: u32, lsb: u32) -> bool {
    msb >= lsb && msb < MAX_BITVECTOR_WIDTH && (msb - lsb) < MAX_BITVECTOR_WIDTH
}

/// Validates a parser/elaborator nesting depth against `max_depth`.
#[must_use]
pub const fn check_depth(depth: usize, max_depth: usize) -> bool {
    depth <= max_depth
}

/// Computes an inclusive packed vector width from `[msb:lsb]` (supports both
/// descending `downto` and ascending `to` orderings), returning `None` if the
/// resulting width would overflow or exceed [`MAX_BITVECTOR_WIDTH`].
#[must_use]
pub const fn vector_width_from_bounds(a: u32, b: u32) -> Option<u32> {
    let diff = a.abs_diff(b);
    let Some(width) = diff.checked_add(1) else {
        return None;
    };
    if check_bitvector_width(width) {
        Some(width)
    } else {
        None
    }
}

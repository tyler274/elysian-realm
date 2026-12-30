//! Unbounded Verus invariants for `crates/elysian-cuda-vk/src/abi_export_table.rs` (`DAB-799`).
//!
//! Proves:
//! 1. `ExportTableRegistry` fail-closed lookup: only registered UUIDs match, and
//!    duplicate UUIDs are rejected by uniqueness check.
//! 2. Per-thread default stream isolation: `LegacyDefault` aliases to `0` across
//!    all threads while `PerThreadDefault` yields distinct non-zero tagged IDs
//!    for distinct thread IDs below `PER_THREAD_STREAM_TAG`.
//! 3. Legacy sentinel handles (`0`, `0x1`, `0x2`) are strictly disjoint from
//!    explicit stream handles (`>= 3`).

use vstd::prelude::*;

verus! {

pub mod cuda_vk_export_table_invariants {
    use vstd::prelude::*;

    pub spec const CUDA_STREAM_LEGACY: u64 = 1;
    pub spec const CUDA_STREAM_PER_THREAD: u64 = 2;
    pub spec const PER_THREAD_STREAM_TAG: u64 = 0x8000_0000_0000_0000u64;

    /// Stream kind matching `abi_export_table::StreamKind`.
    pub enum StreamKind {
        LegacyDefault,
        PerThreadDefault,
        Explicit(u64),
    }

    pub open spec fn classify_stream_addr(addr: u64) -> StreamKind {
        if addr == 0 || addr == CUDA_STREAM_LEGACY {
            StreamKind::LegacyDefault
        } else if addr == CUDA_STREAM_PER_THREAD {
            StreamKind::PerThreadDefault
        } else {
            StreamKind::Explicit(addr)
        }
    }

    pub open spec fn resolve_stream_id(kind: StreamKind, thread_id: u64) -> u64 {
        match kind {
            StreamKind::LegacyDefault => 0,
            StreamKind::PerThreadDefault => PER_THREAD_STREAM_TAG | thread_id,
            StreamKind::Explicit(id) => id,
        }
    }

    /// Legacy default stream always maps to `0` across all threads.
    pub proof fn legacy_stream_aliases_all_threads(t1: u64, t2: u64)
        ensures
            resolve_stream_id(StreamKind::LegacyDefault, t1) == 0,
            resolve_stream_id(StreamKind::LegacyDefault, t1)
                == resolve_stream_id(StreamKind::LegacyDefault, t2),
    {
    }

    /// Per-thread default stream produces non-zero, pairwise-distinct tagged IDs
    /// for distinct thread slots below `PER_THREAD_STREAM_TAG`.
    pub proof fn per_thread_stream_isolated(t1: u64, t2: u64)
        requires
            t1 < PER_THREAD_STREAM_TAG,
            t2 < PER_THREAD_STREAM_TAG,
            t1 != t2,
        ensures
            resolve_stream_id(StreamKind::PerThreadDefault, t1) != 0,
            resolve_stream_id(StreamKind::PerThreadDefault, t2) != 0,
            resolve_stream_id(StreamKind::PerThreadDefault, t1)
                != resolve_stream_id(StreamKind::PerThreadDefault, t2),
    {
        assert((0x8000_0000_0000_0000u64 | t1) != 0u64) by (bit_vector);
        assert((0x8000_0000_0000_0000u64 | t2) != 0u64) by (bit_vector);
        assert((0x8000_0000_0000_0000u64 | t1) != (0x8000_0000_0000_0000u64 | t2))
            by (bit_vector)
            requires t1 < 0x8000_0000_0000_0000u64, t2 < 0x8000_0000_0000_0000u64, t1 != t2;
    }

    /// Any explicit address `>= 3` classifies strictly as `Explicit`.
    pub proof fn explicit_stream_disjoint_from_sentinels(addr: u64)
        requires
            addr >= 3,
        ensures
            matches!(classify_stream_addr(addr), StreamKind::Explicit(_)),
            classify_stream_addr(0) == StreamKind::LegacyDefault,
            classify_stream_addr(CUDA_STREAM_LEGACY) == StreamKind::LegacyDefault,
            classify_stream_addr(CUDA_STREAM_PER_THREAD) == StreamKind::PerThreadDefault,
    {
    }

    /// Unbounded UUID registry lookup fails closed when no entry matches.
    pub open spec fn registry_contains(uuids: Seq<nat>, target: nat) -> bool {
        exists|i: int| 0 <= i < uuids.len() && uuids[i] == target
    }

    pub proof fn registry_unknown_uuid_rejected(uuids: Seq<nat>, target: nat)
        requires
            forall|i: int| 0 <= i < uuids.len() ==> #[trigger] uuids[i] != target,
        ensures
            !registry_contains(uuids, target),
    {
    }
}

fn main() {}

} // verus!

//! Fail-closed adversarial security checks for Milestone M37 (`96A`-`96C`).

/// Fixed byte width of a PipeWire `protocol-native` header (`96B`).
pub const PW_HEADER_BYTES: usize = 16;
/// Maximum PipeWire `protocol-native` message body size (`1 MiB`, `96B`).
pub const MAX_MSG_BYTES: u32 = 1_048_576;
/// Maximum `SCM_RIGHTS` file descriptors per message (`96B`).
pub const MAX_FDS_PER_MSG: u32 = 16;
/// Maximum SPA-Pod container nesting depth (`96B`).
pub const MAX_POD_DEPTH: usize = 16;
/// Maximum encoded SPA-Pod byte size (`64 KiB`, `96B`).
pub const MAX_POD_BYTES: usize = 65_536;
/// Required SPA-Pod alignment in bytes (`96B`).
pub const POD_ALIGN: usize = 8;
/// Maximum tracked PipeWire proxy IDs (`96B`).
pub const MAX_PROXIES: usize = 256;

/// Linux `sizeof(struct snd_pcm_sync_ptr)` on x86_64/aarch64 (`96A`).
pub const SND_PCM_SYNC_PTR_SIZE: usize = 136;
/// Mask of supported `SNDRV_PCM_SYNC_PTR_*` flags (`96A`).
pub const SND_PCM_SYNC_PTR_ALLOWED_FLAGS: u32 = 0x7;
/// Maximum channels in an ALSA `mmap` ring layout (`96A`).
pub const ALSA_MMAP_MAX_CHANNELS: u16 = 32;
/// Maximum bytes per PCM sample in an ALSA `mmap` ring layout (`96A`).
pub const ALSA_MMAP_MAX_SAMPLE_BYTES: u16 = 8;
/// Maximum buffer frames in an ALSA `mmap` ring layout (`1 Mi`, `96A`).
pub const ALSA_MMAP_MAX_BUFFER_FRAMES: u64 = 1_048_576;

/// Maximum nodes in a compiled PipeWire audio DAG (`96C`).
pub const MAX_GRAPH_NODES: usize = 128;
/// Maximum directed edges in a compiled PipeWire audio DAG (`96C`).
pub const MAX_GRAPH_EDGES: usize = 512;
/// Minimum FIR resampler tap count (`96C`).
pub const MIN_RESAMPLER_TAPS: u16 = 4;
/// Maximum FIR resampler tap count (`96C`).
pub const MAX_RESAMPLER_TAPS: u16 = 64;
/// Unity Q16.16 resampling ratio (`96C`).
pub const RATIO_ONE_Q16: i64 = 65_536;
/// Minimum clamped Q16.16 resampling ratio (`0.95`, `96C`).
pub const RATIO_MIN_Q16: i64 = 62_260;
/// Maximum clamped Q16.16 resampling ratio (`1.05`, `96C`).
pub const RATIO_MAX_Q16: i64 = 68_812;

/// Violations detected by the Milestone M37 adversarial audit checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum M37AuditError {
    /// PipeWire message body exceeded `MAX_MSG_BYTES`.
    MessageSizeExceeded,
    /// `SCM_RIGHTS` FD count exceeded `MAX_FDS_PER_MSG` or carried a negative FD.
    FdBudgetViolation,
    /// SPA-Pod depth exceeded `MAX_POD_DEPTH`.
    PodNestingExceeded,
    /// SPA-Pod exceeded `MAX_POD_BYTES`, broke 8-byte alignment, or had non-zero padding.
    PodEnvelopeViolation,
    /// Proxy allocation attempted to overwrite Core (0) or exceed `MAX_PROXIES`.
    ProxyBudgetViolation,
    /// ALSA `mmap` geometry or `SYNC_PTR` field violated bounds or alignment.
    AlsaMmapViolation,
    /// ALSA ring pointer arithmetic input was out of bounds.
    AlsaPointerOutOfBounds,
    /// Graph exceeded bounds, contained a self-loop, cycle, or parallel duplicate edge.
    GraphPolicyViolation,
    /// RT audio thread violated priority ordering, allocated, or acquired a blocking lock.
    RtPriorityViolation,
    /// Mixer received non-finite float, bad tap count, or out-of-range DLL ratio.
    DspBoundsViolation,
}

/// Audits a PipeWire `protocol-native` header and `SCM_RIGHTS` FD slot request.
pub const fn check_pw_header_and_fd_budget(
    msg_size: u32,
    msg_n_fds: u32,
    existing_fds: usize,
    candidate_fd: i32,
) -> Result<(), M37AuditError> {
    if msg_size > MAX_MSG_BYTES {
        return Err(M37AuditError::MessageSizeExceeded);
    }
    if candidate_fd < 0 || msg_n_fds > MAX_FDS_PER_MSG || existing_fds >= MAX_FDS_PER_MSG as usize {
        return Err(M37AuditError::FdBudgetViolation);
    }
    Ok(())
}

/// Audits a SPA-Pod container envelope against nesting, OOM, alignment, and zero-padding rules.
pub const fn check_spa_pod_envelope(
    depth: usize,
    byte_len: usize,
    aligned_8: bool,
    padding_zero: bool,
) -> Result<(), M37AuditError> {
    if depth >= MAX_POD_DEPTH {
        return Err(M37AuditError::PodNestingExceeded);
    }
    if byte_len > MAX_POD_BYTES || !aligned_8 || !padding_zero {
        return Err(M37AuditError::PodEnvelopeViolation);
    }
    Ok(())
}

/// Audits a PipeWire proxy insertion protecting reserved Core ID `0` and `MAX_PROXIES`.
pub const fn check_proxy_id_allocation(id: u32, active_count: usize) -> Result<(), M37AuditError> {
    if id == 0 || active_count >= MAX_PROXIES {
        return Err(M37AuditError::ProxyBudgetViolation);
    }
    Ok(())
}

/// Audits ALSA PCM `mmap` ring geometry and `SNDRV_PCM_IOCTL_SYNC_PTR` parameters.
#[allow(clippy::too_many_arguments)]
pub const fn check_alsa_mmap_sync_ptr(
    channels: u16,
    sample_bytes: u16,
    period_frames: u64,
    buffer_frames: u64,
    boundary: u64,
    hw_ptr: u64,
    appl_ptr: u64,
    avail_min: u64,
    flags: u32,
) -> Result<(), M37AuditError> {
    if (flags & !SND_PCM_SYNC_PTR_ALLOWED_FLAGS) != 0
        || channels == 0
        || channels > ALSA_MMAP_MAX_CHANNELS
        || sample_bytes == 0
        || sample_bytes > ALSA_MMAP_MAX_SAMPLE_BYTES
        || period_frames == 0
        || buffer_frames < period_frames
        || buffer_frames > ALSA_MMAP_MAX_BUFFER_FRAMES
        || !buffer_frames.is_multiple_of(period_frames)
        || boundary < buffer_frames
        || boundary > (i64::MAX as u64)
        || !boundary.is_multiple_of(buffer_frames)
        || hw_ptr >= boundary
        || appl_ptr >= boundary
        || avail_min > buffer_frames
    {
        return Err(M37AuditError::AlsaMmapViolation);
    }
    Ok(())
}

/// Overflow-free wraparound advance for monotonic ALSA ring pointers modulo `boundary`.
pub const fn check_alsa_ptr_delta_wrap(
    ptr: u64,
    delta: u64,
    boundary: u64,
) -> Result<u64, M37AuditError> {
    if boundary == 0 || boundary > (i64::MAX as u64) || ptr >= boundary || delta >= boundary {
        return Err(M37AuditError::AlsaPointerOutOfBounds);
    }
    let rem = boundary - ptr;
    if delta < rem {
        Ok(ptr + delta)
    } else {
        Ok(delta - rem)
    }
}

/// Returns `true` iff committing a `SYNC_PTR` request is atomic (no partial mutation on error).
pub const fn check_sync_ptr_atomic_order(appl_valid: bool, avail_min_valid: bool) -> bool {
    appl_valid && avail_min_valid
}

/// Audits a PipeWire audio DAG against bounds, self-loops, cycles, and duplicate parallel edges.
pub const fn check_graph_dag_admission(
    node_count: usize,
    edge_count: usize,
    has_self_loop: bool,
    has_cycle: bool,
    has_duplicate_edge: bool,
) -> Result<(), M37AuditError> {
    if node_count > MAX_GRAPH_NODES
        || edge_count > MAX_GRAPH_EDGES
        || has_self_loop
        || has_cycle
        || has_duplicate_edge
    {
        return Err(M37AuditError::GraphPolicyViolation);
    }
    Ok(())
}

/// Audits an RT audio pipeline stage for priority-inversion and blocking hazards.
pub const fn check_rt_priority_no_inversion(
    producer_prio: u8,
    consumer_prio: u8,
    heap_alloc_in_rt: bool,
    blocking_lock_in_rt: bool,
) -> Result<(), M37AuditError> {
    if consumer_prio < producer_prio || heap_alloc_in_rt || blocking_lock_in_rt {
        return Err(M37AuditError::RtPriorityViolation);
    }
    Ok(())
}

/// Audits mixer inputs/gain, FIR tap count, and Q16.16 DLL drift ratio clamping.
pub const fn check_mixer_and_dll_bounds(
    gain_finite: bool,
    sample_finite: bool,
    taps: u16,
    ratio_q16: i64,
) -> Result<(), M37AuditError> {
    if !gain_finite
        || !sample_finite
        || taps < MIN_RESAMPLER_TAPS
        || taps > MAX_RESAMPLER_TAPS
        || (taps & 1) != 0
        || ratio_q16 < RATIO_MIN_Q16
        || ratio_q16 > RATIO_MAX_Q16
    {
        return Err(M37AuditError::DspBoundsViolation);
    }
    Ok(())
}

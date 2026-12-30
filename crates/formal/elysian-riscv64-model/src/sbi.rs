//! RISC-V Supervisor Binary Interface (SBI) v2.0 extension IDs, error codes,
//! HSM hart state machine, and deterministic dispatch model.

use crate::error::ModelError;

/// SBI v2.0 specification version encoding (`(2 << 24) | 0`).
pub const SBI_SPEC_VERSION_2_0: u64 = 2u64 << 24;

/// Maximum number of harts modeled in `SbiModelState`.
pub const MAX_SBI_HARTS: usize = 64;

/// Base extension ID (`0x10`).
pub const EID_BASE: u64 = 0x10;
/// Timer extension ID (`"TIME"`).
pub const EID_TIME: u64 = 0x5449_4d45;
/// IPI extension ID (`"sPI"`).
pub const EID_IPI: u64 = 0x0073_5049;
/// Remote fence extension ID (`"RFNC"`).
pub const EID_RFENCE: u64 = 0x5246_4e43;
/// Hart State Management extension ID (`"HSM"`).
pub const EID_HSM: u64 = 0x0048_534d;
/// System Reset extension ID (`"SRST"`).
pub const EID_SRST: u64 = 0x5352_5354;
/// Performance Monitoring Unit extension ID (`"PMU"`).
pub const EID_PMU: u64 = 0x0050_4d55;
/// Debug Console extension ID (`"DBCN"`).
pub const EID_DBCN: u64 = 0x4442_434e;
/// System Suspend extension ID (`"SUSP"`).
pub const EID_SUSP: u64 = 0x5355_5350;
/// Collaborative Processor Performance Control extension ID (`"CPPC"`).
pub const EID_CPPC: u64 = 0x4350_5043;
/// Steal-time Accounting extension ID (`"STA"`).
pub const EID_STA: u64 = 0x0053_5441;

/// SBI success return code.
pub const SBI_SUCCESS: i64 = 0;
/// SBI generic failure error code.
pub const SBI_ERR_FAILED: i64 = -1;
/// SBI extension or function not supported.
pub const SBI_ERR_NOT_SUPPORTED: i64 = -2;
/// SBI invalid parameter.
pub const SBI_ERR_INVALID_PARAM: i64 = -3;
/// SBI operation denied.
pub const SBI_ERR_DENIED: i64 = -4;
/// SBI invalid address.
pub const SBI_ERR_INVALID_ADDRESS: i64 = -5;
/// SBI resource already available.
pub const SBI_ERR_ALREADY_AVAILABLE: i64 = -6;
/// SBI hart already started.
pub const SBI_ERR_ALREADY_STARTED: i64 = -7;
/// SBI hart already stopped.
pub const SBI_ERR_ALREADY_STOPPED: i64 = -8;
/// SBI shared memory not available.
pub const SBI_ERR_NO_SHMEM: i64 = -9;

/// SBI HSM hart lifecycle states (v2.0 spec values).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub enum HsmHartState {
    /// Hart physically executing in supervisor mode.
    Started = 0,
    /// Hart stopped and available for `hart_start`.
    Stopped = 1,
    /// Transitioning from `Stopped` to `Started`.
    StartPending = 2,
    /// Transitioning from `Started` to `Stopped`.
    StopPending = 3,
    /// Hart in platform suspend state.
    Suspended = 4,
    /// Transitioning to `Suspended`.
    SuspendPending = 5,
    /// Resuming from `Suspended`.
    ResumePending = 6,
}

/// SBI v2.0 return pair (`a0 = error`, `a1 = value`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SbiRet {
    /// Error code (`0` on success, negative on error).
    pub error: i64,
    /// Return value.
    pub value: u64,
}

impl SbiRet {
    /// Constructs a successful SBI return pair.
    pub const fn ok(value: u64) -> Self {
        Self {
            error: SBI_SUCCESS,
            value,
        }
    }

    /// Constructs an error SBI return pair with `value = 0`.
    pub const fn err(error: i64) -> Self {
        Self { error, value: 0 }
    }
}

/// Decoded SBI `ecall` register request (`a7 = eid`, `a6 = fid`, `a0..a5`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SbiCall {
    /// Extension ID (`a7`).
    pub eid: u64,
    /// Function ID (`a6`).
    pub fid: u64,
    /// Argument registers (`a0..a5`).
    pub args: [u64; 6],
}

/// Deterministic SBI v2.0 firmware model state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SbiModelState {
    /// Number of valid harts (`1..=MAX_SBI_HARTS`).
    pub hart_count: usize,
    /// Per-hart HSM state.
    pub hart_states: [HsmHartState; MAX_SBI_HARTS],
    /// Per-hart programmed timer deadline (`mtimecmp`).
    pub timers: [u64; MAX_SBI_HARTS],
    /// Per-hart pending supervisor software interrupt bit.
    pub pending_ipi: [bool; MAX_SBI_HARTS],
    /// Last system reset `(reset_type, reset_reason)` if requested.
    pub last_reset: Option<(u32, u32)>,
}

impl SbiModelState {
    /// Initializes an SBI state with `hart_count` harts and hart 0 started.
    pub const fn new(hart_count: usize) -> Result<Self, ModelError> {
        if hart_count == 0 || hart_count > MAX_SBI_HARTS {
            return Err(ModelError::InvalidSbiCall);
        }
        let mut hart_states = [HsmHartState::Stopped; MAX_SBI_HARTS];
        hart_states[0] = HsmHartState::Started;
        Ok(Self {
            hart_count,
            hart_states,
            timers: [u64::MAX; MAX_SBI_HARTS],
            pending_ipi: [false; MAX_SBI_HARTS],
            last_reset: None,
        })
    }

    const fn is_supported_ext(eid: u64) -> bool {
        matches!(
            eid,
            EID_BASE | EID_TIME | EID_IPI | EID_RFENCE | EID_HSM | EID_SRST
        )
    }
}

/// Dispatches an SBI v2.0 call made by `caller_hart`.
pub fn dispatch_sbi(
    state: &mut SbiModelState,
    caller_hart: usize,
    call: SbiCall,
) -> Result<SbiRet, ModelError> {
    if caller_hart >= state.hart_count || state.hart_count > MAX_SBI_HARTS {
        return Err(ModelError::InvalidSbiCall);
    }
    let ret = match call.eid {
        EID_BASE => match call.fid {
            0 => SbiRet::ok(SBI_SPEC_VERSION_2_0),
            1 => SbiRet::ok(0x454c_5953), // Elysia clean-room model impl ID.
            2 => SbiRet::ok(1),
            3 => SbiRet::ok(if SbiModelState::is_supported_ext(call.args[0]) {
                1
            } else {
                0
            }),
            4..=6 => SbiRet::ok(0),
            _ => SbiRet::err(SBI_ERR_NOT_SUPPORTED),
        },
        EID_TIME => match call.fid {
            0 => {
                state.timers[caller_hart] = call.args[0];
                SbiRet::ok(0)
            }
            _ => SbiRet::err(SBI_ERR_NOT_SUPPORTED),
        },
        EID_IPI => match call.fid {
            0 => {
                let hart_mask = call.args[0];
                let mask_base = call.args[1];
                if mask_base != u64::MAX {
                    let base = usize::try_from(mask_base).unwrap_or(MAX_SBI_HARTS);
                    for bit in 0..64usize {
                        if ((hart_mask >> bit) & 1) == 0 {
                            continue;
                        }
                        if let Some(target) = base.checked_add(bit) {
                            if target >= state.hart_count {
                                return Ok(SbiRet::err(SBI_ERR_INVALID_PARAM));
                            }
                            state.pending_ipi[target] = true;
                        } else {
                            return Ok(SbiRet::err(SBI_ERR_INVALID_PARAM));
                        }
                    }
                } else {
                    for h in 0..state.hart_count {
                        state.pending_ipi[h] = true;
                    }
                }
                SbiRet::ok(0)
            }
            _ => SbiRet::err(SBI_ERR_NOT_SUPPORTED),
        },
        EID_RFENCE => match call.fid {
            0..=6 => SbiRet::ok(0),
            _ => SbiRet::err(SBI_ERR_NOT_SUPPORTED),
        },
        EID_HSM => match call.fid {
            0 => {
                let Ok(target) = usize::try_from(call.args[0]) else {
                    return Ok(SbiRet::err(SBI_ERR_INVALID_PARAM));
                };
                let start_addr = call.args[1];
                if target >= state.hart_count {
                    return Ok(SbiRet::err(SBI_ERR_INVALID_PARAM));
                }
                if (start_addr & 1) != 0 {
                    return Ok(SbiRet::err(SBI_ERR_INVALID_ADDRESS));
                }
                if state.hart_states[target] != HsmHartState::Stopped {
                    return Ok(SbiRet::err(SBI_ERR_ALREADY_AVAILABLE));
                }
                state.hart_states[target] = HsmHartState::Started;
                SbiRet::ok(0)
            }
            1 => {
                if state.hart_states[caller_hart] == HsmHartState::Stopped {
                    return Ok(SbiRet::err(SBI_ERR_ALREADY_STOPPED));
                }
                state.hart_states[caller_hart] = HsmHartState::Stopped;
                SbiRet::ok(0)
            }
            2 => {
                let Ok(target) = usize::try_from(call.args[0]) else {
                    return Ok(SbiRet::err(SBI_ERR_INVALID_PARAM));
                };
                if target >= state.hart_count {
                    return Ok(SbiRet::err(SBI_ERR_INVALID_PARAM));
                }
                SbiRet::ok(state.hart_states[target] as u64)
            }
            _ => SbiRet::err(SBI_ERR_NOT_SUPPORTED),
        },
        EID_SRST => match call.fid {
            0 => {
                let Ok(reset_type) = u32::try_from(call.args[0]) else {
                    return Ok(SbiRet::err(SBI_ERR_INVALID_PARAM));
                };
                let Ok(reset_reason) = u32::try_from(call.args[1]) else {
                    return Ok(SbiRet::err(SBI_ERR_INVALID_PARAM));
                };
                if reset_type > 2 || reset_reason > 1 {
                    return Ok(SbiRet::err(SBI_ERR_INVALID_PARAM));
                }
                state.last_reset = Some((reset_type, reset_reason));
                SbiRet::ok(0)
            }
            _ => SbiRet::err(SBI_ERR_NOT_SUPPORTED),
        },
        _ => SbiRet::err(SBI_ERR_NOT_SUPPORTED),
    };
    Ok(ret)
}

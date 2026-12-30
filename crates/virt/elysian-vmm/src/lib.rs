//! Pure-safe Cloud Hypervisor VMM backend (`M46.5`, `DAB-1947`).
//!
//! Composes `elysian-vmm-nvme`, `elysian-vmm-faultblk`, `elysian-vmm-seedfat`,
//! and `elysian-vmm-usernet` behind a single-word atomic lifecycle state machine
//! and an authenticated Unix-socket RPC control server for hot-unplug,
//! surprise-pull, `0xFFFF_FFFF` MMIO poison injection, and power-cut replay.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod adapter;
pub mod backend;
pub mod devices;
pub mod lifecycle;
pub mod machine;
pub mod rpc;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use adapter::{FaultBlkBackendAdapter, map_faultblk_error};
pub use backend::{
    DENIED_PATH_PREFIXES, DENIED_PCI_IDS, MAX_RPC_SOCKET_BYTES, MIN_MEMORY_MIB, MIN_VCPUS,
    MIN_VSOCK_CID, VmmBackend, VmmConfig, VmmConfigError, is_allowed_pci_id, is_safe_abs_path,
    is_safe_rpc_socket_path, render_manifest,
};
pub use devices::{
    DEFAULT_DEBUG_EXIT_PORT, DEFAULT_VHOST_VSOCK_DEV, DeviceError, FileBlockDisk, IsaDebugExit,
    MAX_PFLASH_BYTES, MAX_SERIAL_RING_BYTES, MAX_SWTPM_FRAME_BYTES, PflashStore, SerialConsole,
    SwtpmChannel, UsernetLoopbackBridge, VhostVsockConfig,
};
pub use lifecycle::{AtomicVmmState, MAX_AUTH_FAILURES, VmmPhase, VmmStateSnapshot};
pub use machine::ElysianVmm;
pub use rpc::{
    MAX_RPC_LINE_BYTES, RPC_TOKEN_BYTES, RPC_TOKEN_HEX_LEN, RpcAuthPolicy, RpcCommand, RpcError,
    RpcRequest, RpcResponse, RpcServer, constant_time_eq, decode_hex_token,
    load_seed_authorized_keys,
};

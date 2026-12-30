//! Pure-safe `#![no_std]` (`+ alloc`) NFSv4.2 and `NFSoRDMA`/`uverbs0`
//! transport validation harness for `Host <-> L1 <-> L2` storage paths
//! (`DAB-1490`, `M30.4`).
//!
//! Aligns with Elysia's `crates/fs/fs-nfs` (`NFSv4.2`, `SQUASH_NOBODY_ID = 65534`)
//! and `/dev/infiniband/uverbs0` (`DAB-375`) invariants, and composes directly
//! with [`elysian_nested_virt_oracle`].

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod export;
pub mod rdma_transport;
pub mod topology;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use export::{
    ALLOWED_EXPORT_PREFIX, MAX_EXPORT_PATH_LEN, NFS_MINOR_V4_2, NFS_RDMA_DEFAULT_PORT, NFS_V4,
    NfsExportSpec, NfsStateId, SQUASH_NOBODY_ID, SquashMode, squash_credentials,
    validate_export_spec, validate_stateid,
};
pub use rdma_transport::{
    MAX_MR_BYTES, MAX_RPCRDMA_CHUNKS, MAX_RPCRDMA_CREDITS, MAX_RPCRDMA_MSG_BYTES, RPCRDMA_VERSION,
    RdmaBackendKind, RdmaMemoryRegion, RpcrdmaHeader, validate_mr_access,
    validate_rdma_mmio_sample, validate_rpcrdma_header,
};
pub use topology::{
    AtomicTransportFence, HopLayer, MAX_ACTIVE_RPCS, REVOKE_BIT, TransportError, validate_hop_path,
};

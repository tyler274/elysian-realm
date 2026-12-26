//! `NFSoRDMA` (`rpcrdma`, RFC 8166) header validation and `/dev/infiniband/uverbs0`
//! (`DAB-375`) memory-region/rkey bounds checks (`DAB-1490`).

use elysian_nested_virt_oracle::check_nested_mmio_read_u64;

use crate::topology::TransportError;

/// RFC 8166 `rpcrdma` wire protocol version (`1`).
pub const RPCRDMA_VERSION: u32 = 1;
/// Maximum allowed `rpcrdma` flow-control credits per connection.
pub const MAX_RPCRDMA_CREDITS: u32 = 64;
/// Maximum read or write chunk descriptors allowed per `rpcrdma` message.
pub const MAX_RPCRDMA_CHUNKS: u32 = 16;
/// Maximum `rpcrdma` payload size (1 MiB).
pub const MAX_RPCRDMA_MSG_BYTES: u64 = 1_048_576;
/// Maximum single RDMA memory region length permitted in the lab (256 MiB).
pub const MAX_MR_BYTES: u64 = 256 * 1024 * 1024;

/// RDMA transport backend selection for `Host <-> L1 <-> L2` storage testing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RdmaBackendKind {
    /// Linux SoftRoCE (`rdma_rxe`) software RoCEv2 device.
    SoftRoceRxe,
    /// Linux SoftiWARP (`siw`) software iWARP device.
    SoftIiwarpSiw,
    /// In-process pure-safe virtual RDMA loopback bridge (`uverbs0` contract).
    VirtualRdmaBridge,
    /// Physical hardware RNIC (requires bare-metal NIC, `[hardware-blocked: DAB-638]`).
    HardwareRnic,
}

/// Decoded RFC 8166 `rpcrdma` framing header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RpcrdmaHeader {
    /// Wire version (must equal `RPCRDMA_VERSION`).
    pub version: u32,
    /// Flow-control credits (`1..=MAX_RPCRDMA_CREDITS`).
    pub credits: u32,
    /// Number of read chunk list entries (`<= MAX_RPCRDMA_CHUNKS`).
    pub read_chunks: u32,
    /// Number of write chunk list entries (`<= MAX_RPCRDMA_CHUNKS`).
    pub write_chunks: u32,
    /// Total RPC message payload length (`1..=MAX_RPCRDMA_MSG_BYTES`).
    pub msg_len: u64,
}

/// Registered RDMA memory region descriptor mirroring `uverbs0` MR invariants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RdmaMemoryRegion {
    /// Owning protection domain identifier.
    pub pd_id: u32,
    /// Local access key.
    pub lkey: u32,
    /// Remote access key (`0` and `u32::MAX` are invalid/poisoned).
    pub rkey: u32,
    /// Base IOVA of the registered region.
    pub iova: u64,
    /// Byte length of the registered region (`1..=MAX_MR_BYTES`).
    pub len: u64,
    /// True once revoked/deregistered (prevents remote UAF).
    pub revoked: bool,
}

/// Validates an RFC 8166 `rpcrdma` message header before dispatching to `fs-nfs`.
pub const fn validate_rpcrdma_header(header: RpcrdmaHeader) -> Result<(), TransportError> {
    if header.version != RPCRDMA_VERSION {
        return Err(TransportError::UnsupportedRdmaVersion);
    }
    if header.credits == 0 || header.credits > MAX_RPCRDMA_CREDITS {
        return Err(TransportError::InvalidRdmaCredits);
    }
    if header.read_chunks > MAX_RPCRDMA_CHUNKS || header.write_chunks > MAX_RPCRDMA_CHUNKS {
        return Err(TransportError::TooManyRdmaChunks);
    }
    if header.msg_len == 0 || header.msg_len > MAX_RPCRDMA_MSG_BYTES {
        return Err(TransportError::RdmaMessageTooLarge);
    }
    Ok(())
}

/// Validates a remote RDMA read/write request against a registered [`RdmaMemoryRegion`].
///
/// Prevents revoked-MR UAF, cross-PD access, forged/poison rkeys, integer
/// overflow, and out-of-bounds IOVA accesses.
pub const fn validate_mr_access(
    mr: RdmaMemoryRegion,
    caller_pd_id: u32,
    presented_rkey: u32,
    req_iova: u64,
    req_len: u64,
) -> Result<(), TransportError> {
    if mr.revoked {
        return Err(TransportError::MrRevoked);
    }
    if caller_pd_id != mr.pd_id {
        return Err(TransportError::CrossDomainAccess);
    }
    if mr.rkey == 0 || mr.rkey == u32::MAX || presented_rkey != mr.rkey {
        return Err(TransportError::InvalidRkey);
    }
    if mr.iova == u64::MAX || req_iova == u64::MAX {
        return Err(TransportError::IovaOutOfBounds);
    }
    if mr.len == 0 || mr.len > MAX_MR_BYTES || req_len == 0 || req_len > MAX_MR_BYTES {
        return Err(TransportError::IovaOutOfBounds);
    }
    let mr_end = match mr.iova.checked_add(mr.len) {
        Some(v) => v,
        None => return Err(TransportError::IovaOutOfBounds),
    };
    let req_end = match req_iova.checked_add(req_len) {
        Some(v) => v,
        None => return Err(TransportError::IovaOutOfBounds),
    };
    if req_iova < mr.iova || req_end > mr_end {
        return Err(TransportError::IovaOutOfBounds);
    }
    Ok(())
}

/// Rejects all-ones MMIO poison reads by delegating directly to
/// [`elysian_nested_virt_oracle::check_nested_mmio_read_u64`].
pub const fn validate_rdma_mmio_sample(sample: u64) -> Result<u64, TransportError> {
    match check_nested_mmio_read_u64(sample) {
        Ok(v) => Ok(v),
        Err(e) => Err(TransportError::OracleRejected(e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use elysian_nested_virt_oracle::{MMIO_POISON_64, OracleError};

    #[test]
    fn rpcrdma_header_and_mr_bounds_fail_closed() {
        let ok_hdr = RpcrdmaHeader {
            version: RPCRDMA_VERSION,
            credits: 16,
            read_chunks: 2,
            write_chunks: 1,
            msg_len: 4096,
        };
        assert_eq!(validate_rpcrdma_header(ok_hdr), Ok(()));
        assert_eq!(
            validate_rpcrdma_header(RpcrdmaHeader {
                version: 2,
                ..ok_hdr
            }),
            Err(TransportError::UnsupportedRdmaVersion)
        );
        assert_eq!(
            validate_rpcrdma_header(RpcrdmaHeader {
                credits: 0,
                ..ok_hdr
            }),
            Err(TransportError::InvalidRdmaCredits)
        );
        assert_eq!(
            validate_rpcrdma_header(RpcrdmaHeader {
                read_chunks: MAX_RPCRDMA_CHUNKS + 1,
                ..ok_hdr
            }),
            Err(TransportError::TooManyRdmaChunks)
        );
        assert_eq!(
            validate_rpcrdma_header(RpcrdmaHeader {
                msg_len: MAX_RPCRDMA_MSG_BYTES + 1,
                ..ok_hdr
            }),
            Err(TransportError::RdmaMessageTooLarge)
        );

        let mr = RdmaMemoryRegion {
            pd_id: 7,
            lkey: 0x1001,
            rkey: 0x2002,
            iova: 0x1000_0000,
            len: 0x4000,
            revoked: false,
        };
        assert_eq!(validate_mr_access(mr, 7, 0x2002, 0x1000_1000, 4096), Ok(()));
        assert_eq!(
            validate_mr_access(
                RdmaMemoryRegion {
                    revoked: true,
                    ..mr
                },
                7,
                0x2002,
                0x1000_1000,
                4096
            ),
            Err(TransportError::MrRevoked)
        );
        assert_eq!(
            validate_mr_access(mr, 8, 0x2002, 0x1000_1000, 4096),
            Err(TransportError::CrossDomainAccess)
        );
        assert_eq!(
            validate_mr_access(mr, 7, 0xDEAD, 0x1000_1000, 4096),
            Err(TransportError::InvalidRkey)
        );
        assert_eq!(
            validate_mr_access(mr, 7, 0x2002, 0x1000_3000, 0x2000),
            Err(TransportError::IovaOutOfBounds)
        );
        assert_eq!(
            validate_mr_access(mr, 7, 0x2002, u64::MAX - 4, 16),
            Err(TransportError::IovaOutOfBounds)
        );
        assert_eq!(
            validate_rdma_mmio_sample(MMIO_POISON_64),
            Err(TransportError::OracleRejected(OracleError::MmioPoison))
        );
    }
}

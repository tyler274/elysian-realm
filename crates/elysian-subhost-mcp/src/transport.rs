//! Transport policy and bounded length-prefixed framing for `stdio`, `vsock`,
//! and Unix domain sockets (`DAB-1477`).

use alloc::vec::Vec;

use crate::protocol::BridgeError;

/// Maximum serialized MCP frame payload size (64 KiB).
pub const MAX_FRAME_BYTES: usize = 65_536;

/// Length of the big-endian frame header prefix (bytes).
pub const FRAME_HEADER_BYTES: usize = 4;

/// `VMADDR_CID_HYPERVISOR` (never used as an L1 sub-host peer).
pub const VSOCK_CID_HYPERVISOR: u32 = 0;
/// `VMADDR_CID_LOCAL` (loopback rejected for host-to-guest isolation).
pub const VSOCK_CID_LOCAL: u32 = 1;
/// `VMADDR_CID_HOST` (valid only when connecting from L1 back to the host).
pub const VSOCK_CID_HOST: u32 = 2;
/// Minimum valid guest CID for an L1/L2 sub-host.
pub const VSOCK_MIN_GUEST_CID: u32 = 3;
/// `VMADDR_CID_ANY` (wildcard always rejected).
pub const VSOCK_CID_ANY: u32 = u32::MAX;

/// Minimum allowed vsock port (disallows privileged ports `< 1024`).
pub const VSOCK_PORT_MIN: u32 = 1024;
/// Maximum allowed vsock port (`u16::MAX`).
pub const VSOCK_PORT_MAX: u32 = 65_535;

/// Required directory prefix for Unix domain sockets used by the bridge.
pub const ALLOWED_UDS_PREFIX: &str = "/run/elysian-subhost/";
/// Safe maximum byte length for Linux `sockaddr_un.sun_path` (excluding NUL).
pub const MAX_UDS_PATH_LEN: usize = 107;

/// Transport channel connecting a caller to the L1 sub-host MCP bridge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportKind {
    /// Inherited stdin/stdout pipe (for local Antigravity stdio MCP launch).
    Stdio,
    /// `AF_VSOCK` guest/host channel with explicit CID and non-privileged port.
    Vsock {
        /// Peer vsock context identifier.
        cid: u32,
        /// Non-privileged port in `1024..=65535`.
        port: u32,
    },
    /// Unix domain socket strictly inside `/run/elysian-subhost/`.
    UnixSocket,
}

/// Validates transport addressing and Unix socket path confinement.
///
/// Server binders creating a [`TransportKind::UnixSocket`] listener must enforce
/// owner-only permissions (`0700` on `/run/elysian-subhost/`, `0600` on the socket).
pub fn validate_transport(kind: &TransportKind, uds_path: Option<&str>) -> Result<(), BridgeError> {
    match kind {
        TransportKind::Stdio => {
            if uds_path.is_some() {
                return Err(BridgeError::InvalidTransport);
            }
            Ok(())
        }
        TransportKind::Vsock { cid, port } => {
            if uds_path.is_some() {
                return Err(BridgeError::InvalidTransport);
            }
            if *cid < VSOCK_MIN_GUEST_CID || *cid == VSOCK_CID_ANY {
                return Err(BridgeError::InvalidTransport);
            }
            if *port < VSOCK_PORT_MIN || *port > VSOCK_PORT_MAX {
                return Err(BridgeError::InvalidTransport);
            }
            Ok(())
        }
        TransportKind::UnixSocket => {
            let Some(path) = uds_path else {
                return Err(BridgeError::InvalidTransport);
            };
            if path.is_empty() || path.len() > MAX_UDS_PATH_LEN {
                return Err(BridgeError::InvalidTransport);
            }
            if path.bytes().any(|b| b < 0x20 || b == 0x7F || b == b'\\') {
                return Err(BridgeError::InvalidTransport);
            }
            if !path.starts_with(ALLOWED_UDS_PREFIX) {
                return Err(BridgeError::ForbiddenPath);
            }
            if path == ALLOWED_UDS_PREFIX || path.ends_with('/') {
                return Err(BridgeError::InvalidTransport);
            }
            let suffix = &path[ALLOWED_UDS_PREFIX.len()..];
            for seg in suffix.split('/') {
                if seg == ".." {
                    return Err(BridgeError::ForbiddenPath);
                }
                if seg.is_empty() || seg == "." {
                    return Err(BridgeError::InvalidTransport);
                }
            }
            Ok(())
        }
    }
}

/// Encodes `payload` with a 4-byte big-endian length prefix.
pub fn encode_frame(payload: &[u8]) -> Result<Vec<u8>, BridgeError> {
    if payload.is_empty() || payload.len() > MAX_FRAME_BYTES {
        return Err(BridgeError::FrameTooLarge);
    }
    let len_u32 = u32::try_from(payload.len()).map_err(|_| BridgeError::FrameTooLarge)?;
    let total = FRAME_HEADER_BYTES
        .checked_add(payload.len())
        .ok_or(BridgeError::FrameTooLarge)?;
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&len_u32.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Decodes a single length-prefixed frame from `buf`, returning `(payload, consumed_bytes)`.
pub fn decode_frame(buf: &[u8]) -> Result<(&[u8], usize), BridgeError> {
    if buf.len() < FRAME_HEADER_BYTES {
        return Err(BridgeError::TruncatedFrame);
    }
    let len_u32 = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let payload_len = usize::try_from(len_u32).map_err(|_| BridgeError::FrameTooLarge)?;
    if payload_len == 0 || payload_len > MAX_FRAME_BYTES {
        return Err(BridgeError::FrameTooLarge);
    }
    let total = FRAME_HEADER_BYTES
        .checked_add(payload_len)
        .ok_or(BridgeError::FrameTooLarge)?;
    if buf.len() < total {
        return Err(BridgeError::TruncatedFrame);
    }
    Ok((&buf[FRAME_HEADER_BYTES..total], total))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transport_validation_enforces_cid_port_and_uds_prefix() {
        assert_eq!(validate_transport(&TransportKind::Stdio, None), Ok(()));
        assert_eq!(
            validate_transport(&TransportKind::Stdio, Some("/run/elysian-subhost/a.sock")),
            Err(BridgeError::InvalidTransport)
        );
        assert_eq!(
            validate_transport(&TransportKind::Vsock { cid: 3, port: 5000 }, None),
            Ok(())
        );
        for bad_cid in [
            VSOCK_CID_HYPERVISOR,
            VSOCK_CID_LOCAL,
            VSOCK_CID_HOST,
            VSOCK_CID_ANY,
        ] {
            assert_eq!(
                validate_transport(
                    &TransportKind::Vsock {
                        cid: bad_cid,
                        port: 5000
                    },
                    None
                ),
                Err(BridgeError::InvalidTransport)
            );
        }
        assert_eq!(
            validate_transport(&TransportKind::Vsock { cid: 3, port: 80 }, None),
            Err(BridgeError::InvalidTransport)
        );
        assert_eq!(
            validate_transport(
                &TransportKind::Vsock {
                    cid: 3,
                    port: 70_000
                },
                None
            ),
            Err(BridgeError::InvalidTransport)
        );
        assert_eq!(
            validate_transport(
                &TransportKind::UnixSocket,
                Some("/run/elysian-subhost/mcp.sock")
            ),
            Ok(())
        );
        assert_eq!(
            validate_transport(&TransportKind::UnixSocket, Some("/tmp/mcp.sock")),
            Err(BridgeError::ForbiddenPath)
        );
        assert_eq!(
            validate_transport(
                &TransportKind::UnixSocket,
                Some("/run/elysian-subhost/../mcp.sock")
            ),
            Err(BridgeError::ForbiddenPath)
        );
        assert_eq!(
            validate_transport(
                &TransportKind::UnixSocket,
                Some("/run/elysian-subhost/./mcp.sock")
            ),
            Err(BridgeError::InvalidTransport)
        );
        assert_eq!(
            validate_transport(
                &TransportKind::UnixSocket,
                Some("/run/elysian-subhost//mcp.sock")
            ),
            Err(BridgeError::InvalidTransport)
        );
        assert_eq!(
            validate_transport(
                &TransportKind::UnixSocket,
                Some("/run/elysian-subhost/mcp.sock/")
            ),
            Err(BridgeError::InvalidTransport)
        );
        assert_eq!(
            validate_transport(
                &TransportKind::UnixSocket,
                Some("/run/elysian-subhost/mcp\nsock")
            ),
            Err(BridgeError::InvalidTransport)
        );
    }

    #[test]
    fn frame_roundtrip_and_bounds() {
        let encoded = encode_frame(b"{\"jsonrpc\":\"2.0\"}").unwrap();
        let (decoded, consumed) = decode_frame(&encoded).unwrap();
        assert_eq!(decoded, b"{\"jsonrpc\":\"2.0\"}");
        assert_eq!(consumed, encoded.len());

        assert_eq!(encode_frame(b""), Err(BridgeError::FrameTooLarge));
        assert_eq!(decode_frame(&[0, 0, 0]), Err(BridgeError::TruncatedFrame));
        assert_eq!(decode_frame(&[0, 0, 0, 0]), Err(BridgeError::FrameTooLarge));
        assert_eq!(
            decode_frame(&[0x00, 0x01, 0x00, 0x01, b'x']),
            Err(BridgeError::FrameTooLarge)
        );
        assert_eq!(
            decode_frame(&[0, 0, 0, 5, b'a', b'b']),
            Err(BridgeError::TruncatedFrame)
        );
    }
}

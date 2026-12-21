//! Pure-safe (`#![forbid(unsafe_code)]`) Unix-domain socket framing transport for `capsudo`.
//!
//! Uses `std::os::unix::net::{UnixListener, UnixStream}` for real local socket
//! IPC carrying validated `CapsudoRequest` (`ECSD`) frames and explicit
//! [`OcapSocketResponse`] replies.
//!
//! Note: `SCM_RIGHTS` ancillary FD passing is intentionally NOT implemented via
//! raw `unsafe` here because `elysian-realm` enforces `[lints.rust] unsafe_code = "forbid"`
//! with zero direct `nix`/`rustix` dependency.

use crate::ocap::capsudo::{
    CapsudoCapability, CapsudoError, CapsudoRequest, is_clean_abs_path, validate_capsudo_request,
};
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};

/// Maximum wire frame size accepted on a `capsudo` Unix socket (`512 KiB`).
pub const MAX_OCAP_FRAME_BYTES: usize = 512 * 1024;

/// Structured reply returned by an `ocap` Unix-socket listener.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OcapSocketResponse {
    /// Request passed capability validation (`detail` carries a short non-secret note).
    Accepted { status_code: u8, detail: String },
    /// Request was denied fail-closed.
    Denied { detail: String },
}

impl OcapSocketResponse {
    /// Encode response frame (`status_tag[1] | detail_len[2 LE] | detail`).
    pub fn encode(&self) -> Result<Vec<u8>, CapsudoError> {
        let (tag, detail) = match self {
            Self::Accepted { status_code, .. } if *status_code != 0 => {
                return Err(CapsudoError::InvalidFrame);
            }
            Self::Accepted { detail, .. } => (0u8, detail.as_str()),
            Self::Denied { detail } => (1u8, detail.as_str()),
        };
        if detail.len() > u16::MAX as usize {
            return Err(CapsudoError::InvalidFrame);
        }
        let mut out = Vec::with_capacity(3 + detail.len());
        out.push(tag);
        out.extend_from_slice(&(detail.len() as u16).to_le_bytes());
        out.extend_from_slice(detail.as_bytes());
        Ok(out)
    }

    /// Decode response frame strictly.
    pub fn decode(bytes: &[u8]) -> Result<Self, CapsudoError> {
        if bytes.len() < 3 {
            return Err(CapsudoError::InvalidFrame);
        }
        let tag = bytes[0];
        let len = u16::from_le_bytes([bytes[1], bytes[2]]) as usize;
        if bytes.len() != 3 + len {
            return Err(CapsudoError::InvalidFrame);
        }
        let detail = core::str::from_utf8(&bytes[3..])
            .map_err(|_| CapsudoError::InvalidFrame)?
            .to_string();
        match tag {
            0 => Ok(Self::Accepted {
                status_code: 0,
                detail,
            }),
            1 => Ok(Self::Denied { detail }),
            _ => Err(CapsudoError::InvalidFrame),
        }
    }
}

fn write_framed(stream: &mut impl Write, payload: &[u8]) -> Result<(), String> {
    if payload.len() > MAX_OCAP_FRAME_BYTES {
        return Err(format!(
            "ocap frame exceeds {MAX_OCAP_FRAME_BYTES} bytes ({})",
            payload.len()
        ));
    }
    let len = u32::try_from(payload.len()).map_err(|_| "ocap frame length overflow".to_string())?;
    stream
        .write_all(&len.to_le_bytes())
        .map_err(|e| format!("write frame length: {e}"))?;
    stream
        .write_all(payload)
        .map_err(|e| format!("write frame payload: {e}"))?;
    stream.flush().map_err(|e| format!("flush frame: {e}"))?;
    Ok(())
}

fn read_framed(stream: &mut impl Read) -> Result<Vec<u8>, String> {
    let mut len_buf = [0u8; 4];
    stream
        .read_exact(&mut len_buf)
        .map_err(|e| format!("read frame length: {e}"))?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > MAX_OCAP_FRAME_BYTES {
        return Err(format!("invalid ocap frame length: {len}"));
    }
    let mut buf = vec![0u8; len];
    stream
        .read_exact(&mut buf)
        .map_err(|e| format!("read frame payload: {e}"))?;
    Ok(buf)
}

/// Bind a local Unix-domain socket for `cap.socket_path` (must be clean absolute path).
#[cfg(unix)]
pub fn bind_ocap_listener(cap: &CapsudoCapability) -> Result<UnixListener, String> {
    cap.validate()
        .map_err(|e| format!("invalid capability: {e:?}"))?;
    if !is_clean_abs_path(&cap.socket_path) {
        return Err("invalid socket path".to_string());
    }
    UnixListener::bind(&cap.socket_path)
        .map_err(|e| format!("bind ocap socket `{}`: {e}", cap.socket_path))
}

/// Handle exactly one incoming request on `listener`, validating strictly against `cap`.
#[cfg(unix)]
pub fn serve_one_ocap_request(
    listener: &UnixListener,
    cap: &CapsudoCapability,
) -> Result<OcapSocketResponse, String> {
    let (mut stream, _addr) = listener
        .accept()
        .map_err(|e| format!("accept ocap socket: {e}"))?;
    let raw = read_framed(&mut stream)?;
    let response = match CapsudoRequest::decode(&raw) {
        Ok(req) => match validate_capsudo_request(cap, &req) {
            Ok(()) => OcapSocketResponse::Accepted {
                status_code: 0,
                detail: format!("validated {} ({} arg(s))", req.executable, req.args.len()),
            },
            Err(err) => OcapSocketResponse::Denied {
                detail: format!("{err:?}"),
            },
        },
        Err(err) => OcapSocketResponse::Denied {
            detail: format!("{err:?}"),
        },
    };
    let enc = response
        .encode()
        .map_err(|e| format!("encode response: {e:?}"))?;
    write_framed(&mut stream, &enc)?;
    Ok(response)
}

/// Validate `req` locally, send it over `cap.socket_path`, and decode the listener reply.
#[cfg(unix)]
pub fn send_ocap_request(
    cap: &CapsudoCapability,
    req: &CapsudoRequest,
) -> Result<OcapSocketResponse, String> {
    validate_capsudo_request(cap, req).map_err(|e| format!("capability denied request: {e:?}"))?;
    let frame = req
        .encode()
        .map_err(|e| format!("encode ocap request: {e:?}"))?;
    let mut stream = UnixStream::connect(&cap.socket_path)
        .map_err(|e| format!("connect ocap socket `{}`: {e}", cap.socket_path))?;
    write_framed(&mut stream, &frame)?;
    let reply = read_framed(&mut stream)?;
    OcapSocketResponse::decode(&reply).map_err(|e| format!("decode ocap response: {e:?}"))
}

//! Bounded recursive SPA-Pod serializer and deserializer (`8`-byte aligned).

use alloc::string::String;
use alloc::vec::Vec;

use crate::header::ProtoError;

/// Maximum permitted recursive nesting depth for SPA-Pod containers.
pub const MAX_POD_DEPTH: usize = 16;
/// Maximum byte length of a single encoded SPA-Pod buffer.
pub const MAX_POD_BYTES: usize = 65_536;
/// Wire alignment granularity required by SPA-Pod.
pub const POD_ALIGN: usize = 8;

/// SPA-Pod type discriminant tags.
pub const POD_TYPE_NONE: u32 = 1;
/// Boolean value (`0` or `1` stored as `u32`).
pub const POD_TYPE_BOOL: u32 = 2;
/// Numeric identifier (`u32`).
pub const POD_TYPE_ID: u32 = 3;
/// Signed 32-bit integer.
pub const POD_TYPE_INT: u32 = 4;
/// Signed 64-bit integer.
pub const POD_TYPE_LONG: u32 = 5;
/// 32-bit IEEE 754 float (stored as raw bits for deterministic equality).
pub const POD_TYPE_FLOAT: u32 = 6;
/// NUL-terminated UTF-8 string.
pub const POD_TYPE_STRING: u32 = 8;
/// Raw opaque byte array.
pub const POD_TYPE_BYTES: u32 = 9;
/// Ordered heterogeneous container.
pub const POD_TYPE_STRUCT: u32 = 14;
/// Keyed property container (`(object_type, object_id, [(key, value)])`).
pub const POD_TYPE_OBJECT: u32 = 15;

/// Clean-room typed representation of a bounded SPA-Pod value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SpaPod {
    /// Empty unit pod.
    None,
    /// Boolean pod.
    Bool(bool),
    /// Enumerated ID pod.
    Id(u32),
    /// Signed 32-bit integer pod.
    Int(i32),
    /// Signed 64-bit integer pod.
    Long(i64),
    /// IEEE 754 `f32` represented via raw `u32` bits.
    FloatBits(u32),
    /// UTF-8 string pod (excluding wire NUL terminator).
    String(String),
    /// Opaque byte slice pod.
    Bytes(Vec<u8>),
    /// Heterogeneous sequence of child pods.
    Struct(Vec<SpaPod>),
    /// Keyed object pod with `(object_type, object_id, properties)`.
    Object {
        /// Object class ID.
        object_type: u32,
        /// Object instance/param ID.
        object_id: u32,
        /// Ordered `(key, flags, value)` property entries.
        props: Vec<(u32, u32, SpaPod)>,
    },
}

/// Rounds `len` up to the next multiple of [`POD_ALIGN`] using checked arithmetic.
pub const fn align8(len: usize) -> Result<usize, ProtoError> {
    match len.checked_add(POD_ALIGN - 1) {
        Some(v) => Ok(v & !(POD_ALIGN - 1)),
        None => Err(ProtoError::Overflow),
    }
}

fn push_pad(out: &mut Vec<u8>, payload_len: usize) -> Result<(), ProtoError> {
    let padded = align8(payload_len)?;
    let pad = padded - payload_len;
    for _ in 0..pad {
        out.push(0);
    }
    Ok(())
}

fn check_size(out: &[u8]) -> Result<(), ProtoError> {
    if out.len() > MAX_POD_BYTES {
        return Err(ProtoError::MessageTooLarge);
    }
    Ok(())
}

fn encode_inner(pod: &SpaPod, depth: usize, out: &mut Vec<u8>) -> Result<(), ProtoError> {
    if depth > MAX_POD_DEPTH {
        return Err(ProtoError::PodDepthExceeded);
    }
    match pod {
        SpaPod::None => {
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&POD_TYPE_NONE.to_le_bytes());
        }
        SpaPod::Bool(b) => {
            out.extend_from_slice(&4u32.to_le_bytes());
            out.extend_from_slice(&POD_TYPE_BOOL.to_le_bytes());
            out.extend_from_slice(&(*b as u32).to_le_bytes());
            push_pad(out, 4)?;
        }
        SpaPod::Id(v) => {
            out.extend_from_slice(&4u32.to_le_bytes());
            out.extend_from_slice(&POD_TYPE_ID.to_le_bytes());
            out.extend_from_slice(&v.to_le_bytes());
            push_pad(out, 4)?;
        }
        SpaPod::Int(v) => {
            out.extend_from_slice(&4u32.to_le_bytes());
            out.extend_from_slice(&POD_TYPE_INT.to_le_bytes());
            out.extend_from_slice(&v.to_le_bytes());
            push_pad(out, 4)?;
        }
        SpaPod::Long(v) => {
            out.extend_from_slice(&8u32.to_le_bytes());
            out.extend_from_slice(&POD_TYPE_LONG.to_le_bytes());
            out.extend_from_slice(&v.to_le_bytes());
        }
        SpaPod::FloatBits(bits) => {
            out.extend_from_slice(&4u32.to_le_bytes());
            out.extend_from_slice(&POD_TYPE_FLOAT.to_le_bytes());
            out.extend_from_slice(&bits.to_le_bytes());
            push_pad(out, 4)?;
        }
        SpaPod::String(s) => {
            if s.as_bytes().contains(&0) {
                return Err(ProtoError::MalformedPod);
            }
            let len = s.len().checked_add(1).ok_or(ProtoError::Overflow)?;
            if len > MAX_POD_BYTES {
                return Err(ProtoError::MessageTooLarge);
            }
            out.extend_from_slice(&(len as u32).to_le_bytes());
            out.extend_from_slice(&POD_TYPE_STRING.to_le_bytes());
            out.extend_from_slice(s.as_bytes());
            out.push(0);
            push_pad(out, len)?;
        }
        SpaPod::Bytes(b) => {
            if b.len() > MAX_POD_BYTES {
                return Err(ProtoError::MessageTooLarge);
            }
            out.extend_from_slice(&(b.len() as u32).to_le_bytes());
            out.extend_from_slice(&POD_TYPE_BYTES.to_le_bytes());
            out.extend_from_slice(b);
            push_pad(out, b.len())?;
        }
        SpaPod::Struct(items) => {
            let mut body = Vec::new();
            for item in items {
                encode_inner(item, depth + 1, &mut body)?;
                check_size(&body)?;
            }
            out.extend_from_slice(&(body.len() as u32).to_le_bytes());
            out.extend_from_slice(&POD_TYPE_STRUCT.to_le_bytes());
            out.extend_from_slice(&body);
        }
        SpaPod::Object {
            object_type,
            object_id,
            props,
        } => {
            let mut body = Vec::new();
            body.extend_from_slice(&object_type.to_le_bytes());
            body.extend_from_slice(&object_id.to_le_bytes());
            for (k, flags, val) in props {
                body.extend_from_slice(&k.to_le_bytes());
                body.extend_from_slice(&flags.to_le_bytes());
                encode_inner(val, depth + 1, &mut body)?;
                check_size(&body)?;
            }
            out.extend_from_slice(&(body.len() as u32).to_le_bytes());
            out.extend_from_slice(&POD_TYPE_OBJECT.to_le_bytes());
            out.extend_from_slice(&body);
        }
    }
    check_size(out)
}

/// Serializes a [`SpaPod`] tree into bounded 8-byte-aligned wire bytes.
pub fn encode_pod(pod: &SpaPod) -> Result<Vec<u8>, ProtoError> {
    let mut out = Vec::new();
    encode_inner(pod, 0, &mut out)?;
    Ok(out)
}

fn read_u32(data: &[u8], off: usize) -> Result<u32, ProtoError> {
    let end = off.checked_add(4).ok_or(ProtoError::Overflow)?;
    let slice = data.get(off..end).ok_or(ProtoError::Truncated)?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn decode_inner(data: &[u8], depth: usize) -> Result<(SpaPod, usize), ProtoError> {
    if depth > MAX_POD_DEPTH {
        return Err(ProtoError::PodDepthExceeded);
    }
    if data.len() > MAX_POD_BYTES {
        return Err(ProtoError::MessageTooLarge);
    }
    let size = read_u32(data, 0)? as usize;
    let ty = read_u32(data, 4)?;
    let padded = align8(size)?;
    let end = 8usize.checked_add(padded).ok_or(ProtoError::Overflow)?;
    let payload_end = 8usize.checked_add(size).ok_or(ProtoError::Overflow)?;
    if end > data.len() {
        return Err(ProtoError::Truncated);
    }
    let payload = &data[8..payload_end];

    let pod = match ty {
        POD_TYPE_NONE => {
            if size != 0 {
                return Err(ProtoError::MalformedPod);
            }
            SpaPod::None
        }
        POD_TYPE_BOOL => {
            let v = read_u32(payload, 0)?;
            if size != 4 || v > 1 {
                return Err(ProtoError::MalformedPod);
            }
            SpaPod::Bool(v == 1)
        }
        POD_TYPE_ID => {
            if size != 4 {
                return Err(ProtoError::MalformedPod);
            }
            SpaPod::Id(read_u32(payload, 0)?)
        }
        POD_TYPE_INT => {
            if size != 4 {
                return Err(ProtoError::MalformedPod);
            }
            SpaPod::Int(read_u32(payload, 0)? as i32)
        }
        POD_TYPE_LONG => {
            if size != 8 {
                return Err(ProtoError::MalformedPod);
            }
            let v = i64::from_le_bytes([
                payload[0], payload[1], payload[2], payload[3], payload[4], payload[5], payload[6],
                payload[7],
            ]);
            SpaPod::Long(v)
        }
        POD_TYPE_FLOAT => {
            if size != 4 {
                return Err(ProtoError::MalformedPod);
            }
            SpaPod::FloatBits(read_u32(payload, 0)?)
        }
        POD_TYPE_STRING => {
            if size == 0 || payload[size - 1] != 0 {
                return Err(ProtoError::MalformedPod);
            }
            let raw = &payload[..size - 1];
            if raw.contains(&0) {
                return Err(ProtoError::MalformedPod);
            }
            let s = core::str::from_utf8(raw).map_err(|_| ProtoError::MalformedPod)?;
            SpaPod::String(String::from(s))
        }
        POD_TYPE_BYTES => SpaPod::Bytes(payload.to_vec()),
        POD_TYPE_STRUCT => {
            let mut off = 0usize;
            let mut items = Vec::new();
            while off < payload.len() {
                let (child, consumed) = decode_inner(&payload[off..], depth + 1)?;
                off = off.checked_add(consumed).ok_or(ProtoError::Overflow)?;
                items.push(child);
            }
            SpaPod::Struct(items)
        }
        POD_TYPE_OBJECT => {
            if payload.len() < 8 {
                return Err(ProtoError::Truncated);
            }
            let object_type = read_u32(payload, 0)?;
            let object_id = read_u32(payload, 4)?;
            let mut off = 8usize;
            let mut props = Vec::new();
            while off < payload.len() {
                let key = read_u32(payload, off)?;
                let flags = read_u32(payload, off + 4)?;
                let val_off = off.checked_add(8).ok_or(ProtoError::Overflow)?;
                let (val, consumed) = decode_inner(&payload[val_off..], depth + 1)?;
                off = val_off.checked_add(consumed).ok_or(ProtoError::Overflow)?;
                props.push((key, flags, val));
            }
            SpaPod::Object {
                object_type,
                object_id,
                props,
            }
        }
        _ => return Err(ProtoError::InvalidPodType),
    };
    Ok((pod, end))
}

/// Deserializes a single bounded 8-byte-aligned [`SpaPod`] from `data`.
pub fn decode_pod(data: &[u8]) -> Result<SpaPod, ProtoError> {
    let (pod, consumed) = decode_inner(data, 0)?;
    if consumed != data.len() {
        return Err(ProtoError::MalformedPod);
    }
    Ok(pod)
}

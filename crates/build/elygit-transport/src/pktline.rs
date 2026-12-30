// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Git Wire Protocol v2 pkt-line framing (`0000`, `0001`, `0002`) and
//! sideband-64k channel multiplexing (`1` pack data, `2` progress, `3` error).

use crate::TransportError;
use elygit_merge::extras::encode_pkt_line;

/// Maximum total pkt-line byte length including the 4-byte hex header.
pub const MAX_PKT_LINE_BYTES: usize = 65_520;
/// Maximum payload bytes inside a single sideband-64k data packet
/// (`65520 - 4 header - 1 channel byte`).
pub const MAX_SIDEBAND_PAYLOAD_BYTES: usize = 65_515;

/// Special pkt-line flush packet (`0000`).
pub const FLUSH_PKT: &[u8; 4] = b"0000";
/// Special Protocol v2 delimiter packet (`0001`).
pub const DELIM_PKT: &[u8; 4] = b"0001";
/// Special Protocol v2 response-end packet (`0002`).
pub const RESPONSE_END_PKT: &[u8; 4] = b"0002";

/// Single decoded Git pkt-line frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PktFrame {
    /// Regular data packet payload (length prefix stripped).
    Data(Vec<u8>),
    /// Flush packet (`0000`).
    Flush,
    /// Protocol v2 delimiter packet (`0001`).
    Delim,
    /// Protocol v2 response-end packet (`0002`).
    ResponseEnd,
}

/// Sideband-64k logical channel identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SidebandChannel {
    /// Channel `1`: packfile data stream.
    PackData,
    /// Channel `2`: human-readable server progress messages.
    Progress,
    /// Channel `3`: fatal server error message.
    Error,
}

impl SidebandChannel {
    /// Converts a raw wire channel byte into a [`SidebandChannel`].
    pub const fn from_byte(b: u8) -> Option<Self> {
        match b {
            1 => Some(Self::PackData),
            2 => Some(Self::Progress),
            3 => Some(Self::Error),
            _ => None,
        }
    }

    /// Returns the raw wire channel byte (`1`, `2`, or `3`).
    #[must_use]
    pub const fn as_byte(self) -> u8 {
        match self {
            Self::PackData => 1,
            Self::Progress => 2,
            Self::Error => 3,
        }
    }
}

/// Encodes one [`PktFrame`] into canonical Git pkt-line wire bytes.
pub fn encode_frame(frame: &PktFrame) -> Result<Vec<u8>, TransportError> {
    match frame {
        PktFrame::Flush => Ok(FLUSH_PKT.to_vec()),
        PktFrame::Delim => Ok(DELIM_PKT.to_vec()),
        PktFrame::ResponseEnd => Ok(RESPONSE_END_PKT.to_vec()),
        PktFrame::Data(payload) => Ok(encode_pkt_line(payload)?),
    }
}

/// Encodes a slice of [`PktFrame`]s sequentially.
pub fn encode_pkt_stream(frames: &[PktFrame]) -> Result<Vec<u8>, TransportError> {
    let mut out = Vec::new();
    for frame in frames {
        out.extend_from_slice(&encode_frame(frame)?);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Option<usize> {
    match b {
        b'0'..=b'9' => Some((b - b'0') as usize),
        b'a'..=b'f' => Some((b - b'a' + 10) as usize),
        b'A'..=b'F' => Some((b - b'A' + 10) as usize),
        _ => None,
    }
}

fn parse_pkt_len(hdr: &[u8]) -> Option<usize> {
    if hdr.len() != 4 {
        return None;
    }
    let a = hex_nibble(hdr[0])?;
    let b = hex_nibble(hdr[1])?;
    let c = hex_nibble(hdr[2])?;
    let d = hex_nibble(hdr[3])?;
    Some((a << 12) | (b << 8) | (c << 4) | d)
}

/// Decodes a complete stream of Git pkt-line frames (handling `0000`, `0001`,
/// `0002`, and rejecting truncated frames or invalid length `0003`).
pub fn decode_pkt_stream(input: &[u8]) -> Result<Vec<PktFrame>, TransportError> {
    let mut pos = 0usize;
    let mut frames = Vec::new();
    while pos < input.len() {
        if pos + 4 > input.len() {
            return Err(TransportError::PktLine("truncated pkt-line header".into()));
        }
        let len = parse_pkt_len(&input[pos..pos + 4])
            .ok_or_else(|| TransportError::PktLine("invalid hex pkt-line length".into()))?;
        match len {
            0 => {
                frames.push(PktFrame::Flush);
                pos += 4;
            }
            1 => {
                frames.push(PktFrame::Delim);
                pos += 4;
            }
            2 => {
                frames.push(PktFrame::ResponseEnd);
                pos += 4;
            }
            3 => {
                return Err(TransportError::PktLine(
                    "reserved pkt-line length 0003".into(),
                ));
            }
            l if l > MAX_PKT_LINE_BYTES => {
                return Err(TransportError::PktLine(
                    "pkt-line exceeds 65520-byte maximum".into(),
                ));
            }
            l => {
                if pos + l > input.len() {
                    return Err(TransportError::PktLine("truncated pkt-line payload".into()));
                }
                frames.push(PktFrame::Data(input[pos + 4..pos + l].to_vec()));
                pos += l;
            }
        }
    }
    Ok(frames)
}

/// Encodes one sideband-64k frame payload (`channel || data`) as a pkt-line.
pub fn encode_sideband_frame(
    channel: SidebandChannel,
    payload: &[u8],
) -> Result<Vec<u8>, TransportError> {
    if payload.len() > MAX_SIDEBAND_PAYLOAD_BYTES {
        return Err(TransportError::PktLine(
            "sideband payload exceeds 65515 bytes".into(),
        ));
    }
    let mut buf = Vec::with_capacity(1 + payload.len());
    buf.push(channel.as_byte());
    buf.extend_from_slice(payload);
    Ok(encode_pkt_line(&buf)?)
}

/// Decodes one sideband-64k data payload into `(channel, bytes)`.
pub fn decode_sideband_payload(data: &[u8]) -> Result<(SidebandChannel, &[u8]), TransportError> {
    let (&ch_byte, rest) = data
        .split_first()
        .ok_or_else(|| TransportError::PktLine("empty sideband packet".into()))?;
    let channel = SidebandChannel::from_byte(ch_byte)
        .ok_or_else(|| TransportError::PktLine(format!("invalid sideband channel {ch_byte}")))?;
    Ok((channel, rest))
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_sideband_channel_roundtrip_exact() {
        let b: u8 = kani::any();
        match SidebandChannel::from_byte(b) {
            Some(ch) => {
                assert!(b == 1 || b == 2 || b == 3);
                assert_eq!(ch.as_byte(), b);
            }
            None => {
                assert!(b != 1 && b != 2 && b != 3);
            }
        }
    }

    #[kani::proof]
    fn kani_pkt_len_parser_exact() {
        let hdr: [u8; 4] = kani::any();
        if let Some(len) = parse_pkt_len(&hdr) {
            assert!(len <= 0xffff);
        }
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn pkt_stream_and_sideband_roundtrip_and_reject_invalid() {
        let frames = vec![
            PktFrame::Data(b"version 2\n".to_vec()),
            PktFrame::Delim,
            PktFrame::Data(b"command=ls-refs\n".to_vec()),
            PktFrame::ResponseEnd,
            PktFrame::Flush,
        ];
        let encoded = encode_pkt_stream(&frames).unwrap();
        assert_eq!(decode_pkt_stream(&encoded).unwrap(), frames);
        assert!(decode_pkt_stream(b"0003").is_err());
        assert!(decode_pkt_stream(b"00").is_err());
        assert!(decode_pkt_stream(b"000aabc").is_err());

        let sb = encode_sideband_frame(SidebandChannel::PackData, b"PACK").unwrap();
        let decoded = decode_pkt_stream(&sb).unwrap();
        let PktFrame::Data(raw) = &decoded[0] else {
            panic!("expected data frame");
        };
        assert_eq!(
            decode_sideband_payload(raw).unwrap(),
            (SidebandChannel::PackData, b"PACK".as_slice())
        );
        assert!(decode_sideband_payload(&[4, b'x']).is_err());
    }
}

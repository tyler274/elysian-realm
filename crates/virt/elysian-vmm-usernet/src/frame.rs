//! Zero-panic Ethernet II, ARP, IPv4, TCP, and UDP frame parser and helpers.

use core::ops::Range;

use crate::policy::{DropReason, MAX_FRAME_BYTES, MIN_FRAME_BYTES};

/// Ethernet II EtherType for IPv4.
pub const ETHERTYPE_IPV4: u16 = 0x0800;
/// Ethernet II EtherType for ARP.
pub const ETHERTYPE_ARP: u16 = 0x0806;
/// IPv4 protocol number for TCP.
pub const IP_PROTO_TCP: u8 = 6;
/// IPv4 protocol number for UDP.
pub const IP_PROTO_UDP: u8 = 17;

/// Parsed 14-byte Ethernet II header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EthernetHeader {
    /// Destination MAC address.
    pub dst_mac: [u8; 6],
    /// Source MAC address.
    pub src_mac: [u8; 6],
    /// Big-endian EtherType.
    pub ethertype: u16,
}

/// Parsed 28-byte IPv4-over-Ethernet ARP packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArpPacket {
    /// Operation code (`1` = request, `2` = reply).
    pub oper: u16,
    /// Sender hardware (MAC) address.
    pub sha: [u8; 6],
    /// Sender protocol (IPv4) address.
    pub spa: [u8; 4],
    /// Target hardware (MAC) address.
    pub tha: [u8; 6],
    /// Target protocol (IPv4) address.
    pub tpa: [u8; 4],
}

/// Parsed IPv4 header with validated byte range for the transport payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ipv4Header {
    /// Header length in bytes (always `>= 20` and multiple of 4).
    pub ihl_bytes: usize,
    /// Total IPv4 packet length from header field.
    pub total_len: usize,
    /// Time-to-live.
    pub ttl: u8,
    /// Next-layer protocol number.
    pub proto: u8,
    /// Source IPv4 address.
    pub src_ip: [u8; 4],
    /// Destination IPv4 address.
    pub dst_ip: [u8; 4],
    /// Whether the packet is a non-zero fragment or has MF set.
    pub is_fragment: bool,
    /// Byte range inside the original Ethernet frame holding the IPv4 payload.
    pub payload_range: Range<usize>,
}

/// Parsed TCP header with validated payload byte range.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TcpHeader {
    /// Source TCP port.
    pub src_port: u16,
    /// Destination TCP port.
    pub dst_port: u16,
    /// Sequence number.
    pub seq: u32,
    /// Acknowledgment number.
    pub ack: u32,
    /// Data offset in bytes (always `>= 20`).
    pub data_offset_bytes: usize,
    /// TCP control flag byte.
    pub flags: u8,
    /// Advertised receive window.
    pub window: u16,
    /// Byte range inside the original Ethernet frame holding the TCP payload.
    pub payload_range: Range<usize>,
}

/// Parsed UDP header with validated payload byte range.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UdpHeader {
    /// Source UDP port.
    pub src_port: u16,
    /// Destination UDP port.
    pub dst_port: u16,
    /// Declared UDP datagram length (header + payload).
    pub len: usize,
    /// Byte range inside the original Ethernet frame holding the UDP payload.
    pub payload_range: Range<usize>,
}

/// Result of parsing a single Ethernet II frame without panics or allocation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParsedFrame<'a> {
    /// ARP request or reply over Ethernet/IPv4.
    Arp {
        /// Ethernet header.
        eth: EthernetHeader,
        /// ARP packet body.
        arp: ArpPacket,
    },
    /// IPv4 carrying a validated TCP segment.
    Ipv4Tcp {
        /// Ethernet header.
        eth: EthernetHeader,
        /// IPv4 header.
        ip: Ipv4Header,
        /// TCP header.
        tcp: TcpHeader,
        /// Borrowed TCP payload slice.
        payload: &'a [u8],
    },
    /// IPv4 carrying a validated UDP datagram.
    Ipv4Udp {
        /// Ethernet header.
        eth: EthernetHeader,
        /// IPv4 header.
        ip: Ipv4Header,
        /// UDP header.
        udp: UdpHeader,
        /// Borrowed UDP payload slice.
        payload: &'a [u8],
    },
    /// IPv4 carrying another protocol or fragment.
    Ipv4Other {
        /// Ethernet header.
        eth: EthernetHeader,
        /// IPv4 header.
        ip: Ipv4Header,
    },
}

fn read_u16_be(buf: &[u8], off: usize) -> Option<u16> {
    let end = off.checked_add(2)?;
    let s = buf.get(off..end)?;
    Some(u16::from_be_bytes([s[0], s[1]]))
}

fn read_u32_be(buf: &[u8], off: usize) -> Option<u32> {
    let end = off.checked_add(4)?;
    let s = buf.get(off..end)?;
    Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_mac(buf: &[u8], off: usize) -> Option<[u8; 6]> {
    let end = off.checked_add(6)?;
    let s = buf.get(off..end)?;
    Some([s[0], s[1], s[2], s[3], s[4], s[5]])
}

fn read_ipv4(buf: &[u8], off: usize) -> Option<[u8; 4]> {
    let end = off.checked_add(4)?;
    let s = buf.get(off..end)?;
    Some([s[0], s[1], s[2], s[3]])
}

/// Computes the RFC 1071 ones'-complement IPv4 header checksum without overflow.
#[must_use]
pub fn ipv4_checksum(header: &[u8]) -> u16 {
    let mut sum: u64 = 0;
    let mut i = 0usize;
    while i + 1 < header.len() {
        let word = u16::from_be_bytes([header[i], header[i + 1]]) as u64;
        sum = sum.wrapping_add(word);
        i += 2;
    }
    if i < header.len() {
        sum = sum.wrapping_add((header[i] as u64) << 8);
    }
    // Fold carries deterministically without an unbounded loop (4 folds reduce any u64 to u16).
    sum = (sum & 0xFFFF) + (sum >> 16);
    sum = (sum & 0xFFFF) + (sum >> 16);
    sum = (sum & 0xFFFF) + (sum >> 16);
    sum = (sum & 0xFFFF) + (sum >> 16);
    !(sum as u16)
}

/// Parses an Ethernet II frame strictly within bounds, returning `Err(DropReason)`
/// on any malformed, truncated, oversized, or unsupported input.
pub fn parse_frame(buf: &[u8]) -> Result<ParsedFrame<'_>, DropReason> {
    if buf.len() > MAX_FRAME_BYTES {
        return Err(DropReason::FrameTooLarge);
    }
    if buf.len() < MIN_FRAME_BYTES {
        return Err(DropReason::MalformedFrame);
    }
    let dst_mac = read_mac(buf, 0).ok_or(DropReason::MalformedFrame)?;
    let src_mac = read_mac(buf, 6).ok_or(DropReason::MalformedFrame)?;
    let ethertype = read_u16_be(buf, 12).ok_or(DropReason::MalformedFrame)?;
    let eth = EthernetHeader {
        dst_mac,
        src_mac,
        ethertype,
    };

    match ethertype {
        ETHERTYPE_ARP => {
            if buf.len() < MIN_FRAME_BYTES + 28 {
                return Err(DropReason::MalformedFrame);
            }
            let htype = read_u16_be(buf, 14).ok_or(DropReason::MalformedFrame)?;
            let ptype = read_u16_be(buf, 16).ok_or(DropReason::MalformedFrame)?;
            let hlen = *buf.get(18).ok_or(DropReason::MalformedFrame)?;
            let plen = *buf.get(19).ok_or(DropReason::MalformedFrame)?;
            if htype != 1 || ptype != ETHERTYPE_IPV4 || hlen != 6 || plen != 4 {
                return Err(DropReason::MalformedFrame);
            }
            let oper = read_u16_be(buf, 20).ok_or(DropReason::MalformedFrame)?;
            let sha = read_mac(buf, 22).ok_or(DropReason::MalformedFrame)?;
            let spa = read_ipv4(buf, 28).ok_or(DropReason::MalformedFrame)?;
            let tha = read_mac(buf, 32).ok_or(DropReason::MalformedFrame)?;
            let tpa = read_ipv4(buf, 38).ok_or(DropReason::MalformedFrame)?;
            Ok(ParsedFrame::Arp {
                eth,
                arp: ArpPacket {
                    oper,
                    sha,
                    spa,
                    tha,
                    tpa,
                },
            })
        }
        ETHERTYPE_IPV4 => {
            let ip_base = MIN_FRAME_BYTES;
            let ver_ihl = *buf.get(ip_base).ok_or(DropReason::MalformedIpv4)?;
            let version = ver_ihl >> 4;
            let ihl_words = (ver_ihl & 0x0F) as usize;
            if version != 4 || ihl_words < 5 {
                return Err(DropReason::MalformedIpv4);
            }
            let ihl_bytes = ihl_words.checked_mul(4).ok_or(DropReason::MalformedIpv4)?;
            let total_len =
                read_u16_be(buf, ip_base + 2).ok_or(DropReason::MalformedIpv4)? as usize;
            if total_len < 20 {
                return Err(DropReason::MalformedIpv4);
            }
            if total_len < ihl_bytes {
                return Err(DropReason::Ipv4OptionsTruncated);
            }
            let ip_end = ip_base
                .checked_add(total_len)
                .ok_or(DropReason::MalformedIpv4)?;
            if ip_end > buf.len() {
                return Err(DropReason::MalformedIpv4);
            }
            let payload_start = ip_base
                .checked_add(ihl_bytes)
                .ok_or(DropReason::Ipv4OptionsTruncated)?;
            if payload_start > ip_end {
                return Err(DropReason::Ipv4OptionsTruncated);
            }
            let flags_frag = read_u16_be(buf, ip_base + 6).ok_or(DropReason::MalformedIpv4)?;
            let is_fragment = (flags_frag & 0x3FFF) != 0;
            let ttl = *buf.get(ip_base + 8).ok_or(DropReason::MalformedIpv4)?;
            let proto = *buf.get(ip_base + 9).ok_or(DropReason::MalformedIpv4)?;
            let src_ip = read_ipv4(buf, ip_base + 12).ok_or(DropReason::MalformedIpv4)?;
            let dst_ip = read_ipv4(buf, ip_base + 16).ok_or(DropReason::MalformedIpv4)?;
            let ip = Ipv4Header {
                ihl_bytes,
                total_len,
                ttl,
                proto,
                src_ip,
                dst_ip,
                is_fragment,
                payload_range: payload_start..ip_end,
            };

            if is_fragment {
                return Ok(ParsedFrame::Ipv4Other { eth, ip });
            }

            let l4_len = ip_end - payload_start;
            match proto {
                IP_PROTO_TCP => {
                    if l4_len < 20 {
                        return Err(DropReason::MalformedTransport);
                    }
                    let src_port =
                        read_u16_be(buf, payload_start).ok_or(DropReason::MalformedTransport)?;
                    let dst_port = read_u16_be(buf, payload_start + 2)
                        .ok_or(DropReason::MalformedTransport)?;
                    let seq = read_u32_be(buf, payload_start + 4)
                        .ok_or(DropReason::MalformedTransport)?;
                    let ack = read_u32_be(buf, payload_start + 8)
                        .ok_or(DropReason::MalformedTransport)?;
                    let data_off_byte = *buf
                        .get(payload_start + 12)
                        .ok_or(DropReason::MalformedTransport)?;
                    let data_off_words = (data_off_byte >> 4) as usize;
                    if data_off_words < 5 {
                        return Err(DropReason::MalformedTransport);
                    }
                    let data_offset_bytes = data_off_words
                        .checked_mul(4)
                        .ok_or(DropReason::MalformedTransport)?;
                    if data_offset_bytes > l4_len {
                        return Err(DropReason::MalformedTransport);
                    }
                    let flags = *buf
                        .get(payload_start + 13)
                        .ok_or(DropReason::MalformedTransport)?;
                    let window = read_u16_be(buf, payload_start + 14)
                        .ok_or(DropReason::MalformedTransport)?;
                    let data_start = payload_start + data_offset_bytes;
                    let payload = buf
                        .get(data_start..ip_end)
                        .ok_or(DropReason::MalformedTransport)?;
                    Ok(ParsedFrame::Ipv4Tcp {
                        eth,
                        ip,
                        tcp: TcpHeader {
                            src_port,
                            dst_port,
                            seq,
                            ack,
                            data_offset_bytes,
                            flags,
                            window,
                            payload_range: data_start..ip_end,
                        },
                        payload,
                    })
                }
                IP_PROTO_UDP => {
                    if l4_len < 8 {
                        return Err(DropReason::MalformedTransport);
                    }
                    let src_port =
                        read_u16_be(buf, payload_start).ok_or(DropReason::MalformedTransport)?;
                    let dst_port = read_u16_be(buf, payload_start + 2)
                        .ok_or(DropReason::MalformedTransport)?;
                    let udp_len = read_u16_be(buf, payload_start + 4)
                        .ok_or(DropReason::MalformedTransport)?
                        as usize;
                    if udp_len < 8 || udp_len > l4_len {
                        return Err(DropReason::MalformedTransport);
                    }
                    let data_start = payload_start + 8;
                    let data_end = payload_start + udp_len;
                    let payload = buf
                        .get(data_start..data_end)
                        .ok_or(DropReason::MalformedTransport)?;
                    Ok(ParsedFrame::Ipv4Udp {
                        eth,
                        ip,
                        udp: UdpHeader {
                            src_port,
                            dst_port,
                            len: udp_len,
                            payload_range: data_start..data_end,
                        },
                        payload,
                    })
                }
                _ => Ok(ParsedFrame::Ipv4Other { eth, ip }),
            }
        }
        _ => Err(DropReason::UnsupportedEtherType),
    }
}

/// Synthesizes a 42-byte Ethernet II + ARP reply frame.
#[must_use]
pub fn build_arp_reply(
    sender_mac: [u8; 6],
    sender_ip: [u8; 4],
    target_mac: [u8; 6],
    target_ip: [u8; 4],
) -> [u8; 42] {
    let mut f = [0u8; 42];
    f[0..6].copy_from_slice(&target_mac);
    f[6..12].copy_from_slice(&sender_mac);
    f[12..14].copy_from_slice(&ETHERTYPE_ARP.to_be_bytes());
    // Ethernet (1), IPv4 (0x0800), hlen 6, plen 4, reply (2).
    f[14..16].copy_from_slice(&1u16.to_be_bytes());
    f[16..18].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
    f[18] = 6;
    f[19] = 4;
    f[20..22].copy_from_slice(&2u16.to_be_bytes());
    f[22..28].copy_from_slice(&sender_mac);
    f[28..32].copy_from_slice(&sender_ip);
    f[32..38].copy_from_slice(&target_mac);
    f[38..42].copy_from_slice(&target_ip);
    f
}

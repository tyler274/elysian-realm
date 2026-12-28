//! Bounded `NETLINK_KOBJECT_UEVENT` packet parsing and serialization.

use std::collections::BTreeMap;

use crate::UdevError;

/// Maximum serialized size of a single uevent message in bytes.
pub const MAX_UEVENT_BYTES: usize = 16_384;
/// Maximum number of `KEY=VALUE` properties carried by one uevent.
pub const MAX_UEVENT_PROPS: usize = 128;
/// Maximum byte length of a property key.
pub const MAX_PROP_KEY_BYTES: usize = 128;
/// Maximum byte length of a property value.
pub const MAX_PROP_VAL_BYTES: usize = 1_024;
/// Maximum byte length of a device path.
pub const MAX_DEVPATH_BYTES: usize = 512;
/// Magic prefix used by libudev monitor netlink frames.
pub const LIBUDEV_MONITOR_MAGIC: [u8; 8] = *b"libudev\0";
/// Wire size of the libudev monitor header in bytes.
pub const LIBUDEV_MONITOR_HEADER_SIZE: usize = 40;
/// Protocol magic tag value (`0xfeedcafe`) placed in monitor headers.
pub const LIBUDEV_MONITOR_MAGIC_U32: u32 = 0xfeed_cafe;

/// Kernel object uevent action verbs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum UeventAction {
    /// Device or kobject added.
    Add,
    /// Device or kobject removed.
    Remove,
    /// Device state or media changed.
    Change,
    /// Device moved within sysfs hierarchy.
    Move,
    /// Device brought online.
    Online,
    /// Device taken offline.
    Offline,
    /// Driver bound to device.
    Bind,
    /// Driver unbound from device.
    Unbind,
}

impl UeventAction {
    /// Parses a canonical lowercase action verb.
    pub fn parse(s: &str) -> Result<Self, UdevError> {
        match s {
            "add" => Ok(Self::Add),
            "remove" => Ok(Self::Remove),
            "change" => Ok(Self::Change),
            "move" => Ok(Self::Move),
            "online" => Ok(Self::Online),
            "offline" => Ok(Self::Offline),
            "bind" => Ok(Self::Bind),
            "unbind" => Ok(Self::Unbind),
            _ => Err(UdevError::InvalidAction),
        }
    }

    /// Returns the canonical lowercase action verb.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "add",
            Self::Remove => "remove",
            Self::Change => "change",
            Self::Move => "move",
            Self::Online => "online",
            Self::Offline => "offline",
            Self::Bind => "bind",
            Self::Unbind => "unbind",
        }
    }
}

/// Validates a device path relative to `/sys` (must begin with `/`, no `..`,
/// no `//`, no backslashes, and no control or NUL bytes).
pub fn validate_devpath(devpath: &str) -> Result<(), UdevError> {
    if devpath.is_empty() || devpath.len() > MAX_DEVPATH_BYTES {
        return Err(UdevError::InvalidPath("devpath length out of bounds"));
    }
    let bytes = devpath.as_bytes();
    if bytes[0] != b'/' {
        return Err(UdevError::InvalidPath("devpath must start with '/'"));
    }
    for &b in bytes {
        if b < 0x20 || b == 0x7f || b == b'\\' {
            return Err(UdevError::InvalidPath("devpath contains forbidden byte"));
        }
    }
    if devpath.len() > 1 {
        for seg in devpath[1..].split('/') {
            if seg.is_empty() || seg == "." || seg == ".." {
                return Err(UdevError::InvalidPath("devpath contains traversal segment"));
            }
        }
    }
    Ok(())
}

/// Validates a uevent property key (`[A-Za-z0-9_.-]+`, bounded length).
pub fn validate_prop_key(key: &str) -> Result<(), UdevError> {
    if key.is_empty() || key.len() > MAX_PROP_KEY_BYTES {
        return Err(UdevError::MalformedFrame(
            "property key length out of bounds",
        ));
    }
    if !key
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        return Err(UdevError::MalformedFrame(
            "property key contains invalid byte",
        ));
    }
    Ok(())
}

/// Validates a uevent property value (no NUL or ASCII control bytes except tab).
pub fn validate_prop_value(val: &str) -> Result<(), UdevError> {
    if val.len() > MAX_PROP_VAL_BYTES {
        return Err(UdevError::LimitExceeded("property value too large"));
    }
    if val.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
        return Err(UdevError::MalformedFrame(
            "property value contains control byte",
        ));
    }
    Ok(())
}

/// 32-bit MurmurHash2 with seed `0`, matching the Linux/libudev monitor filter hash.
pub fn murmur2_32(data: &[u8]) -> u32 {
    const M: u32 = 0x5bd1_e995;
    const R: u32 = 24;
    let mut h: u32 = data.len() as u32;
    let (chunks, rem) = data.as_chunks::<4>();
    for c in chunks {
        let mut k = u32::from_le_bytes(*c);
        k = k.wrapping_mul(M);
        k ^= k >> R;
        k = k.wrapping_mul(M);
        h = h.wrapping_mul(M);
        h ^= k;
    }
    if rem.len() >= 3 {
        h ^= (rem[2] as u32) << 16;
    }
    if rem.len() >= 2 {
        h ^= (rem[1] as u32) << 8;
    }
    if !rem.is_empty() {
        h ^= rem[0] as u32;
        h = h.wrapping_mul(M);
    }
    h ^= h >> 13;
    h = h.wrapping_mul(M);
    h ^= h >> 15;
    h
}

/// Computes the 64-bit libudev bloom filter mask for a device tag.
pub fn libudev_tag_bloom(tag: &str) -> u64 {
    let mut bits: u64 = 0;
    let h = murmur2_32(tag.as_bytes());
    bits |= 1u64 << (h & 63);
    bits |= 1u64 << ((h >> 6) & 63);
    bits |= 1u64 << ((h >> 12) & 63);
    bits |= 1u64 << ((h >> 18) & 63);
    bits
}

/// Parsed representation of a `libudev\0` netlink monitor packet header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MonitorPacketHeader {
    /// Protocol magic tag (`0xfeed_cafe`).
    pub magic: u32,
    /// Total header size in bytes (always `LIBUDEV_MONITOR_HEADER_SIZE`).
    pub header_size: u32,
    /// Byte offset where NUL-delimited properties start.
    pub properties_off: u32,
    /// Byte length of the NUL-delimited properties block.
    pub properties_len: u32,
    /// MurmurHash2 hash of `SUBSYSTEM`.
    pub filter_subsystem_hash: u32,
    /// MurmurHash2 hash of `DEVTYPE`.
    pub filter_devtype_hash: u32,
    /// Upper 32 bits of the tag bloom filter.
    pub filter_tag_bloom_hi: u32,
    /// Lower 32 bits of the tag bloom filter.
    pub filter_tag_bloom_lo: u32,
}

impl MonitorPacketHeader {
    /// Encodes the header into a fixed 40-byte little-endian buffer.
    pub const fn to_bytes(self) -> [u8; LIBUDEV_MONITOR_HEADER_SIZE] {
        let mut out = [0u8; LIBUDEV_MONITOR_HEADER_SIZE];
        let mut i = 0;
        while i < 8 {
            out[i] = LIBUDEV_MONITOR_MAGIC[i];
            i += 1;
        }
        let fields = [
            self.magic,
            self.header_size,
            self.properties_off,
            self.properties_len,
            self.filter_subsystem_hash,
            self.filter_devtype_hash,
            self.filter_tag_bloom_hi,
            self.filter_tag_bloom_lo,
        ];
        let mut f = 0;
        while f < 8 {
            let b = fields[f].to_le_bytes();
            let base = 8 + f * 4;
            out[base] = b[0];
            out[base + 1] = b[1];
            out[base + 2] = b[2];
            out[base + 3] = b[3];
            f += 1;
        }
        out
    }

    /// Decodes and validates a 40-byte monitor header.
    pub fn from_bytes(buf: &[u8]) -> Result<Self, UdevError> {
        if buf.len() < LIBUDEV_MONITOR_HEADER_SIZE {
            return Err(UdevError::MalformedFrame("monitor header truncated"));
        }
        if buf[0..8] != LIBUDEV_MONITOR_MAGIC {
            return Err(UdevError::MalformedFrame("invalid libudev prefix"));
        }
        let read_u32 = |off: usize| -> u32 {
            u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
        };
        let magic = read_u32(8);
        let header_size = read_u32(12);
        let properties_off = read_u32(16);
        let properties_len = read_u32(20);
        if magic != LIBUDEV_MONITOR_MAGIC_U32 {
            return Err(UdevError::MalformedFrame("invalid monitor header magic"));
        }
        if header_size as usize != LIBUDEV_MONITOR_HEADER_SIZE {
            return Err(UdevError::MalformedFrame("unexpected monitor header size"));
        }
        if properties_off < header_size {
            return Err(UdevError::MalformedFrame(
                "properties offset precedes header end",
            ));
        }
        if properties_len as usize > MAX_UEVENT_BYTES {
            return Err(UdevError::LimitExceeded("monitor properties too large"));
        }
        let end = properties_off
            .checked_add(properties_len)
            .ok_or(UdevError::MalformedFrame(
                "monitor properties length overflow",
            ))?;
        if end as usize > buf.len() {
            return Err(UdevError::MalformedFrame("monitor packet truncated"));
        }
        Ok(Self {
            magic,
            header_size,
            properties_off,
            properties_len,
            filter_subsystem_hash: read_u32(24),
            filter_devtype_hash: read_u32(28),
            filter_tag_bloom_hi: read_u32(32),
            filter_tag_bloom_lo: read_u32(36),
        })
    }
}

/// Validated kernel object uevent message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Uevent {
    /// Action verb.
    pub action: UeventAction,
    /// Sysfs devpath starting with `/`.
    pub devpath: String,
    /// Sequence number (`SEQNUM`).
    pub seqnum: u64,
    /// Subsystem name (`SUBSYSTEM`).
    pub subsystem: String,
    /// Optional device type (`DEVTYPE`).
    pub devtype: Option<String>,
    /// Key/value properties carried by the event.
    pub properties: BTreeMap<String, String>,
    /// Tags carried by the event (`TAGS=:a:b:`).
    pub tags: Vec<String>,
}

impl Uevent {
    /// Constructs a validated `Uevent`.
    pub fn new(
        action: UeventAction,
        devpath: impl Into<String>,
        subsystem: impl Into<String>,
        seqnum: u64,
    ) -> Result<Self, UdevError> {
        let devpath = devpath.into();
        let subsystem = subsystem.into();
        validate_devpath(&devpath)?;
        validate_prop_value(&subsystem)?;
        if subsystem.is_empty() {
            return Err(UdevError::MalformedFrame("empty subsystem"));
        }
        let mut properties = BTreeMap::new();
        properties.insert("ACTION".to_string(), action.as_str().to_string());
        properties.insert("DEVPATH".to_string(), devpath.clone());
        properties.insert("SUBSYSTEM".to_string(), subsystem.clone());
        properties.insert("SEQNUM".to_string(), seqnum.to_string());
        Ok(Self {
            action,
            devpath,
            seqnum,
            subsystem,
            devtype: None,
            properties,
            tags: Vec::new(),
        })
    }

    /// Sets or updates a validated property on this uevent.
    pub fn set_property(
        &mut self,
        key: impl Into<String>,
        value: impl Into<String>,
    ) -> Result<(), UdevError> {
        let key = key.into();
        let value = value.into();
        validate_prop_key(&key)?;
        validate_prop_value(&value)?;
        if !self.properties.contains_key(&key) && self.properties.len() >= MAX_UEVENT_PROPS {
            return Err(UdevError::LimitExceeded("too many uevent properties"));
        }
        if key == "DEVTYPE" {
            self.devtype = Some(value.clone());
        } else if key == "SUBSYSTEM" && !value.is_empty() {
            self.subsystem = value.clone();
        } else if key == "TAGS" {
            self.tags = value
                .split(':')
                .filter(|t| !t.is_empty())
                .take(crate::rules::MAX_TAGS)
                .map(str::to_string)
                .collect();
        }
        self.properties.insert(key, value);
        Ok(())
    }

    /// Adds a validated tag to this uevent and synchronizes `TAGS`.
    pub fn add_tag(&mut self, tag: &str) -> Result<(), UdevError> {
        if tag.is_empty() || tag.len() > MAX_PROP_KEY_BYTES {
            return Err(UdevError::MalformedFrame("tag length out of bounds"));
        }
        if !tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        {
            return Err(UdevError::MalformedFrame("tag contains invalid byte"));
        }
        if self.tags.iter().any(|t| t == tag) {
            return Ok(());
        }
        if self.tags.len() >= crate::rules::MAX_TAGS {
            return Err(UdevError::LimitExceeded("too many tags"));
        }
        self.tags.push(tag.to_string());
        let encoded = format!(":{}:", self.tags.join(":"));
        self.properties.insert("TAGS".to_string(), encoded);
        Ok(())
    }

    /// Encodes the uevent into raw kernel `action@devpath\0KEY=VAL\0...` wire format.
    pub fn encode_kernel(&self) -> Result<Vec<u8>, UdevError> {
        let mut out = Vec::new();
        out.extend_from_slice(self.action.as_str().as_bytes());
        out.push(b'@');
        out.extend_from_slice(self.devpath.as_bytes());
        out.push(0);
        for (k, v) in &self.properties {
            let needed = k.len() + 1 + v.len() + 1;
            if out.len().saturating_add(needed) > MAX_UEVENT_BYTES {
                return Err(UdevError::LimitExceeded(
                    "encoded uevent exceeds maximum size",
                ));
            }
            out.extend_from_slice(k.as_bytes());
            out.push(b'=');
            out.extend_from_slice(v.as_bytes());
            out.push(0);
        }
        if out.len() > MAX_UEVENT_BYTES {
            return Err(UdevError::LimitExceeded(
                "encoded uevent exceeds maximum size",
            ));
        }
        Ok(out)
    }

    /// Parses a raw kernel `action@devpath\0KEY=VAL\0...` frame.
    pub fn decode_kernel(frame: &[u8]) -> Result<Self, UdevError> {
        if frame.is_empty() {
            return Err(UdevError::MalformedFrame("empty kernel uevent frame"));
        }
        if frame.len() > MAX_UEVENT_BYTES {
            return Err(UdevError::LimitExceeded("kernel uevent frame too large"));
        }
        let mut parts = frame.split(|&b| b == 0);
        let header = parts
            .next()
            .ok_or(UdevError::MalformedFrame("missing uevent header"))?;
        let header_str = core::str::from_utf8(header)
            .map_err(|_| UdevError::MalformedFrame("header not utf8"))?;
        let (action_str, devpath) = header_str
            .split_once('@')
            .ok_or(UdevError::MalformedFrame("missing '@' in uevent header"))?;
        let action = UeventAction::parse(action_str)?;
        validate_devpath(devpath)?;

        let mut properties = BTreeMap::new();
        let mut prop_count = 0usize;
        for part in parts {
            if part.is_empty() {
                continue;
            }
            prop_count += 1;
            if prop_count > MAX_UEVENT_PROPS {
                return Err(UdevError::LimitExceeded("too many uevent properties"));
            }
            let s = core::str::from_utf8(part)
                .map_err(|_| UdevError::MalformedFrame("property not utf8"))?;
            let (k, v) = s
                .split_once('=')
                .ok_or(UdevError::MalformedFrame("property missing '='"))?;
            validate_prop_key(k)?;
            validate_prop_value(v)?;
            if properties.contains_key(k) {
                return Err(UdevError::MalformedFrame("duplicate uevent property key"));
            }
            properties.insert(k.to_string(), v.to_string());
        }

        let subsystem = properties
            .get("SUBSYSTEM")
            .cloned()
            .ok_or(UdevError::MalformedFrame("missing SUBSYSTEM property"))?;
        if subsystem.is_empty() {
            return Err(UdevError::MalformedFrame("empty SUBSYSTEM property"));
        }
        let seqnum = match properties.get("SEQNUM") {
            Some(s) => s
                .parse::<u64>()
                .map_err(|_| UdevError::MalformedFrame("invalid SEQNUM"))?,
            None => 0,
        };
        let devtype = properties.get("DEVTYPE").cloned();
        let tags = properties
            .get("TAGS")
            .map(|t| {
                t.split(':')
                    .filter(|s| !s.is_empty())
                    .take(crate::rules::MAX_TAGS)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();

        Ok(Self {
            action,
            devpath: devpath.to_string(),
            seqnum,
            subsystem,
            devtype,
            properties,
            tags,
        })
    }

    /// Encodes the uevent as a `libudev\0`-prefixed monitor frame.
    pub fn encode_monitor(&self) -> Result<Vec<u8>, UdevError> {
        let mut props_buf = Vec::new();
        for (k, v) in &self.properties {
            let needed = k.len() + 1 + v.len() + 1;
            if props_buf.len().saturating_add(needed) > MAX_UEVENT_BYTES {
                return Err(UdevError::LimitExceeded(
                    "encoded monitor properties exceed maximum size",
                ));
            }
            props_buf.extend_from_slice(k.as_bytes());
            props_buf.push(b'=');
            props_buf.extend_from_slice(v.as_bytes());
            props_buf.push(0);
        }
        let mut bloom: u64 = 0;
        for tag in &self.tags {
            bloom |= libudev_tag_bloom(tag);
        }
        let header = MonitorPacketHeader {
            magic: LIBUDEV_MONITOR_MAGIC_U32,
            header_size: LIBUDEV_MONITOR_HEADER_SIZE as u32,
            properties_off: LIBUDEV_MONITOR_HEADER_SIZE as u32,
            properties_len: props_buf.len() as u32,
            filter_subsystem_hash: murmur2_32(self.subsystem.as_bytes()),
            filter_devtype_hash: self
                .devtype
                .as_deref()
                .map(|d| murmur2_32(d.as_bytes()))
                .unwrap_or(0),
            filter_tag_bloom_hi: (bloom >> 32) as u32,
            filter_tag_bloom_lo: bloom as u32,
        };
        let total = LIBUDEV_MONITOR_HEADER_SIZE + props_buf.len();
        if total > MAX_UEVENT_BYTES.saturating_add(LIBUDEV_MONITOR_HEADER_SIZE) {
            return Err(UdevError::LimitExceeded(
                "monitor frame exceeds maximum size",
            ));
        }
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&header.to_bytes());
        out.extend_from_slice(&props_buf);
        Ok(out)
    }

    /// Decodes a `libudev\0`-prefixed monitor frame and validates its hashes.
    pub fn decode_monitor(frame: &[u8]) -> Result<(MonitorPacketHeader, Self), UdevError> {
        let header = MonitorPacketHeader::from_bytes(frame)?;
        let start = header.properties_off as usize;
        let end = start + header.properties_len as usize;
        let props_slice = &frame[start..end];

        let mut properties = BTreeMap::new();
        let mut prop_count = 0usize;
        for part in props_slice.split(|&b| b == 0) {
            if part.is_empty() {
                continue;
            }
            prop_count += 1;
            if prop_count > MAX_UEVENT_PROPS {
                return Err(UdevError::LimitExceeded("too many monitor properties"));
            }
            let s = core::str::from_utf8(part)
                .map_err(|_| UdevError::MalformedFrame("monitor property not utf8"))?;
            let (k, v) = s
                .split_once('=')
                .ok_or(UdevError::MalformedFrame("monitor property missing '='"))?;
            validate_prop_key(k)?;
            validate_prop_value(v)?;
            if properties.contains_key(k) {
                return Err(UdevError::MalformedFrame("duplicate monitor property key"));
            }
            properties.insert(k.to_string(), v.to_string());
        }

        let action_str = properties
            .get("ACTION")
            .ok_or(UdevError::MalformedFrame("missing ACTION property"))?;
        let action = UeventAction::parse(action_str)?;
        let devpath = properties
            .get("DEVPATH")
            .cloned()
            .ok_or(UdevError::MalformedFrame("missing DEVPATH property"))?;
        validate_devpath(&devpath)?;
        let subsystem = properties
            .get("SUBSYSTEM")
            .cloned()
            .ok_or(UdevError::MalformedFrame("missing SUBSYSTEM property"))?;
        if subsystem.is_empty() {
            return Err(UdevError::MalformedFrame("empty SUBSYSTEM property"));
        }
        let seqnum = match properties.get("SEQNUM") {
            Some(s) => s
                .parse::<u64>()
                .map_err(|_| UdevError::MalformedFrame("invalid SEQNUM"))?,
            None => 0,
        };
        let devtype = properties.get("DEVTYPE").cloned();
        let tags = properties
            .get("TAGS")
            .map(|t| {
                t.split(':')
                    .filter(|s| !s.is_empty())
                    .take(crate::rules::MAX_TAGS)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();

        let expected_sub_hash = murmur2_32(subsystem.as_bytes());
        if header.filter_subsystem_hash != expected_sub_hash {
            return Err(UdevError::MalformedFrame("subsystem filter hash mismatch"));
        }
        let expected_devtype_hash = devtype
            .as_deref()
            .map(|d| murmur2_32(d.as_bytes()))
            .unwrap_or(0);
        if header.filter_devtype_hash != expected_devtype_hash {
            return Err(UdevError::MalformedFrame("devtype filter hash mismatch"));
        }

        Ok((
            header,
            Self {
                action,
                devpath,
                seqnum,
                subsystem,
                devtype,
                properties,
                tags,
            },
        ))
    }
}

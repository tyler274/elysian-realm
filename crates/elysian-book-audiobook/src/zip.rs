//! Minimal pure-safe stored (uncompressed) ZIP writer complying with EPUB
//! OCF 3.3 §3.3 (`mimetype` stored first, uncompressed, zero extra field).

use crate::AudiobookError;

const LOCAL_HEADER_SIG: u32 = 0x0403_4B50;
const CENTRAL_HEADER_SIG: u32 = 0x0201_4B50;
const EOCD_SIG: u32 = 0x0605_4B50;
/// Maximum single entry size (64 MiB).
pub const MAX_ZIP_ENTRY_BYTES: usize = 64 * 1024 * 1024;
/// Maximum archive entry count.
pub const MAX_ZIP_ENTRIES: usize = 4096;

/// Computes the standard IEEE 802.3 CRC-32 checksum used by ZIP headers.
#[must_use]
pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// Returns `true` iff `name` is a safe relative ZIP archive path without
/// leading slashes, backslashes, NUL bytes, or `..` traversal components.
#[must_use]
pub fn is_safe_zip_path(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes[0] == b'/' {
        return false;
    }
    let mut comp_start = 0usize;
    let mut i = 0usize;
    while i <= bytes.len() {
        if i < bytes.len() && (bytes[i] == b'\\' || bytes[i] == 0) {
            return false;
        }
        if i == bytes.len() || bytes[i] == b'/' {
            let comp = &bytes[comp_start..i];
            if comp.is_empty() || comp == b"." || comp == b".." {
                return false;
            }
            comp_start = i + 1;
        }
        i += 1;
    }
    true
}

struct ZipEntry {
    name: String,
    data: Vec<u8>,
}

/// Deterministic stored-method ZIP builder for EPUB 3 containers.
#[derive(Default)]
pub struct ZipArchiveBuilder {
    entries: Vec<ZipEntry>,
}

impl ZipArchiveBuilder {
    /// Creates an empty archive builder.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a stored (uncompressed) file entry after validating its path and bounds.
    pub fn add_stored(
        &mut self,
        name: impl Into<String>,
        data: Vec<u8>,
    ) -> Result<(), AudiobookError> {
        let name = name.into();
        if !is_safe_zip_path(&name) {
            return Err(AudiobookError::InvalidPath(name));
        }
        if self.entries.len() >= MAX_ZIP_ENTRIES {
            return Err(AudiobookError::LimitExceeded("zip entry count"));
        }
        if data.len() > MAX_ZIP_ENTRY_BYTES {
            return Err(AudiobookError::LimitExceeded("zip entry bytes"));
        }
        if self.entries.iter().any(|e| e.name == name) {
            return Err(AudiobookError::InvalidFormat(format!(
                "duplicate zip entry: {name}"
            )));
        }
        self.entries.push(ZipEntry { name, data });
        Ok(())
    }

    /// Serializes all entries into a complete stored-method ZIP archive.
    ///
    /// Enforces that when `mimetype` is present it is the very first entry.
    pub fn finish(&self) -> Result<Vec<u8>, AudiobookError> {
        if let Some(idx) = self.entries.iter().position(|e| e.name == "mimetype")
            && idx != 0
        {
            return Err(AudiobookError::InvalidFormat(
                "EPUB mimetype entry must be first in archive".to_owned(),
            ));
        }

        let mut out = Vec::new();
        let mut cd = Vec::new();

        for entry in &self.entries {
            let name_bytes = entry.name.as_bytes();
            let local_offset = u32::try_from(out.len())
                .map_err(|_| AudiobookError::LimitExceeded("zip offset exceeds u32"))?;
            let data_len = u32::try_from(entry.data.len())
                .map_err(|_| AudiobookError::LimitExceeded("zip entry exceeds u32"))?;
            let name_len = u16::try_from(name_bytes.len())
                .map_err(|_| AudiobookError::LimitExceeded("zip name exceeds u16"))?;
            let crc = crc32_ieee(&entry.data);

            // Local file header (30 bytes + name).
            out.extend_from_slice(&LOCAL_HEADER_SIG.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes()); // version needed
            out.extend_from_slice(&0u16.to_le_bytes()); // flags
            out.extend_from_slice(&0u16.to_le_bytes()); // method: stored
            out.extend_from_slice(&0u16.to_le_bytes()); // mod time
            out.extend_from_slice(&0x5421u16.to_le_bytes()); // mod date (deterministic)
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&data_len.to_le_bytes());
            out.extend_from_slice(&data_len.to_le_bytes());
            out.extend_from_slice(&name_len.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // extra len = 0 (OCF 3.3 §3.3)
            out.extend_from_slice(name_bytes);
            out.extend_from_slice(&entry.data);

            // Central directory header (46 bytes + name).
            cd.extend_from_slice(&CENTRAL_HEADER_SIG.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes()); // version made by
            cd.extend_from_slice(&20u16.to_le_bytes()); // version needed
            cd.extend_from_slice(&0u16.to_le_bytes()); // flags
            cd.extend_from_slice(&0u16.to_le_bytes()); // method: stored
            cd.extend_from_slice(&0u16.to_le_bytes()); // mod time
            cd.extend_from_slice(&0x5421u16.to_le_bytes()); // mod date
            cd.extend_from_slice(&crc.to_le_bytes());
            cd.extend_from_slice(&data_len.to_le_bytes());
            cd.extend_from_slice(&data_len.to_le_bytes());
            cd.extend_from_slice(&name_len.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes()); // extra len
            cd.extend_from_slice(&0u16.to_le_bytes()); // comment len
            cd.extend_from_slice(&0u16.to_le_bytes()); // disk number
            cd.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
            cd.extend_from_slice(&0u32.to_le_bytes()); // external attrs
            cd.extend_from_slice(&local_offset.to_le_bytes());
            cd.extend_from_slice(name_bytes);
        }

        let cd_offset = u32::try_from(out.len())
            .map_err(|_| AudiobookError::LimitExceeded("zip central dir offset"))?;
        let cd_size = u32::try_from(cd.len())
            .map_err(|_| AudiobookError::LimitExceeded("zip central dir size"))?;
        let count = u16::try_from(self.entries.len())
            .map_err(|_| AudiobookError::LimitExceeded("zip entry count"))?;

        out.extend_from_slice(&cd);
        out.extend_from_slice(&EOCD_SIG.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // disk
        out.extend_from_slice(&0u16.to_le_bytes()); // cd start disk
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // comment len
        Ok(out)
    }
}

/// Parses and CRC-verifies every entry inside a stored-method ZIP archive,
/// returning `(name, bytes)` pairs in archive order.
pub fn read_stored_zip(archive: &[u8]) -> Result<Vec<(String, Vec<u8>)>, AudiobookError> {
    let mut pos = 0usize;
    let mut entries = Vec::new();
    while pos + 4 <= archive.len() {
        let sig = u32::from_le_bytes([
            archive[pos],
            archive[pos + 1],
            archive[pos + 2],
            archive[pos + 3],
        ]);
        if sig == CENTRAL_HEADER_SIG || sig == EOCD_SIG {
            break;
        }
        if sig != LOCAL_HEADER_SIG || pos + 30 > archive.len() {
            return Err(AudiobookError::InvalidFormat(
                "corrupt zip local header".to_owned(),
            ));
        }
        let method = u16::from_le_bytes([archive[pos + 8], archive[pos + 9]]);
        if method != 0 {
            return Err(AudiobookError::InvalidFormat(
                "non-stored zip entry".to_owned(),
            ));
        }
        let expected_crc = u32::from_le_bytes([
            archive[pos + 14],
            archive[pos + 15],
            archive[pos + 16],
            archive[pos + 17],
        ]);
        let comp_size = u32::from_le_bytes([
            archive[pos + 18],
            archive[pos + 19],
            archive[pos + 20],
            archive[pos + 21],
        ]) as usize;
        let name_len = u16::from_le_bytes([archive[pos + 26], archive[pos + 27]]) as usize;
        let extra_len = u16::from_le_bytes([archive[pos + 28], archive[pos + 29]]) as usize;

        let name_start = pos.checked_add(30).ok_or(AudiobookError::Overflow)?;
        let name_end = name_start
            .checked_add(name_len)
            .ok_or(AudiobookError::Overflow)?;
        let data_start = name_end
            .checked_add(extra_len)
            .ok_or(AudiobookError::Overflow)?;
        let data_end = data_start
            .checked_add(comp_size)
            .ok_or(AudiobookError::Overflow)?;
        if data_end > archive.len() {
            return Err(AudiobookError::InvalidFormat(
                "truncated zip entry".to_owned(),
            ));
        }
        let name = std::str::from_utf8(&archive[name_start..name_end])
            .map_err(|_| AudiobookError::InvalidFormat("non-UTF-8 zip entry name".to_owned()))?
            .to_owned();
        let data = archive[data_start..data_end].to_vec();
        if crc32_ieee(&data) != expected_crc {
            return Err(AudiobookError::InvalidFormat(format!(
                "CRC mismatch for {name}"
            )));
        }
        entries.push((name, data));
        pos = data_end;
    }
    Ok(entries)
}

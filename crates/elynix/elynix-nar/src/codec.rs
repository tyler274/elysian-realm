//! Canonical `nix-archive-1` wire encoder, strict decoder, and streaming SHA-256 hasher.

use std::fmt;
use std::fs;
use std::io::{self, Read, Write};
use std::path::Path;

use elynix_compat::Sha256;

/// Canonical NAR magic string.
pub const NAR_MAGIC: &[u8] = b"nix-archive-1";

/// Default maximum byte length of any single string or file node (`256 MiB`).
pub const DEFAULT_MAX_NODE_BYTES: u64 = 256 * 1024 * 1024;

/// Default maximum entries allowed inside a single directory node.
pub const DEFAULT_MAX_ENTRIES: usize = 65_536;

/// Default maximum directory nesting depth.
pub const DEFAULT_MAX_DEPTH: usize = 256;

/// Resource limits enforced while decoding a NAR stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NarLimits {
    /// Maximum byte size of a single regular file or string token.
    pub max_node_bytes: u64,
    /// Maximum entries in any single directory node.
    pub max_entries: usize,
    /// Maximum directory recursion depth.
    pub max_depth: usize,
}

impl Default for NarLimits {
    fn default() -> Self {
        Self {
            max_node_bytes: DEFAULT_MAX_NODE_BYTES,
            max_entries: DEFAULT_MAX_ENTRIES,
            max_depth: DEFAULT_MAX_DEPTH,
        }
    }
}

/// Errors produced while encoding, decoding, or validating a NAR archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NarError {
    /// Underlying I/O error message.
    Io(String),
    /// Unexpected end of input before completing a token or node.
    UnexpectedEof,
    /// Magic header did not match `nix-archive-1`.
    InvalidMagic,
    /// Expected a specific framing token (e.g. `(`, `type`, `)`).
    UnexpectedToken(String),
    /// Unknown NAR node type tag.
    InvalidNodeType(String),
    /// Non-zero byte encountered inside 8-byte alignment padding.
    NonZeroPadding,
    /// Directory entry name was empty, `.`, `..`, or contained `/` or NUL.
    InvalidEntryName(String),
    /// Directory entries were not in strictly ascending bytewise order.
    UnsortedOrDuplicateEntry {
        /// Previous entry name.
        prev: String,
        /// Out-of-order or duplicate entry name.
        current: String,
    },
    /// Decoded token length exceeded configured limit or overflowed `usize`.
    LengthOverflow(u64),
    /// Directory contained more entries than allowed.
    TooManyEntries,
    /// Directory nesting exceeded configured depth limit.
    DepthExceeded,
    /// Trailing unread bytes remained after the root NAR node.
    TrailingBytes,
}

impl fmt::Display for NarError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(msg) => write!(f, "NAR I/O error: {msg}"),
            Self::UnexpectedEof => write!(f, "unexpected EOF in NAR stream"),
            Self::InvalidMagic => write!(f, "invalid NAR magic header"),
            Self::UnexpectedToken(tok) => write!(f, "unexpected NAR token: {tok}"),
            Self::InvalidNodeType(t) => write!(f, "invalid NAR node type: {t}"),
            Self::NonZeroPadding => write!(f, "non-zero padding byte in NAR stream"),
            Self::InvalidEntryName(name) => write!(f, "invalid NAR directory entry name: {name}"),
            Self::UnsortedOrDuplicateEntry { prev, current } => {
                write!(
                    f,
                    "unsorted or duplicate NAR entry {current:?} after {prev:?}"
                )
            }
            Self::LengthOverflow(n) => write!(f, "NAR token length exceeds limit: {n}"),
            Self::TooManyEntries => write!(f, "NAR directory entry count exceeded limit"),
            Self::DepthExceeded => write!(f, "NAR directory nesting depth exceeded limit"),
            Self::TrailingBytes => write!(f, "trailing bytes after root NAR node"),
        }
    }
}

impl std::error::Error for NarError {}

impl From<io::Error> for NarError {
    fn from(err: io::Error) -> Self {
        Self::Io(err.to_string())
    }
}

/// A directory entry inside a [`NarNode::Directory`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirEntry {
    /// Entry file name (strictly validated; no `/`, NUL, `.`, or `..`).
    pub name: Vec<u8>,
    /// Child node.
    pub node: NarNode,
}

/// In-memory representation of a canonical NAR node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NarNode {
    /// Regular file with optional executable bit.
    Regular {
        /// Whether the executable flag is set.
        executable: bool,
        /// Raw file bytes.
        contents: Vec<u8>,
    },
    /// Symbolic link target bytes.
    Symlink {
        /// Raw symlink target bytes.
        target: Vec<u8>,
    },
    /// Directory containing strictly sorted, uniquely named entries.
    Directory {
        /// Strictly ascending bytewise sorted child entries.
        entries: Vec<DirEntry>,
    },
}

/// Summary statistics returned by streaming NAR hashing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NarStats {
    /// Total encoded NAR size in bytes.
    pub byte_len: u64,
    /// SHA-256 digest of the canonical NAR byte stream.
    pub sha256: [u8; 32],
}

/// Return `true` if `name` is a valid canonical NAR directory entry name.
#[must_use]
pub fn is_valid_entry_name(name: &[u8]) -> bool {
    !name.is_empty() && name != b"." && name != b".." && !name.iter().any(|&b| b == b'/' || b == 0)
}

/// Validate a single NAR directory entry name.
pub fn validate_entry_name(name: &[u8]) -> Result<(), NarError> {
    if !is_valid_entry_name(name) {
        return Err(NarError::InvalidEntryName(
            String::from_utf8_lossy(name).into_owned(),
        ));
    }
    Ok(())
}

/// Compute padded byte length rounded up to an 8-byte boundary (checked).
#[must_use]
pub fn padded_len(len: u64) -> Option<u64> {
    let rem = len % 8;
    if rem == 0 {
        Some(len)
    } else {
        len.checked_add(8 - rem)
    }
}

struct HashSink {
    hasher: Sha256,
    byte_len: u64,
}

impl HashSink {
    fn new() -> Self {
        Self {
            hasher: Sha256::new(),
            byte_len: 0,
        }
    }

    fn write_all(&mut self, bytes: &[u8]) -> Result<(), NarError> {
        self.byte_len = self
            .byte_len
            .checked_add(bytes.len() as u64)
            .ok_or(NarError::LengthOverflow(self.byte_len))?;
        self.hasher.update(bytes);
        Ok(())
    }

    fn finish(self) -> NarStats {
        NarStats {
            byte_len: self.byte_len,
            sha256: self.hasher.finalize(),
        }
    }
}

fn write_token<F>(mut sink: F, data: &[u8]) -> Result<(), NarError>
where
    F: FnMut(&[u8]) -> Result<(), NarError>,
{
    let len = data.len() as u64;
    sink(&len.to_le_bytes())?;
    sink(data)?;
    let rem = data.len() % 8;
    if rem != 0 {
        let zeros = [0u8; 8];
        sink(&zeros[..8 - rem])?;
    }
    Ok(())
}

fn write_node<F>(
    sink: &mut F,
    node: &NarNode,
    depth: usize,
    limits: NarLimits,
) -> Result<(), NarError>
where
    F: FnMut(&[u8]) -> Result<(), NarError>,
{
    if depth > limits.max_depth {
        return Err(NarError::DepthExceeded);
    }
    write_token(&mut *sink, b"(")?;
    match node {
        NarNode::Regular {
            executable,
            contents,
        } => {
            if (contents.len() as u64) > limits.max_node_bytes {
                return Err(NarError::LengthOverflow(contents.len() as u64));
            }
            write_token(&mut *sink, b"type")?;
            write_token(&mut *sink, b"regular")?;
            if *executable {
                write_token(&mut *sink, b"executable")?;
                write_token(&mut *sink, b"")?;
            }
            write_token(&mut *sink, b"contents")?;
            write_token(&mut *sink, contents)?;
        }
        NarNode::Symlink { target } => {
            if (target.len() as u64) > limits.max_node_bytes {
                return Err(NarError::LengthOverflow(target.len() as u64));
            }
            write_token(&mut *sink, b"type")?;
            write_token(&mut *sink, b"symlink")?;
            write_token(&mut *sink, b"target")?;
            write_token(&mut *sink, target)?;
        }
        NarNode::Directory { entries } => {
            if entries.len() > limits.max_entries {
                return Err(NarError::TooManyEntries);
            }
            write_token(&mut *sink, b"type")?;
            write_token(&mut *sink, b"directory")?;
            let mut prev: Option<&[u8]> = None;
            for entry in entries {
                validate_entry_name(&entry.name)?;
                if let Some(p) = prev
                    && entry.name.as_slice() <= p
                {
                    return Err(NarError::UnsortedOrDuplicateEntry {
                        prev: String::from_utf8_lossy(p).into_owned(),
                        current: String::from_utf8_lossy(&entry.name).into_owned(),
                    });
                }
                prev = Some(&entry.name);
                write_token(&mut *sink, b"entry")?;
                write_token(&mut *sink, b"(")?;
                write_token(&mut *sink, b"name")?;
                write_token(&mut *sink, &entry.name)?;
                write_token(&mut *sink, b"node")?;
                write_node(sink, &entry.node, depth + 1, limits)?;
                write_token(&mut *sink, b")")?;
            }
        }
    }
    write_token(&mut *sink, b")")?;
    Ok(())
}

/// Encode a [`NarNode`] into its canonical `nix-archive-1` byte representation.
pub fn encode_nar(node: &NarNode) -> Result<Vec<u8>, NarError> {
    let mut out = Vec::new();
    let mut sink = |bytes: &[u8]| -> Result<(), NarError> {
        out.write_all(bytes)?;
        Ok(())
    };
    write_token(&mut sink, NAR_MAGIC)?;
    write_node(&mut sink, node, 0, NarLimits::default())?;
    Ok(out)
}

/// Stream-hash a [`NarNode`] into `(byte_len, sha256)` without buffering the entire archive.
pub fn hash_nar_node(node: &NarNode) -> Result<NarStats, NarError> {
    let mut hasher = HashSink::new();
    let mut sink = |bytes: &[u8]| hasher.write_all(bytes);
    write_token(&mut sink, NAR_MAGIC)?;
    write_node(&mut sink, node, 0, NarLimits::default())?;
    Ok(hasher.finish())
}

fn read_exact_or_eof<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<(), NarError> {
    reader.read_exact(buf).map_err(|e| {
        if e.kind() == io::ErrorKind::UnexpectedEof {
            NarError::UnexpectedEof
        } else {
            NarError::Io(e.to_string())
        }
    })
}

fn read_token<R: Read>(reader: &mut R, max_bytes: u64) -> Result<Vec<u8>, NarError> {
    let mut len_buf = [0u8; 8];
    read_exact_or_eof(reader, &mut len_buf)?;
    let len = u64::from_le_bytes(len_buf);
    if len > max_bytes {
        return Err(NarError::LengthOverflow(len));
    }
    let usize_len = usize::try_from(len).map_err(|_| NarError::LengthOverflow(len))?;
    let mut data = vec![0u8; usize_len];
    if usize_len > 0 {
        read_exact_or_eof(reader, &mut data)?;
    }
    let rem = usize_len % 8;
    if rem != 0 {
        let mut pad = [0u8; 8];
        let pad_len = 8 - rem;
        read_exact_or_eof(reader, &mut pad[..pad_len])?;
        if pad[..pad_len].iter().any(|&b| b != 0) {
            return Err(NarError::NonZeroPadding);
        }
    }
    Ok(data)
}

fn expect_token<R: Read>(reader: &mut R, expected: &[u8]) -> Result<(), NarError> {
    let got = read_token(reader, expected.len() as u64)?;
    if got.as_slice() != expected {
        return Err(NarError::UnexpectedToken(
            String::from_utf8_lossy(&got).into_owned(),
        ));
    }
    Ok(())
}

fn read_node<R: Read>(
    reader: &mut R,
    depth: usize,
    limits: NarLimits,
) -> Result<NarNode, NarError> {
    if depth > limits.max_depth {
        return Err(NarError::DepthExceeded);
    }
    expect_token(reader, b"(")?;
    expect_token(reader, b"type")?;
    let node_type = read_token(reader, 16)?;
    match node_type.as_slice() {
        b"regular" => {
            let mut next = read_token(reader, 16)?;
            let executable = if next.as_slice() == b"executable" {
                expect_token(reader, b"")?;
                next = read_token(reader, 16)?;
                true
            } else {
                false
            };
            if next.as_slice() != b"contents" {
                return Err(NarError::UnexpectedToken(
                    String::from_utf8_lossy(&next).into_owned(),
                ));
            }
            let contents = read_token(reader, limits.max_node_bytes)?;
            expect_token(reader, b")")?;
            Ok(NarNode::Regular {
                executable,
                contents,
            })
        }
        b"symlink" => {
            expect_token(reader, b"target")?;
            let target = read_token(reader, limits.max_node_bytes)?;
            expect_token(reader, b")")?;
            Ok(NarNode::Symlink { target })
        }
        b"directory" => {
            let mut entries = Vec::new();
            let mut prev_name: Option<Vec<u8>> = None;
            loop {
                let tag = read_token(reader, 16)?;
                if tag.as_slice() == b")" {
                    break;
                }
                if tag.as_slice() != b"entry" {
                    return Err(NarError::UnexpectedToken(
                        String::from_utf8_lossy(&tag).into_owned(),
                    ));
                }
                if entries.len() >= limits.max_entries {
                    return Err(NarError::TooManyEntries);
                }
                expect_token(reader, b"(")?;
                expect_token(reader, b"name")?;
                let name = read_token(reader, limits.max_node_bytes)?;
                validate_entry_name(&name)?;
                if let Some(prev) = &prev_name
                    && name <= *prev
                {
                    return Err(NarError::UnsortedOrDuplicateEntry {
                        prev: String::from_utf8_lossy(prev).into_owned(),
                        current: String::from_utf8_lossy(&name).into_owned(),
                    });
                }
                expect_token(reader, b"node")?;
                let node = read_node(reader, depth + 1, limits)?;
                expect_token(reader, b")")?;
                prev_name = Some(name.clone());
                entries.push(DirEntry { name, node });
            }
            Ok(NarNode::Directory { entries })
        }
        other => Err(NarError::InvalidNodeType(
            String::from_utf8_lossy(other).into_owned(),
        )),
    }
}

/// Strictly decode a canonical NAR byte slice using default limits.
pub fn decode_nar(bytes: &[u8]) -> Result<NarNode, NarError> {
    decode_nar_with_limits(bytes, NarLimits::default())
}

/// Strictly decode a canonical NAR byte slice using caller-provided limits.
pub fn decode_nar_with_limits(bytes: &[u8], limits: NarLimits) -> Result<NarNode, NarError> {
    let mut cursor = io::Cursor::new(bytes);
    let magic = read_token(&mut cursor, NAR_MAGIC.len() as u64)?;
    if magic.as_slice() != NAR_MAGIC {
        return Err(NarError::InvalidMagic);
    }
    let root = read_node(&mut cursor, 0, limits)?;
    if (cursor.position() as usize) != bytes.len() {
        return Err(NarError::TrailingBytes);
    }
    Ok(root)
}

/// Stream a filesystem path (file, symlink, or directory tree) straight into NAR hash stats.
pub fn dump_path_stats(path: &Path) -> Result<NarStats, NarError> {
    let mut hasher = HashSink::new();
    let mut sink = |bytes: &[u8]| hasher.write_all(bytes);
    write_token(&mut sink, NAR_MAGIC)?;
    dump_fs_node(&mut sink, path, 0, NarLimits::default())?;
    Ok(hasher.finish())
}

fn dump_fs_node<F>(
    sink: &mut F,
    path: &Path,
    depth: usize,
    limits: NarLimits,
) -> Result<(), NarError>
where
    F: FnMut(&[u8]) -> Result<(), NarError>,
{
    if depth > limits.max_depth {
        return Err(NarError::DepthExceeded);
    }
    let meta = fs::symlink_metadata(path)?;
    write_token(&mut *sink, b"(")?;
    if meta.file_type().is_symlink() {
        use std::os::unix::ffi::OsStrExt;
        let target = fs::read_link(path)?;
        write_token(&mut *sink, b"type")?;
        write_token(&mut *sink, b"symlink")?;
        write_token(&mut *sink, b"target")?;
        write_token(&mut *sink, target.as_os_str().as_bytes())?;
    } else if meta.file_type().is_file() {
        use std::os::unix::fs::PermissionsExt;
        let executable = (meta.permissions().mode() & 0o111) != 0;
        let len = meta.len();
        write_token(&mut *sink, b"type")?;
        write_token(&mut *sink, b"regular")?;
        if executable {
            write_token(&mut *sink, b"executable")?;
            write_token(&mut *sink, b"")?;
        }
        write_token(&mut *sink, b"contents")?;
        sink(&len.to_le_bytes())?;
        let mut f = fs::File::open(path)?;
        let mut buf = [0u8; 8192];
        let mut remaining = len;
        while remaining > 0 {
            let n = f.read(&mut buf)?;
            if n == 0 {
                return Err(NarError::UnexpectedEof);
            }
            sink(&buf[..n])?;
            remaining = remaining.saturating_sub(n as u64);
        }
        let rem = (len % 8) as usize;
        if rem != 0 {
            let zeros = [0u8; 8];
            sink(&zeros[..8 - rem])?;
        }
    } else if meta.file_type().is_dir() {
        use std::os::unix::ffi::OsStrExt;
        let mut items: Vec<(Vec<u8>, std::path::PathBuf)> = Vec::new();
        for entry in fs::read_dir(path)? {
            let entry = entry?;
            let name = entry.file_name().as_bytes().to_vec();
            validate_entry_name(&name)?;
            items.push((name, entry.path()));
        }
        items.sort_by(|a, b| a.0.cmp(&b.0));
        write_token(&mut *sink, b"type")?;
        write_token(&mut *sink, b"directory")?;
        for (name, child) in items {
            write_token(&mut *sink, b"entry")?;
            write_token(&mut *sink, b"(")?;
            write_token(&mut *sink, b"name")?;
            write_token(&mut *sink, &name)?;
            write_token(&mut *sink, b"node")?;
            dump_fs_node(sink, &child, depth + 1, limits)?;
            write_token(&mut *sink, b")")?;
        }
    } else {
        return Err(NarError::InvalidNodeType(format!(
            "unsupported filesystem entry: {}",
            path.display()
        )));
    }
    write_token(&mut *sink, b")")?;
    Ok(())
}

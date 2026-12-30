// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Pure-safe `notes`, Git `bundle` v2 header codec, `.gitmodules` validator,
//! and Git LFS v1 `filter-process` pkt-line and pointer codecs.

use crate::MergeError;
use elygit_core::fsck::validate_repo_path;
use elygit_core::object::{HashAlgo, ObjectId};
use elygit_core::refs::validate_refname;
use std::collections::BTreeMap;

/// Default Git notes namespace ref.
pub const DEFAULT_NOTES_REF: &str = "refs/notes/commits";
/// Canonical Git bundle v2 header banner.
pub const BUNDLE_V2_HEADER: &str = "# v2 git bundle\n";
/// Canonical Git LFS v1 pointer version URI.
pub const LFS_POINTER_VERSION: &str = "https://git-lfs.github.com/spec/v1";

/// In-memory Git notes store keyed by target [`ObjectId`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotesStore {
    notes_ref: String,
    entries: BTreeMap<ObjectId, String>,
}

impl NotesStore {
    /// Creates a notes store bound to a validated `refs/notes/*` refname.
    pub fn new(notes_ref: &str) -> Result<Self, MergeError> {
        validate_refname(notes_ref)?;
        if !notes_ref.starts_with("refs/notes/") {
            return Err(MergeError::Core(elygit_core::GitError::InvalidRefName));
        }
        Ok(Self {
            notes_ref: notes_ref.to_owned(),
            entries: BTreeMap::new(),
        })
    }

    /// Returns the notes reference name.
    #[must_use]
    pub fn notes_ref(&self) -> &str {
        &self.notes_ref
    }

    /// Attaches or replaces the note on `target`.
    pub fn add(&mut self, target: ObjectId, note: &str) {
        self.entries.insert(target, note.to_owned());
    }

    /// Reads the note on `target`.
    #[must_use]
    pub fn show(&self, target: &ObjectId) -> Option<&str> {
        self.entries.get(target).map(String::as_str)
    }

    /// Removes any note on `target`.
    pub fn remove(&mut self, target: &ObjectId) -> Option<String> {
        self.entries.remove(target)
    }

    /// Lists all `(target_oid, note)` pairs in sorted OID order.
    #[must_use]
    pub fn list(&self) -> Vec<(ObjectId, &str)> {
        self.entries.iter().map(|(k, v)| (*k, v.as_str())).collect()
    }
}

/// Decoded Git bundle v2 header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundleV2Header {
    /// Prerequisite commit OIDs prefixed with `-`.
    pub prerequisites: Vec<(ObjectId, String)>,
    /// Exported `(oid, refname)` pairs.
    pub refs: Vec<(ObjectId, String)>,
}

/// Formats a canonical Git bundle v2 header.
pub fn format_bundle_v2_header(header: &BundleV2Header) -> Result<String, MergeError> {
    let mut out = String::from(BUNDLE_V2_HEADER);
    for (oid, comment) in &header.prerequisites {
        out.push('-');
        out.push_str(&oid.to_hex_string());
        if !comment.is_empty() {
            if comment.bytes().any(|b| b == b'\n' || b == b'\r' || b == 0) {
                return Err(MergeError::InvalidBundle(
                    "bundle prerequisite comment contains control character".into(),
                ));
            }
            out.push(' ');
            out.push_str(comment);
        }
        out.push('\n');
    }
    for (oid, refname) in &header.refs {
        if refname != "HEAD" {
            validate_refname(refname)?;
        }
        out.push_str(&oid.to_hex_string());
        out.push(' ');
        out.push_str(refname);
        out.push('\n');
    }
    out.push('\n');
    Ok(out)
}

/// Parses and validates a Git bundle v2 header.
pub fn parse_bundle_v2_header(input: &str) -> Result<BundleV2Header, MergeError> {
    let rest = input
        .strip_prefix(BUNDLE_V2_HEADER)
        .ok_or_else(|| MergeError::InvalidBundle("missing '# v2 git bundle' banner".into()))?;
    let mut prerequisites = Vec::new();
    let mut refs = Vec::new();
    let mut saw_blank = false;

    for line in rest.lines() {
        if line.is_empty() {
            saw_blank = true;
            break;
        }
        if let Some(prereq) = line.strip_prefix('-') {
            let (hex, comment) = match prereq.split_once(' ') {
                Some((h, c)) => (h, c.to_owned()),
                None => (prereq, String::new()),
            };
            prerequisites.push((ObjectId::from_hex(hex.as_bytes())?, comment));
        } else {
            let (hex, refname) = line
                .split_once(' ')
                .ok_or_else(|| MergeError::InvalidBundle(format!("malformed ref line: {line}")))?;
            if refname != "HEAD" {
                validate_refname(refname)?;
            }
            refs.push((ObjectId::from_hex(hex.as_bytes())?, refname.to_owned()));
        }
    }
    if !saw_blank {
        return Err(MergeError::InvalidBundle(
            "bundle header missing blank-line terminator".into(),
        ));
    }
    Ok(BundleV2Header {
        prerequisites,
        refs,
    })
}

/// Validated `.gitmodules` submodule definition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubmoduleSpec {
    /// Submodule logical name.
    pub name: String,
    /// Validated repository-relative checkout path.
    pub path: String,
    /// Validated remote URL (`https://`, `ssh://`, `git://`, or SCP-like `git@host:repo`).
    pub url: String,
}

fn has_scheme_ignore_ascii_case(bytes: &[u8], prefix: &[u8]) -> bool {
    bytes.len() >= prefix.len() && bytes[..prefix.len()].eq_ignore_ascii_case(prefix)
}

fn find_scheme_sep(bytes: &[u8]) -> Option<usize> {
    if bytes.len() < 3 {
        return None;
    }
    let mut i = 0;
    while i + 3 <= bytes.len() {
        if bytes[i] == b':' && bytes[i + 1] == b'/' && bytes[i + 2] == b'/' {
            return Some(i + 3);
        }
        i += 1;
    }
    None
}

/// Validates a submodule URL rejecting `ext::`, `file://`, embedded credentials,
/// control/whitespace bytes, shell metacharacters, and leading-`'-'` hosts.
#[must_use]
pub fn is_safe_submodule_url(url: &str) -> bool {
    let bytes = url.as_bytes();
    if bytes.is_empty()
        || bytes[0] == b'-'
        || has_scheme_ignore_ascii_case(bytes, b"ext::")
        || has_scheme_ignore_ascii_case(bytes, b"file://")
    {
        return false;
    }
    let is_bad_byte = |b: u8| -> bool {
        b <= 0x20
            || b == 0x7f
            || matches!(
                b,
                b';' | b'|' | b'&' | b'`' | b'$' | b'\\' | b'\'' | b'"' | b'(' | b')' | b'<' | b'>'
            )
    };
    if bytes.iter().any(|&b| is_bad_byte(b)) {
        return false;
    }
    if let Some(auth_start) = find_scheme_sep(bytes) {
        let mut i = auth_start;
        if i < bytes.len() && bytes[i] == b'-' {
            return false;
        }
        while i < bytes.len() && bytes[i] != b'/' && bytes[i] != b'?' && bytes[i] != b'#' {
            if bytes[i] == b'@' {
                return false;
            }
            i += 1;
        }
        return has_scheme_ignore_ascii_case(bytes, b"https://")
            || has_scheme_ignore_ascii_case(bytes, b"ssh://")
            || has_scheme_ignore_ascii_case(bytes, b"git://");
    }
    // Allow SCP-style git@host:path only without traversal or option-like host.
    let mut host_start = 0usize;
    let mut has_colon = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'@' && !has_colon {
            if i == 0 {
                return false;
            }
            host_start = i + 1;
        }
        if b == b':' {
            if i == host_start || bytes[host_start] == b'-' {
                return false;
            }
            has_colon = true;
        }
        if b == b'.' && i + 1 < bytes.len() && bytes[i + 1] == b'.' {
            return false;
        }
        i += 1;
    }
    has_colon && host_start < bytes.len() && bytes[host_start] != b'-'
}

/// Parses and validates `.gitmodules` content fail-closed.
pub fn parse_gitmodules(content: &str) -> Result<Vec<SubmoduleSpec>, MergeError> {
    let mut name: Option<String> = None;
    let mut path: Option<String> = None;
    let mut url: Option<String> = None;
    let mut out = Vec::new();

    let flush = |n: &mut Option<String>,
                 p: &mut Option<String>,
                 u: &mut Option<String>,
                 list: &mut Vec<SubmoduleSpec>|
     -> Result<(), MergeError> {
        if let Some(sub_name) = n.take() {
            let sub_path = p
                .take()
                .ok_or_else(|| MergeError::InvalidSubmodule("missing submodule path".into()))?;
            let sub_url = u
                .take()
                .ok_or_else(|| MergeError::InvalidSubmodule("missing submodule url".into()))?;
            validate_repo_path(sub_path.as_bytes())?;
            if !is_safe_submodule_url(&sub_url) {
                return Err(MergeError::InvalidSubmodule(format!(
                    "unsafe submodule url: {sub_url}"
                )));
            }
            list.push(SubmoduleSpec {
                name: sub_name,
                path: sub_path,
                url: sub_url,
            });
        }
        Ok(())
    };

    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(rest) = line
            .strip_prefix("[submodule \"")
            .and_then(|s| s.strip_suffix("\"]"))
        {
            flush(&mut name, &mut path, &mut url, &mut out)?;
            if rest.is_empty()
                || rest.contains("..")
                || rest.contains('/')
                || rest.contains('\\')
                || rest.bytes().any(|b| b < 0x20 || b == 0x7f)
            {
                return Err(MergeError::InvalidSubmodule(format!(
                    "unsafe submodule name: {rest}"
                )));
            }
            name = Some(rest.to_owned());
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            match k.trim() {
                "path" => path = Some(v.trim().to_owned()),
                "url" => url = Some(v.trim().to_owned()),
                _ => {}
            }
        }
    }
    flush(&mut name, &mut path, &mut url, &mut out)?;
    Ok(out)
}

/// Decoded Git LFS v1 pointer object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LfsPointer {
    /// Content SHA-256 [`ObjectId`].
    pub oid: ObjectId,
    /// Exact external blob size in bytes.
    pub size: u64,
}

impl LfsPointer {
    /// Formats this pointer in canonical Git LFS v1 text format.
    #[must_use]
    pub fn encode(&self) -> String {
        format!(
            "version {LFS_POINTER_VERSION}\noid sha256:{}\nsize {}\n",
            self.oid.to_hex_string(),
            self.size
        )
    }

    /// Parses and validates a Git LFS v1 pointer strictly.
    pub fn decode(text: &str) -> Result<Self, MergeError> {
        let mut saw_version = false;
        let mut oid: Option<ObjectId> = None;
        let mut size: Option<u64> = None;

        for line in text.lines() {
            if let Some(v) = line.strip_prefix("version ") {
                if v != LFS_POINTER_VERSION {
                    return Err(MergeError::InvalidLfs(
                        "unsupported LFS pointer version".into(),
                    ));
                }
                saw_version = true;
            } else if let Some(h) = line.strip_prefix("oid sha256:") {
                let parsed = ObjectId::from_hex(h.as_bytes())?;
                if parsed.algo() != HashAlgo::Sha256 {
                    return Err(MergeError::InvalidLfs("LFS oid must be sha256".into()));
                }
                oid = Some(parsed);
            } else if let Some(s) = line.strip_prefix("size ") {
                size = Some(
                    s.parse::<u64>()
                        .map_err(|_| MergeError::InvalidLfs("invalid LFS size".into()))?,
                );
            } else {
                return Err(MergeError::InvalidLfs(format!(
                    "unexpected LFS line: {line}"
                )));
            }
        }
        if !saw_version {
            return Err(MergeError::InvalidLfs("missing LFS version line".into()));
        }
        Ok(Self {
            oid: oid.ok_or_else(|| MergeError::InvalidLfs("missing LFS oid line".into()))?,
            size: size.ok_or_else(|| MergeError::InvalidLfs("missing LFS size line".into()))?,
        })
    }
}

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

/// Encodes one Git pkt-line frame (`4`-hex length prefix including itself).
pub fn encode_pkt_line(payload: &[u8]) -> Result<Vec<u8>, MergeError> {
    let total = payload
        .len()
        .checked_add(4)
        .ok_or_else(|| MergeError::InvalidLfs("pkt-line overflow".into()))?;
    if total > 65_520 {
        return Err(MergeError::InvalidLfs(
            "pkt-line exceeds 65520 bytes".into(),
        ));
    }
    let mut out = Vec::with_capacity(total);
    let len_hdr = [
        HEX_LOWER[(total >> 12) & 0xf],
        HEX_LOWER[(total >> 8) & 0xf],
        HEX_LOWER[(total >> 4) & 0xf],
        HEX_LOWER[total & 0xf],
    ];
    out.extend_from_slice(&len_hdr);
    out.extend_from_slice(payload);
    Ok(out)
}

/// Decodes a Git LFS `filter-process` pkt-line sequence up to a flush (`0000`).
pub fn decode_pkt_lines(mut input: &[u8]) -> Result<Vec<Vec<u8>>, MergeError> {
    let mut out = Vec::new();
    while input.len() >= 4 {
        let len_str = std::str::from_utf8(&input[..4])
            .map_err(|_| MergeError::InvalidLfs("non-UTF8 pkt-line length".into()))?;
        let len = usize::from_str_radix(len_str, 16)
            .map_err(|_| MergeError::InvalidLfs("invalid hex pkt-line length".into()))?;
        if len == 0 {
            return Ok(out);
        }
        if len < 4 || len > input.len() {
            return Err(MergeError::InvalidLfs("truncated pkt-line frame".into()));
        }
        out.push(input[4..len].to_vec());
        input = &input[len..];
    }
    Err(MergeError::InvalidLfs(
        "missing pkt-line flush (0000)".into(),
    ))
}

/// Validates a Git LFS `filter-process` handshake frame sequence.
pub fn validate_lfs_handshake(frames: &[Vec<u8>]) -> Result<(), MergeError> {
    let has_client = frames.iter().any(|f| f == b"git-filter-client\n");
    let has_version = frames.iter().any(|f| f == b"version=2\n");
    if !has_client || !has_version {
        return Err(MergeError::InvalidLfs(
            "LFS filter-process handshake requires git-filter-client and version=2".into(),
        ));
    }
    Ok(())
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_pkt_line_length_prefix_valid() {
        let payload: [u8; 4] = kani::any();
        let frame = encode_pkt_line(&payload).expect("4-byte payload always fits");
        assert_eq!(frame.len(), 8);
        assert_eq!(&frame[..4], b"0008");
        assert_eq!(&frame[4..], &payload);
    }

    #[kani::proof]
    fn kani_unsafe_submodule_urls_rejected() {
        assert!(!is_safe_submodule_url("ext::sh -c evil"));
        assert!(!is_safe_submodule_url("file:///etc/passwd"));
        assert!(!is_safe_submodule_url(
            "https://user:pass@example.org/repo.git"
        ));
        let pick: bool = kani::any();
        if pick {
            assert!(is_safe_submodule_url(
                "https://github.com/tyler274/elysian-realm.git"
            ));
        } else {
            assert!(is_safe_submodule_url(
                "ssh://github.com/tyler274/elysian-realm.git"
            ));
        }
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn notes_bundle_submodule_and_lfs_roundtrip() {
        let target = ObjectId::Sha1([9u8; 20]);
        let mut notes = NotesStore::new(DEFAULT_NOTES_REF).unwrap();
        notes.add(target, "verified");
        assert_eq!(notes.show(&target), Some("verified"));
        assert_eq!(notes.list().len(), 1);
        assert!(NotesStore::new("refs/heads/main").is_err());

        let bundle = BundleV2Header {
            prerequisites: vec![(target, "base".into())],
            refs: vec![(target, "refs/heads/main".into())],
        };
        let encoded = format_bundle_v2_header(&bundle).unwrap();
        assert_eq!(parse_bundle_v2_header(&encoded).unwrap(), bundle);

        let gm = "[submodule \"deps\"]\n\tpath = third_party/deps\n\turl = https://github.com/tyler274/elysian-realm.git\n";
        let subs = parse_gitmodules(gm).unwrap();
        assert_eq!(subs.len(), 1);
        assert!(
            parse_gitmodules("[submodule \"bad\"]\n\tpath = ../escape\n\turl = ext::id\n").is_err()
        );
        assert!(
            parse_gitmodules(
                "[submodule \"bad\\x\"]\n\tpath = ok\n\turl = https://example.org/r.git\n"
            )
            .is_err()
        );
        assert!(!is_safe_submodule_url("git@-oProxyCommand=true:org/r.git"));
        assert!(!is_safe_submodule_url("git@host;true:org/r.git"));
        assert!(!is_safe_submodule_url(
            "https://example.org/r.git\nmalicious"
        ));
        assert!(!is_safe_submodule_url("https://-bad/r.git"));
        let bad_bundle = BundleV2Header {
            prerequisites: vec![(target, "base\n0000 refs/heads/evil".into())],
            refs: vec![(target, "refs/heads/main".into())],
        };
        assert!(format_bundle_v2_header(&bad_bundle).is_err());

        let ptr = LfsPointer {
            oid: ObjectId::Sha256([0xab; 32]),
            size: 4096,
        };
        let txt = ptr.encode();
        assert_eq!(LfsPointer::decode(&txt).unwrap(), ptr);

        let mut stream = encode_pkt_line(b"git-filter-client\n").unwrap();
        stream.extend_from_slice(&encode_pkt_line(b"version=2\n").unwrap());
        stream.extend_from_slice(b"0000");
        let frames = decode_pkt_lines(&stream).unwrap();
        validate_lfs_handshake(&frames).unwrap();
    }
}

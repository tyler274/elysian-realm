// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Strict Git `fsck` tree-entry and path-traversal validator.
//!
//! Rejects `.`, `..`, NUL bytes, empty components, `/` and `\` separators,
//! invalid octal modes, duplicate/unsorted tree entries (using Git's exact
//! directory-trailing-`/` collation order), and `.git` spoofing across ASCII
//! case-folding, HFS+ default-ignorable codepoints, NTFS trailing dots/spaces,
//! and NTFS 8.3 short names (`git~1`).

use crate::GitError;
use crate::object::ObjectId;
use alloc::string::String;
use core::cmp::Ordering;

/// Validated Git tree entry mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryMode {
    /// Directory tree (`040000` / `40000`).
    Tree,
    /// Regular non-executable file (`100644`).
    Blob,
    /// Regular executable file (`100755`).
    Exec,
    /// Symbolic link (`120000`).
    Symlink,
    /// Submodule gitlink (`160000`).
    Gitlink,
}

impl EntryMode {
    /// True if this mode represents a directory tree entry (sorted with trailing `'/'`).
    #[must_use]
    pub const fn is_tree(self) -> bool {
        matches!(self, Self::Tree)
    }

    /// Parses canonical Git octal tree entry mode bytes.
    pub const fn from_octal_bytes(raw: &[u8]) -> Result<Self, GitError> {
        match raw {
            b"40000" | b"040000" => Ok(Self::Tree),
            b"100644" => Ok(Self::Blob),
            b"100755" => Ok(Self::Exec),
            b"120000" => Ok(Self::Symlink),
            b"160000" => Ok(Self::Gitlink),
            _ => Err(GitError::InvalidMode),
        }
    }

    /// Parses a numeric POSIX/Git mode value.
    pub const fn from_u32(mode: u32) -> Result<Self, GitError> {
        match mode {
            0o040000 => Ok(Self::Tree),
            0o100644 => Ok(Self::Blob),
            0o100755 => Ok(Self::Exec),
            0o120000 => Ok(Self::Symlink),
            0o160000 => Ok(Self::Gitlink),
            _ => Err(GitError::InvalidMode),
        }
    }
}

/// True if `ch` is stripped by HFS+ case-insensitive comparison (`git` `is_hfs_dotgit`).
#[must_use]
pub const fn is_hfs_ignorable(ch: char) -> bool {
    matches!(
        ch as u32,
        0x200C..=0x200F | 0x202A..=0x202E | 0x206A..=0x206F | 0xFEFF
    )
}

/// True if `name` equals or spoofs `.git` under ASCII case-folding, HFS+
/// ignorable-codepoint stripping, NTFS trailing dots/spaces, or NTFS `git~1`.
#[must_use]
pub fn is_git_dot_component(name: &str) -> bool {
    // Fast path: pure ASCII never contains HFS+ ignorable codepoints (U+200C..=U+FEFF),
    // and non-ASCII names without ignorable codepoints also avoid heap allocation.
    if name.is_ascii() || !name.chars().any(is_hfs_ignorable) {
        return is_git_dot_component_cleaned(name);
    }
    let mut cleaned = String::with_capacity(name.len());
    for ch in name.chars() {
        if !is_hfs_ignorable(ch) {
            cleaned.push(ch);
        }
    }
    is_git_dot_component_cleaned(&cleaned)
}

#[inline]
fn is_git_dot_component_cleaned(cleaned: &str) -> bool {
    let ntfs_trimmed = cleaned.trim_end_matches(['.', ' ']);
    if ntfs_trimmed.eq_ignore_ascii_case(".git") {
        return true;
    }
    // NTFS 8.3 short-name alias: "GIT~1" (optional trailing dots/spaces/stream "::...").
    let base = ntfs_trimmed.split(':').next().unwrap_or(ntfs_trimmed);
    let base = base.trim_end_matches(['.', ' ']);
    base.eq_ignore_ascii_case("git~1") || base.eq_ignore_ascii_case(".git")
}

/// Validates a single Git tree entry filename (no separators, NUL, `.`, `..`, or `.git` spoof).
pub fn validate_tree_entry_name(name: &[u8]) -> Result<(), GitError> {
    if name.is_empty() || name == b"." || name == b".." {
        return Err(GitError::InvalidPath);
    }
    if name.iter().any(|&b| b == 0 || b == b'/' || b == b'\\') {
        return Err(GitError::InvalidPath);
    }
    if let Ok(text) = core::str::from_utf8(name) {
        if is_git_dot_component(text) {
            return Err(GitError::InvalidPath);
        }
    } else {
        // Still reject raw byte-level ".git" even in non-UTF-8 entries.
        if name.eq_ignore_ascii_case(b".git") || name.eq_ignore_ascii_case(b"git~1") {
            return Err(GitError::InvalidPath);
        }
    }
    Ok(())
}

/// Validates a slash-delimited repository-relative path against traversal and `.git` spoofing.
pub fn validate_repo_path(path: &[u8]) -> Result<(), GitError> {
    if path.is_empty() || path[0] == b'/' || path[path.len() - 1] == b'/' {
        return Err(GitError::InvalidPath);
    }
    for component in path.split(|&b| b == b'/') {
        validate_tree_entry_name(component)?;
    }
    Ok(())
}

/// Compares two Git tree entries using Git's exact collation rule where
/// directories sort as if suffixed by `'/'` (`0x2f`).
#[must_use]
pub fn git_tree_entry_cmp(
    a_name: &[u8],
    a_is_tree: bool,
    b_name: &[u8],
    b_is_tree: bool,
) -> Ordering {
    let min_len = a_name.len().min(b_name.len());
    for i in 0..min_len {
        match a_name[i].cmp(&b_name[i]) {
            Ordering::Equal => continue,
            ord => return ord,
        }
    }
    let a_extra = if a_name.len() > min_len {
        Some(a_name[min_len])
    } else if a_is_tree {
        Some(b'/')
    } else {
        None
    };
    let b_extra = if b_name.len() > min_len {
        Some(b_name[min_len])
    } else if b_is_tree {
        Some(b'/')
    } else {
        None
    };
    a_extra.cmp(&b_extra)
}

/// Decoded Git tree entry validated by [`validate_tree_entries`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TreeEntry<'a> {
    /// Entry mode (`Tree`, `Blob`, `Exec`, `Symlink`, or `Gitlink`).
    pub mode: EntryMode,
    /// Raw entry name bytes (single path component).
    pub name: &'a [u8],
    /// Referenced object ID.
    pub oid: ObjectId,
}

/// Validates a full Git tree entry slice for safe names, duplicate names, and
/// strict canonical Git sorting order.
pub fn validate_tree_entries(entries: &[TreeEntry<'_>]) -> Result<(), GitError> {
    for (idx, entry) in entries.iter().enumerate() {
        validate_tree_entry_name(entry.name)?;
        if idx > 0 {
            let prev = &entries[idx - 1];
            // Git rejects duplicate raw names even if modes differ.
            if prev.name == entry.name {
                return Err(GitError::UnsortedOrDuplicateTree);
            }
            if git_tree_entry_cmp(
                prev.name,
                prev.mode.is_tree(),
                entry.name,
                entry.mode.is_tree(),
            ) != Ordering::Less
            {
                return Err(GitError::UnsortedOrDuplicateTree);
            }
        }
    }
    Ok(())
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_entry_mode_from_u32_exact() {
        let m: u32 = kani::any();
        match EntryMode::from_u32(m) {
            Ok(mode) => match mode {
                EntryMode::Tree => assert_eq!(m, 0o040000),
                EntryMode::Blob => assert_eq!(m, 0o100644),
                EntryMode::Exec => assert_eq!(m, 0o100755),
                EntryMode::Symlink => assert_eq!(m, 0o120000),
                EntryMode::Gitlink => assert_eq!(m, 0o160000),
            },
            Err(err) => {
                assert_eq!(err, GitError::InvalidMode);
                assert!(
                    m != 0o040000
                        && m != 0o100644
                        && m != 0o100755
                        && m != 0o120000
                        && m != 0o160000
                );
            }
        }
    }

    #[kani::proof]
    fn kani_tree_entry_cmp_irreflexive() {
        let a: [u8; 4] = kani::any();
        let is_tree: bool = kani::any();
        assert_eq!(
            git_tree_entry_cmp(&a, is_tree, &a, is_tree),
            Ordering::Equal
        );
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use crate::object::HashAlgo;

    #[test]
    fn fsck_rejects_traversal_and_dotgit_spoofs() {
        for bad in [
            b"".as_slice(),
            b".",
            b"..",
            b".git",
            b".GIT",
            b".GiT",
            b".git.",
            b".git ",
            b".git. .",
            b"git~1",
            b"GIT~1.",
            b".git::$DATA",
            b"a\0b",
            b"a/b",
            b"a\\b",
            ".g\u{200c}it".as_bytes(),
            "\u{feff}.git".as_bytes(),
        ] {
            assert_eq!(
                validate_tree_entry_name(bad),
                Err(GitError::InvalidPath),
                "expected rejection for {bad:?}"
            );
        }
        assert_eq!(validate_tree_entry_name(b"Cargo.toml"), Ok(()));
        assert_eq!(validate_repo_path(b"src/lib.rs"), Ok(()));
        assert_eq!(validate_repo_path(b"/abs/path"), Err(GitError::InvalidPath));
        assert_eq!(validate_repo_path(b"a//b"), Err(GitError::InvalidPath));
        assert_eq!(
            validate_repo_path(b"dir/.git/config"),
            Err(GitError::InvalidPath)
        );
        assert_eq!(
            validate_repo_path(b"dir/../etc/passwd"),
            Err(GitError::InvalidPath)
        );
    }

    #[test]
    fn tree_sorting_follows_git_trailing_slash_rule() {
        let oid = ObjectId::zero(HashAlgo::Sha1);
        // "foo-bar" ('-' = 0x2d) sorts BEFORE tree "foo" ('/' = 0x2f)!
        let good = [
            TreeEntry {
                mode: EntryMode::Blob,
                name: b"foo-bar",
                oid,
            },
            TreeEntry {
                mode: EntryMode::Tree,
                name: b"foo",
                oid,
            },
            TreeEntry {
                mode: EntryMode::Blob,
                name: b"foo0",
                oid,
            },
        ];
        assert_eq!(validate_tree_entries(&good), Ok(()));

        let bad_order = [good[1], good[0]];
        assert_eq!(
            validate_tree_entries(&bad_order),
            Err(GitError::UnsortedOrDuplicateTree)
        );

        let dup = [good[0], good[0]];
        assert_eq!(
            validate_tree_entries(&dup),
            Err(GitError::UnsortedOrDuplicateTree)
        );
    }
}

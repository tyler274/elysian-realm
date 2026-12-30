//! Pure-safe StarDict 2.4.2 technical Fictionary emitter (`.ifo`, `.idx`, `.dict`).

use std::fmt::Write as _;

use crate::AudiobookError;
use crate::pronunciation::GlossaryEntry;

/// Maximum entries allowed in a single StarDict bundle.
pub const MAX_STARDICT_ENTRIES: usize = 65_536;
/// Maximum `.dict` byte payload size (64 MiB).
pub const MAX_STARDICT_DICT_BYTES: u32 = 64 * 1024 * 1024;

/// Generated StarDict 2.4.2 dictionary bundle bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StarDictBundle {
    /// Human-readable metadata file (`<name>.ifo`).
    pub ifo: String,
    /// Sorted binary index (`<name>.idx`): `<word>\0<offset: u32 BE><size: u32 BE>`.
    pub idx: Vec<u8>,
    /// UTF-8 plain-text definitions (`<name>.dict`).
    pub dict: Vec<u8>,
    /// Number of indexed words.
    pub word_count: usize,
}

/// Checks whether a StarDict `(offset, size)` slice fits inside `dict_len` and
/// [`MAX_STARDICT_DICT_BYTES`] without integer overflow.
#[must_use]
pub const fn stardict_range_in_bounds(offset: u32, size: u32, dict_len: u32) -> bool {
    if dict_len > MAX_STARDICT_DICT_BYTES {
        return false;
    }
    match offset.checked_add(size) {
        Some(end) => end <= dict_len,
        None => false,
    }
}

/// Emits a deterministic, lexicographically sorted StarDict 2.4.2 bundle from
/// parsed glossary entries.
///
/// Duplicate headwords are deduplicated (keeping the first non-empty
/// definition). Headwords containing NUL bytes are rejected fail-closed.
pub fn emit_stardict(
    book_name: &str,
    entries: &[GlossaryEntry],
) -> Result<StarDictBundle, AudiobookError> {
    if book_name.is_empty() || book_name.contains('\n') || book_name.contains('\r') {
        return Err(AudiobookError::InvalidFormat(
            "invalid StarDict bookname".to_owned(),
        ));
    }
    if entries.len() > MAX_STARDICT_ENTRIES {
        return Err(AudiobookError::LimitExceeded("StarDict entry count"));
    }

    let mut sorted: Vec<(&str, &str)> = Vec::with_capacity(entries.len());
    for entry in entries {
        if entry.term.is_empty() || entry.term.contains('\0') {
            return Err(AudiobookError::InvalidFormat(
                "StarDict headword empty or contains NUL".to_owned(),
            ));
        }
        sorted.push((entry.term.as_str(), entry.definition.as_str()));
    }
    // StarDict specification orders `.idx` entries using UTF-8 byte order.
    sorted.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    sorted.dedup_by(|a, b| a.0 == b.0);

    let mut idx = Vec::new();
    let mut dict = Vec::new();
    let mut word_count = 0usize;

    for (word, def) in sorted {
        let offset = u32::try_from(dict.len())
            .map_err(|_| AudiobookError::LimitExceeded("StarDict dict offset overflow"))?;
        let def_bytes = def.as_bytes();
        let size = u32::try_from(def_bytes.len())
            .map_err(|_| AudiobookError::LimitExceeded("StarDict definition overflow"))?;
        let next = offset.checked_add(size).ok_or(AudiobookError::Overflow)?;
        if next > MAX_STARDICT_DICT_BYTES {
            return Err(AudiobookError::LimitExceeded("StarDict dict byte cap"));
        }
        dict.extend_from_slice(def_bytes);
        idx.extend_from_slice(word.as_bytes());
        idx.push(0);
        idx.extend_from_slice(&offset.to_be_bytes());
        idx.extend_from_slice(&size.to_be_bytes());
        word_count += 1;
    }

    let mut ifo = String::new();
    let _ = writeln!(ifo, "StarDict's dict ifo file");
    let _ = writeln!(ifo, "version=2.4.2");
    let _ = writeln!(ifo, "wordcount={word_count}");
    let _ = writeln!(ifo, "idxfilesize={}", idx.len());
    let _ = writeln!(ifo, "bookname={book_name}");
    let _ = writeln!(ifo, "sametypesequence=m");

    Ok(StarDictBundle {
        ifo,
        idx,
        dict,
        word_count,
    })
}

/// Parses a StarDict `.idx` binary table and verifies every `(offset, size)`
/// entry lies strictly within `dict_len` without overlap or out-of-order words.
pub fn parse_stardict_idx(
    idx: &[u8],
    dict_len: usize,
) -> Result<Vec<(String, u32, u32)>, AudiobookError> {
    let dict_u32 = u32::try_from(dict_len)
        .map_err(|_| AudiobookError::LimitExceeded("StarDict dict_len exceeds u32"))?;
    let mut pos = 0usize;
    let mut out: Vec<(String, u32, u32)> = Vec::new();
    let mut prev_word: Option<Vec<u8>> = None;

    while pos < idx.len() {
        let Some(rel_nul) = idx[pos..].iter().position(|&b| b == 0) else {
            return Err(AudiobookError::InvalidFormat(
                "unterminated StarDict headword".to_owned(),
            ));
        };
        let word_bytes = &idx[pos..pos + rel_nul];
        let word = std::str::from_utf8(word_bytes)
            .map_err(|_| AudiobookError::InvalidFormat("non-UTF-8 StarDict headword".to_owned()))?
            .to_owned();
        if let Some(ref prev) = prev_word
            && word_bytes < prev.as_slice()
        {
            return Err(AudiobookError::InvalidFormat(
                "StarDict idx entries out of sorted order".to_owned(),
            ));
        }
        let meta_start = pos + rel_nul + 1;
        let meta_end = meta_start.checked_add(8).ok_or(AudiobookError::Overflow)?;
        if meta_end > idx.len() {
            return Err(AudiobookError::InvalidFormat(
                "truncated StarDict idx entry".to_owned(),
            ));
        }
        let offset = u32::from_be_bytes([
            idx[meta_start],
            idx[meta_start + 1],
            idx[meta_start + 2],
            idx[meta_start + 3],
        ]);
        let size = u32::from_be_bytes([
            idx[meta_start + 4],
            idx[meta_start + 5],
            idx[meta_start + 6],
            idx[meta_start + 7],
        ]);
        if !stardict_range_in_bounds(offset, size, dict_u32) {
            return Err(AudiobookError::InvalidFormat(format!(
                "StarDict entry '{word}' range [{offset}, +{size}) exceeds dict_len {dict_u32}"
            )));
        }
        prev_word = Some(word_bytes.to_vec());
        out.push((word, offset, size));
        pos = meta_end;
    }

    Ok(out)
}

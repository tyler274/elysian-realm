//! Pronunciation lexicon validation and `pronunciations.json` emission.
//!
//! Enforces the `calibre-studio::session::validate_pronunciation_token` rule:
//! each token must be `1..=64` Unicode scalar values containing only
//! alphabetic characters (`char::is_alphabetic`), ASCII spaces (`' '`),
//! apostrophes (`'\''`), or hyphens (`'-'`); zero digits, brackets, or
//! control characters are allowed.

use crate::AudiobookError;
use crate::json::push_json_str;

/// Minimum allowed length (in Unicode scalar values) of a pronunciation token.
pub const MIN_PRONUNCIATION_CHARS: usize = 1;
/// Maximum allowed length (in Unicode scalar values) of a pronunciation token.
pub const MAX_PRONUNCIATION_CHARS: usize = 64;

/// Fast ASCII check for pronunciation token bytes.
#[must_use]
pub const fn is_valid_ascii_pronunciation_byte(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b' ' || b == b'\'' || b == b'-'
}

/// Returns `true` iff `ch` is permitted in a pronunciation token.
#[must_use]
pub fn is_valid_pronunciation_char(ch: char) -> bool {
    if ch.is_ascii() {
        is_valid_ascii_pronunciation_byte(ch as u8)
    } else {
        ch.is_alphabetic()
    }
}

/// Validates a spoken pronunciation token according to the
/// `calibre-studio::session::validate_pronunciation_token` contract.
pub fn validate_pronunciation_token(token: &str) -> Result<(), AudiobookError> {
    let count = token.chars().count();
    if !(MIN_PRONUNCIATION_CHARS..=MAX_PRONUNCIATION_CHARS).contains(&count) {
        return Err(AudiobookError::InvalidPronunciation(
            "token length outside 1..=64".to_owned(),
        ));
    }
    if token.trim().is_empty() {
        return Err(AudiobookError::InvalidPronunciation(
            "token cannot be blank".to_owned(),
        ));
    }
    for ch in token.chars() {
        if !is_valid_pronunciation_char(ch) {
            return Err(AudiobookError::InvalidPronunciation(
                "disallowed character in pronunciation token".to_owned(),
            ));
        }
    }
    Ok(())
}

/// Validates an optional `omnivoice_phoneme` override string.
pub fn validate_omnivoice_phoneme(phoneme: &str) -> Result<(), AudiobookError> {
    let count = phoneme.chars().count();
    if count == 0 || count > MAX_PRONUNCIATION_CHARS {
        return Err(AudiobookError::InvalidPronunciation(format!(
            "omnivoice_phoneme length {count} outside 1..={MAX_PRONUNCIATION_CHARS}"
        )));
    }
    if phoneme.chars().any(char::is_control) {
        return Err(AudiobookError::InvalidPronunciation(
            "omnivoice_phoneme contains control character".to_owned(),
        ));
    }
    Ok(())
}

/// One validated pronunciation dictionary entry for TTS narration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PronunciationEntry {
    /// Original term as written in the book (e.g. `ML-KEM-768`, `elysia-ostd`).
    pub term: String,
    /// Spoken expansion validated with [`validate_pronunciation_token`].
    pub spoken: String,
    /// Optional OmniVoice phoneme override (`CC-BY-NC-4.0` gated engine).
    pub omnivoice_phoneme: Option<String>,
    /// Concise glossary category or provenance note.
    pub source: String,
}

impl PronunciationEntry {
    /// Constructs and validates a new pronunciation entry.
    pub fn new(
        term: impl Into<String>,
        spoken: impl Into<String>,
        omnivoice_phoneme: Option<String>,
        source: impl Into<String>,
    ) -> Result<Self, AudiobookError> {
        let term = term.into();
        let spoken = spoken.into();
        if term.is_empty() {
            return Err(AudiobookError::InvalidPronunciation(
                "term cannot be empty".to_owned(),
            ));
        }
        validate_pronunciation_token(&spoken)?;
        if let Some(ref ph) = omnivoice_phoneme {
            validate_omnivoice_phoneme(ph)?;
        }
        Ok(Self {
            term,
            spoken,
            omnivoice_phoneme,
            source: source.into(),
        })
    }
}

/// One parsed glossary entry from `docs/book/src/glossary.md`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GlossaryEntry {
    /// Display term (markdown formatting stripped).
    pub term: String,
    /// Plain-text definition.
    pub definition: String,
}

/// Parses GFM markdown table rows from `docs/book/src/glossary.md`.
#[must_use]
pub fn parse_glossary_md(md: &str) -> Vec<GlossaryEntry> {
    let mut entries = Vec::new();
    for line in md.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with('|') || !trimmed.ends_with('|') {
            continue;
        }
        let inner = &trimmed[1..trimmed.len() - 1];
        let mut cols = inner.split('|').map(str::trim);
        let (Some(raw_term), Some(raw_def)) = (cols.next(), cols.next()) else {
            continue;
        };
        if raw_term.is_empty()
            || raw_term == "Term"
            || raw_term.chars().all(|c| c == '-' || c == ':' || c == ' ')
        {
            continue;
        }
        let term = strip_inline_md(raw_term);
        let definition = strip_inline_md(raw_def);
        if !term.is_empty() && !definition.is_empty() {
            entries.push(GlossaryEntry { term, definition });
        }
    }
    entries
}

/// Strips simple markdown emphasis (`**`, `` ` ``) and `{{cite:...}}` tags for
/// clean display in glossary definitions and StarDict entries.
#[must_use]
pub fn strip_inline_md(input: &str) -> String {
    let mut s = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find("{{cite:") {
        s.push_str(&rest[..start]);
        if let Some(end) = rest[start..].find("}}") {
            rest = &rest[start + end + 2..];
        } else {
            rest = "";
            break;
        }
    }
    s.push_str(rest);
    s.replace("**", "")
        .replace('`', "")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// Built-in canonical spoken expansions for Elysian Realm technical terms.
pub fn default_pronunciations() -> Result<Vec<PronunciationEntry>, AudiobookError> {
    let raw: &[(&str, &str, Option<&str>)] = &[
        ("Elysia", "eh-lee-see-ah", Some("eh-LEE-see-ah")),
        ("elysia-ostd", "eh-lee-see-ah oh ess tee dee", None),
        ("ElyMalloc", "eh-lee mal-lock", None),
        ("ElyLD", "eh-lee ell dee", None),
        ("ElyNix", "eh-lee nix", None),
        ("PhiLia093", "fih-lee-ah zero nine three", None),
        ("ML-KEM-768", "em ell kem seven six eight", None),
        ("FIPS 203", "fips two oh three", None),
        ("FIPS 204", "fips two oh four", None),
        ("W^X", "write ex or execute", None),
        ("mseal", "em-seal", None),
        ("MGLRU", "em gee ell are you", None),
        ("RoCEv2", "ro-kay version two", None),
        ("VMBus", "vee em bus", None),
        ("Verus", "veh-rus", Some("VEH-rus")),
        ("Kani", "kah-nee", Some("KAH-nee")),
        ("Miri", "mee-ree", Some("MEE-ree")),
        ("IOMMU", "eye oh em em you", None),
        ("GMET", "gee met", None),
        ("SBAT", "ess bat", None),
        ("NVMe", "en vee em ee", None),
        ("dma-buf", "dee em ay buff", None),
        ("io_uring", "eye oh you ring", None),
    ];
    let mut out = Vec::with_capacity(raw.len());
    for &(term, spoken, ph) in raw {
        out.push(PronunciationEntry::new(
            term,
            spoken,
            ph.map(ToOwned::to_owned),
            "canonical",
        )?);
    }
    Ok(out)
}

/// Derives validated pronunciation entries from parsed glossary terms, merging
/// canonical expansions first and sanitizing simple alphabetic terms directly.
pub fn build_pronunciations(
    glossary: &[GlossaryEntry],
) -> Result<Vec<PronunciationEntry>, AudiobookError> {
    let mut entries = default_pronunciations()?;
    for item in glossary {
        if entries
            .iter()
            .any(|e| e.term.eq_ignore_ascii_case(&item.term))
        {
            continue;
        }
        let candidate = item.term.trim();
        if validate_pronunciation_token(candidate).is_ok() {
            entries.push(PronunciationEntry::new(
                candidate, candidate, None, "glossary",
            )?);
        }
    }
    entries.sort_by(|a, b| a.term.cmp(&b.term));
    Ok(entries)
}

/// Renders validated pronunciation entries as deterministic `pronunciations.json`.
#[must_use]
pub fn render_pronunciations_json(entries: &[PronunciationEntry]) -> String {
    let mut out = String::from(
        "{\n  \"schema\": \"elysian.pronunciations.v1\",\n  \"omnivoice_license\": \"CC-BY-NC-4.0 (gating required for non-commercial narration)\",\n  \"entries\": [",
    );
    for (idx, entry) in entries.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("\n    {\"term\": ");
        push_json_str(&mut out, &entry.term);
        out.push_str(", \"spoken\": ");
        push_json_str(&mut out, &entry.spoken);
        out.push_str(", \"omnivoice_phoneme\": ");
        match &entry.omnivoice_phoneme {
            Some(ph) => push_json_str(&mut out, ph),
            None => out.push_str("null"),
        }
        out.push_str(", \"source\": ");
        push_json_str(&mut out, &entry.source);
        out.push('}');
    }
    if !entries.is_empty() {
        out.push('\n');
        out.push_str("  ");
    }
    out.push_str("]\n}\n");
    out
}

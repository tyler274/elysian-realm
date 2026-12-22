//! Cross-engine TTS markup normalizer.
//!
//! Supports all 13 upstream `k2-fsa/OmniVoice` non-verbal vocal tags, English
//! CMUdict ARPAbet bracketed overrides (for example `[B EY1 S]`), and Chinese
//! tone-numbered pinyin overrides (for example `[zhong1 guo2]`).
//!
//! Preserves valid tags and pronunciation overrides when targeting
//! [`TtsEngineKind::OmniVoice`] and deterministically strips them when routing
//! to `Qwen3-TTS` or `Kokoro-82M`.

use crate::tts_registry::TtsEngineKind;

/// All 13 upstream `k2-fsa/OmniVoice` non-verbal tags.
pub const OMNIVOICE_NONVERBAL_TAGS: [&str; 13] = [
    "[laughter]",
    "[sigh]",
    "[confirmation-en]",
    "[question-en]",
    "[question-ah]",
    "[question-oh]",
    "[question-ei]",
    "[question-yi]",
    "[surprise-ah]",
    "[surprise-oh]",
    "[surprise-wa]",
    "[surprise-yo]",
    "[dissatisfaction-hnn]",
];

/// Canonical 39 CMUdict ARPAbet phoneme base symbols.
const ARPABET_PHONEMES: [&str; 39] = [
    "AA", "AE", "AH", "AO", "AW", "AY", "B", "CH", "D", "DH", "EH", "ER", "EY", "F", "G", "HH",
    "IH", "IY", "JH", "K", "L", "M", "N", "NG", "OW", "OY", "P", "R", "S", "SH", "T", "TH", "UH",
    "UW", "V", "W", "Y", "Z", "ZH",
];

/// Result of normalizing TTS markup for a target engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedMarkup {
    /// Output utterance string ready for the target engine.
    pub text: String,
    /// Number of recognized non-verbal tags preserved.
    pub tags_preserved: usize,
    /// Number of recognized non-verbal tags stripped.
    pub tags_stripped: usize,
    /// Number of pronunciation overrides (ARPAbet or pinyin) preserved.
    pub overrides_preserved: usize,
    /// Number of pronunciation overrides stripped.
    pub overrides_stripped: usize,
}

/// Returns `true` if `bracketed` (including `[` and `]`) is one of the 13
/// upstream `k2-fsa/OmniVoice` non-verbal tags.
#[must_use]
pub fn is_omnivoice_nonverbal_tag(bracketed: &str) -> bool {
    OMNIVOICE_NONVERBAL_TAGS.contains(&bracketed)
}

/// Returns `true` if `inner` (without brackets) is a valid space-separated
/// CMUdict ARPAbet sequence (for example `B EY1 S`).
#[must_use]
pub fn is_arpabet_override(inner: &str) -> bool {
    let trimmed = inner.trim();
    if trimmed.is_empty() {
        return false;
    }
    let mut count = 0usize;
    for tok in trimmed.split_ascii_whitespace() {
        let bytes = tok.as_bytes();
        let base = if let Some(&last) = bytes.last() {
            if matches!(last, b'0' | b'1' | b'2') && bytes.len() >= 2 {
                &tok[..tok.len() - 1]
            } else {
                tok
            }
        } else {
            return false;
        };
        if !ARPABET_PHONEMES.contains(&base) {
            return false;
        }
        count += 1;
    }
    count > 0
}

/// Returns `true` if `inner` (without brackets) is a valid space-separated
/// Chinese tone-numbered pinyin sequence (for example `zhong1 guo2`).
#[must_use]
pub fn is_pinyin_override(inner: &str) -> bool {
    let trimmed = inner.trim();
    if trimmed.is_empty() {
        return false;
    }
    let mut count = 0usize;
    for tok in trimmed.split_ascii_whitespace() {
        let bytes = tok.as_bytes();
        if bytes.len() < 2 {
            return false;
        }
        let tone = bytes[bytes.len() - 1];
        if !matches!(tone, b'1'..=b'5') {
            return false;
        }
        let letters = &bytes[..bytes.len() - 1];
        if !letters.iter().all(|b| b.is_ascii_lowercase()) {
            return false;
        }
        count += 1;
    }
    count > 0
}

/// Normalize `input` for `target` without panicking on malformed brackets or UTF-8.
#[must_use]
pub fn normalize_for_engine(input: &str, target: TtsEngineKind) -> NormalizedMarkup {
    let keep_markup = matches!(target, TtsEngineKind::OmniVoice);
    let mut raw_out = String::with_capacity(input.len());
    let mut tags_preserved = 0usize;
    let mut tags_stripped = 0usize;
    let mut overrides_preserved = 0usize;
    let mut overrides_stripped = 0usize;

    let mut rest = input;
    while let Some(open_idx) = rest.find('[') {
        raw_out.push_str(&rest[..open_idx]);
        let after_open = &rest[open_idx..];
        let Some(rel_close) = after_open.find(']') else {
            // Unbalanced '[': preserve verbatim and finish.
            raw_out.push_str(after_open);
            rest = "";
            break;
        };
        let token = &after_open[..=rel_close];
        let inner = &after_open[1..rel_close];

        if is_omnivoice_nonverbal_tag(token) {
            if keep_markup {
                raw_out.push_str(token);
                tags_preserved += 1;
            } else {
                raw_out.push(' ');
                tags_stripped += 1;
            }
        } else if is_arpabet_override(inner) || is_pinyin_override(inner) {
            if keep_markup {
                raw_out.push_str(token);
                overrides_preserved += 1;
            } else {
                raw_out.push(' ');
                overrides_stripped += 1;
            }
        } else {
            // Unrecognized bracketed span: preserve literally.
            raw_out.push_str(token);
        }

        rest = &after_open[rel_close + 1..];
    }
    raw_out.push_str(rest);

    // Collapse runs of ASCII spaces created when tags/overrides are stripped.
    let mut text = String::with_capacity(raw_out.len());
    let mut prev_space = false;
    for ch in raw_out.trim().chars() {
        if ch == ' ' {
            if !prev_space {
                text.push(' ');
                prev_space = true;
            }
        } else {
            text.push(ch);
            prev_space = false;
        }
    }

    NormalizedMarkup {
        text,
        tags_preserved,
        tags_stripped,
        overrides_preserved,
        overrides_stripped,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_all_13_omnivoice_tags_and_overrides() {
        assert_eq!(OMNIVOICE_NONVERBAL_TAGS.len(), 13);
        for tag in OMNIVOICE_NONVERBAL_TAGS {
            assert!(is_omnivoice_nonverbal_tag(tag));
            let kept = normalize_for_engine(tag, TtsEngineKind::OmniVoice);
            assert_eq!(kept.text, tag);
            assert_eq!(kept.tags_preserved, 1);

            let stripped = normalize_for_engine(tag, TtsEngineKind::Qwen3Tts);
            assert_eq!(stripped.text, "");
            assert_eq!(stripped.tags_stripped, 1);
        }

        assert!(is_arpabet_override("B EY1 S"));
        assert!(is_arpabet_override("HH AH0 L OW1"));
        assert!(!is_arpabet_override("NOT A PHONEME"));
        assert!(!is_arpabet_override(""));

        assert!(is_pinyin_override("zhong1 guo2"));
        assert!(is_pinyin_override("ni3 hao3"));
        assert!(!is_pinyin_override("zhong9"));
        assert!(!is_pinyin_override("Zhong1"));

        let sample = "Hi [laughter] [B EY1 S] [zhong1 guo2] [unclosed";
        let omni = normalize_for_engine(sample, TtsEngineKind::OmniVoice);
        assert_eq!(omni.text, sample);
        assert_eq!(omni.tags_preserved, 1);
        assert_eq!(omni.overrides_preserved, 2);

        let kokoro = normalize_for_engine(sample, TtsEngineKind::Kokoro82M);
        assert_eq!(kokoro.text, "Hi [unclosed");
        assert_eq!(kokoro.tags_stripped, 1);
        assert_eq!(kokoro.overrides_stripped, 2);
    }
}

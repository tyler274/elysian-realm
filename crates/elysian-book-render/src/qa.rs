//! Whisper STT QA gate with integer basis-point WER thresholding, technical
//! term recall, cross-LLM semantic regression checks, and retry accounting.

/// Default maximum allowed word error rate: `500` bps (`5.00%`).
pub const MAX_WER_BPS: u32 = 500;
/// Maximum allowed QA synthesis retries per chapter.
pub const MAX_QA_RETRIES: u32 = 3;
/// One hundred percent in integer basis points.
pub const BPS_SCALE: u64 = 10_000;

/// Per-chapter Whisper STT + cross-LLM semantic QA summary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QaChapterStats {
    /// Chapter identifier.
    pub chapter_id: String,
    /// Number of synthesis/transcription attempts performed (`>= 1`).
    pub attempts: u32,
    /// Whether the chapter cleared all QA gates.
    pub passed: bool,
    /// Lowest observed WER in basis points across attempts.
    pub best_wer_bps: u32,
    /// Whether any cross-LLM semantic regression was detected on final attempt.
    pub semantic_regression: bool,
    /// Required technical or formal terms absent from the best transcript.
    pub missing_terms: Vec<String>,
}

/// Result of evaluating one transcript attempt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QaAttemptOutcome {
    /// True iff WER, term recall, and semantic regression gates all passed.
    pub passed: bool,
    /// Computed word error rate in basis points.
    pub wer_bps: u32,
    /// Required terms missing from the transcript.
    pub missing_terms: Vec<String>,
}

/// Pure boolean gate used by both runtime QA and formal proofs.
#[must_use]
pub const fn qa_gate_allows(
    wer_bps: u32,
    max_wer_bps: u32,
    missing_term_count: usize,
    semantic_regression: bool,
) -> bool {
    wer_bps <= max_wer_bps && missing_term_count == 0 && !semantic_regression
}

/// Splits text into lowercase ASCII-normalized word tokens.
fn tokenize_words(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for ch in text.chars() {
        if ch.is_alphanumeric() || ch == '-' || ch == '\'' {
            for lc in ch.to_lowercase() {
                cur.push(lc);
            }
        } else if !cur.is_empty() {
            out.push(std::mem::take(&mut cur));
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Computes token-level Levenshtein word error rate in integer basis points
/// (`(edits * 10_000) / max(1, ref_len)`), saturating at `u32::MAX`.
#[must_use]
pub fn compute_word_error_bps(reference: &str, hypothesis: &str) -> u32 {
    let r = tokenize_words(reference);
    let h = tokenize_words(hypothesis);
    if r.is_empty() {
        return if h.is_empty() { 0 } else { BPS_SCALE as u32 };
    }
    let m = h.len();
    let mut prev: Vec<usize> = (0..=m).collect();
    let mut cur: Vec<usize> = vec![0; m + 1];

    for (i, rw) in r.iter().enumerate() {
        cur[0] = i + 1;
        for (j, hw) in h.iter().enumerate() {
            let cost = usize::from(rw != hw);
            let del = prev[j + 1] + 1;
            let ins = cur[j] + 1;
            let sub = prev[j] + cost;
            cur[j + 1] = del.min(ins).min(sub);
        }
        std::mem::swap(&mut prev, &mut cur);
    }

    let edits = prev[m] as u64;
    let denom = r.len() as u64;
    let bps = edits.saturating_mul(BPS_SCALE) / denom;
    u32::try_from(bps).unwrap_or(u32::MAX)
}

/// Evaluates one Whisper transcript against the reference script, required
/// technical/formal terms, and cross-LLM semantic regression flag.
#[must_use]
pub fn evaluate_whisper_qa(
    reference: &str,
    hypothesis: &str,
    required_terms: &[&str],
    semantic_regression: bool,
    max_wer_bps: u32,
) -> QaAttemptOutcome {
    let wer_bps = compute_word_error_bps(reference, hypothesis);
    let hyp_tokens = tokenize_words(hypothesis);
    let mut missing_terms = Vec::new();
    for &term in required_terms {
        let needle_tokens = tokenize_words(term);
        let found = if needle_tokens.len() == 1 {
            hyp_tokens.iter().any(|t| t == &needle_tokens[0])
        } else {
            let lower_hyp = hypothesis.to_ascii_lowercase();
            lower_hyp.contains(&term.to_ascii_lowercase())
        };
        if !found {
            missing_terms.push(term.to_owned());
        }
    }
    let passed = qa_gate_allows(
        wer_bps,
        max_wer_bps,
        missing_terms.len(),
        semantic_regression,
    );
    QaAttemptOutcome {
        passed,
        wer_bps,
        missing_terms,
    }
}

/// Evaluates up to `max_retries` scripted `(hypothesis, semantic_regression)`
/// attempts for a chapter and returns aggregated [`QaChapterStats`].
#[must_use]
pub fn run_chapter_qa_with_retries(
    chapter_id: &str,
    reference: &str,
    required_terms: &[&str],
    attempts_data: &[(&str, bool)],
    max_wer_bps: u32,
    max_retries: u32,
) -> QaChapterStats {
    let limit = (max_retries.max(1) as usize).min(attempts_data.len());
    let mut best_wer = u32::MAX;
    let mut best_missing = Vec::new();
    let mut last_sem_reg = false;
    let mut tries = 0u32;

    for &(hyp, sem_reg) in &attempts_data[..limit] {
        tries += 1;
        let out = evaluate_whisper_qa(reference, hyp, required_terms, sem_reg, max_wer_bps);
        last_sem_reg = sem_reg;
        if out.wer_bps < best_wer {
            best_wer = out.wer_bps;
            best_missing = out.missing_terms.clone();
        }
        if out.passed {
            return QaChapterStats {
                chapter_id: chapter_id.to_owned(),
                attempts: tries,
                passed: true,
                best_wer_bps: out.wer_bps,
                semantic_regression: false,
                missing_terms: Vec::new(),
            };
        }
    }

    if tries == 0 {
        best_wer = BPS_SCALE as u32;
        best_missing = required_terms.iter().map(|s| (*s).to_owned()).collect();
    }

    QaChapterStats {
        chapter_id: chapter_id.to_owned(),
        attempts: tries,
        passed: false,
        best_wer_bps: best_wer,
        semantic_regression: last_sem_reg,
        missing_terms: best_missing,
    }
}

//! Citation audit, BibTeX entry parsing, and companion paper P1-P8 coverage.

use std::collections::BTreeSet;

use crate::doi::validate_doi;
use crate::source_ref::SourceRef;
use crate::{CitationError, PAPER_IDS};

/// Structured metadata record for one bibliography entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CitationEntry {
    /// Unique BibTeX citation key (e.g. `klein2009sel4`).
    pub key: String,
    /// Optional DOI string (validated via [`validate_doi`]).
    pub doi: Option<String>,
    /// True if a documented pre-DOI classic waiver (ISBN/URL) applies.
    pub has_pre_doi_waiver: bool,
    /// Author field value.
    pub author: String,
    /// Title field value.
    pub title: String,
    /// Publication year (`1450..=2100`).
    pub year: u16,
    /// Optional license identifier when citing software artifacts.
    pub license: Option<String>,
    /// Companion paper IDs citing this entry.
    pub papers: Vec<String>,
}

/// Per-paper citation coverage count for companion Papers P1-P8.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaperCoverage {
    /// Canonical paper ID from [`PAPER_IDS`].
    pub paper_id: &'static str,
    /// Number of valid bibliography entries assigned to this paper.
    pub citation_count: usize,
}

/// Aggregated validation report emitted by [`audit_citations`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CitationReport {
    /// Count of valid bibliography entries.
    pub valid_entries: usize,
    /// Count of valid pinned source-code line-range references.
    pub valid_source_refs: usize,
    /// Count of entries carrying a validated DOI.
    pub doi_backed_entries: usize,
    /// Count of entries relying on an explicit pre-DOI waiver.
    pub waived_entries: usize,
    /// Number of validation errors encountered across entries and refs.
    pub error_count: usize,
    /// Deterministic list of validation errors paired with entry/ref labels.
    pub errors: Vec<(String, CitationError)>,
    /// Coverage counts across all 8 companion papers.
    pub paper_coverage: Vec<PaperCoverage>,
}

/// Validates a BibTeX citation key (`[A-Za-z0-9:_-]+`, starting with ASCII letter).
pub fn validate_bib_key(key: &str) -> Result<(), CitationError> {
    let bytes = key.as_bytes();
    if bytes.is_empty() {
        return Err(CitationError::EmptyInput);
    }
    if bytes.len() > 128 {
        return Err(CitationError::TooLong);
    }
    if !bytes[0].is_ascii_alphabetic() {
        return Err(CitationError::InvalidBibKey);
    }
    if !bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'_' | b'-' | b'.'))
    {
        return Err(CitationError::InvalidBibKey);
    }
    Ok(())
}

/// Validates that `paper_id` is one of the canonical [`PAPER_IDS`].
pub fn validate_paper_id(paper_id: &str) -> Result<(), CitationError> {
    if PAPER_IDS.contains(&paper_id) {
        Ok(())
    } else {
        Err(CitationError::UnknownPaperId)
    }
}

/// Audits a complete set of bibliography entries and pinned source references.
/// Never panics and records every violation deterministically in [`CitationReport`].
pub fn audit_citations(entries: &[CitationEntry], source_refs: &[SourceRef]) -> CitationReport {
    let mut seen_keys = BTreeSet::new();
    let mut errors = Vec::new();
    let mut valid_entries = 0usize;
    let mut doi_backed_entries = 0usize;
    let mut waived_entries = 0usize;
    let mut paper_counts = [0usize; 8];

    for entry in entries {
        let mut ok = true;
        if let Err(e) = validate_bib_key(&entry.key) {
            errors.push((entry.key.clone(), e));
            ok = false;
        } else if !seen_keys.insert(entry.key.as_str()) {
            errors.push((entry.key.clone(), CitationError::DuplicateBibKey));
            ok = false;
        }

        if entry.author.trim_ascii().is_empty() || entry.title.trim_ascii().is_empty() {
            errors.push((entry.key.clone(), CitationError::EmptyInput));
            ok = false;
        }

        if !(1450..=2100).contains(&entry.year) {
            errors.push((entry.key.clone(), CitationError::InvalidYear));
            ok = false;
        }

        match entry.doi.as_deref() {
            Some(raw_doi) => match validate_doi(raw_doi) {
                Ok(_) => {
                    if ok {
                        doi_backed_entries += 1;
                    }
                }
                Err(e) => {
                    errors.push((entry.key.clone(), e));
                    ok = false;
                }
            },
            None if entry.has_pre_doi_waiver => {
                if ok {
                    waived_entries += 1;
                }
            }
            None => {
                errors.push((entry.key.clone(), CitationError::MissingDoiWithoutWaiver));
                ok = false;
            }
        }

        for paper in &entry.papers {
            if let Some(idx) = PAPER_IDS.iter().position(|&id| id == paper.as_str()) {
                if ok {
                    paper_counts[idx] += 1;
                }
            } else {
                errors.push((entry.key.clone(), CitationError::UnknownPaperId));
                ok = false;
            }
        }

        if ok {
            valid_entries += 1;
        }
    }

    let mut valid_source_refs = 0usize;
    for sref in source_refs {
        if let Err(e) = sref.validate() {
            errors.push((format!("{}:{}", sref.repo, sref.path), e));
        } else {
            valid_source_refs += 1;
        }
    }

    let paper_coverage = PAPER_IDS
        .iter()
        .enumerate()
        .map(|(i, &paper_id)| PaperCoverage {
            paper_id,
            citation_count: paper_counts[i],
        })
        .collect();

    let error_count = errors.len();
    CitationReport {
        valid_entries,
        valid_source_refs,
        doi_backed_entries,
        waived_entries,
        error_count,
        errors,
        paper_coverage,
    }
}

/// Lightweight BibTeX parser extracting keys and `doi`/`author`/`title`/`year`
/// fields from `@type{key, ...}` blocks. Ignores `%` comment lines.
pub fn parse_bib_entries(bib: &str) -> Vec<CitationEntry> {
    let mut entries = Vec::new();
    let mut current: Option<CitationEntry> = None;

    for raw_line in bib.lines() {
        let line = raw_line.trim_ascii();
        if line.is_empty() || line.starts_with('%') {
            continue;
        }
        if line.starts_with('@')
            && let Some(brace) = line.find('{')
        {
            if let Some(prev) = current.take() {
                entries.push(prev);
            }
            let rest = &line[brace + 1..];
            let key = rest.split(',').next().unwrap_or("").trim_ascii();
            current = Some(CitationEntry {
                key: key.to_string(),
                doi: None,
                has_pre_doi_waiver: false,
                author: String::new(),
                title: String::new(),
                year: 0,
                license: None,
                papers: Vec::new(),
            });
            continue;
        }
        if line == "}" {
            if let Some(done) = current.take() {
                entries.push(done);
            }
            continue;
        }
        if let Some(entry) = current.as_mut()
            && let Some(eq) = line.find('=')
        {
            let field = line[..eq].trim_ascii().to_ascii_lowercase();
            let val = strip_bib_value(&line[eq + 1..]);
            match field.as_str() {
                "doi" => entry.doi = Some(val.to_string()),
                "author" => entry.author = val.to_string(),
                "title" => entry.title = val.to_string(),
                "year" => entry.year = val.parse::<u16>().unwrap_or(0),
                "isbn" | "url" | "note" if !val.is_empty() => {
                    entry.has_pre_doi_waiver = true;
                }
                _ => {}
            }
        }
    }

    if let Some(done) = current.take() {
        entries.push(done);
    }
    entries
}

fn strip_bib_value(raw: &str) -> &str {
    let mut s = raw.trim_ascii();
    if let Some(no_comma) = s.strip_suffix(',') {
        s = no_comma.trim_ascii();
    }
    if let Some(inner) = s.strip_prefix('{').and_then(|v| v.strip_suffix('}')) {
        return inner.trim_ascii();
    }
    if let Some(inner) = s.strip_prefix('"').and_then(|v| v.strip_suffix('"')) {
        return inner.trim_ascii();
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audits_real_repo_references_bib() {
        let bib = include_str!("../../../../docs/references/references.bib");
        let entries = parse_bib_entries(bib);
        assert!(
            entries.len() >= 3,
            "expected starter entries in references.bib"
        );
        let report = audit_citations(&entries, &[]);
        assert_eq!(
            report.error_count, 0,
            "unexpected errors: {:?}",
            report.errors
        );
        assert_eq!(report.valid_entries, entries.len());
        assert!(report.doi_backed_entries >= 3);
    }

    #[test]
    fn detects_duplicates_missing_doi_and_unknown_paper() {
        let e1 = CitationEntry {
            key: "dup2026".to_string(),
            doi: Some("10.1145/1629575.1629596".to_string()),
            has_pre_doi_waiver: false,
            author: "Tyler Port".to_string(),
            title: "Sample".to_string(),
            year: 2026,
            license: Some("MIT".to_string()),
            papers: vec!["p1-tcb-minimization".to_string()],
        };
        let mut e2 = e1.clone();
        e2.papers = vec!["p99-invalid".to_string()];
        let e3 = CitationEntry {
            key: "nodoi2026".to_string(),
            doi: None,
            has_pre_doi_waiver: false,
            author: "Tyler Port".to_string(),
            title: "No DOI".to_string(),
            year: 2026,
            license: None,
            papers: vec![],
        };
        let report = audit_citations(&[e1, e2, e3], &[]);
        assert_eq!(report.valid_entries, 1);
        assert!(
            report
                .errors
                .iter()
                .any(|(_, e)| *e == CitationError::DuplicateBibKey)
        );
        assert!(
            report
                .errors
                .iter()
                .any(|(_, e)| *e == CitationError::UnknownPaperId)
        );
        assert!(
            report
                .errors
                .iter()
                .any(|(_, e)| *e == CitationError::MissingDoiWithoutWaiver)
        );
        assert_eq!(report.paper_coverage[0].citation_count, 1);
    }
}

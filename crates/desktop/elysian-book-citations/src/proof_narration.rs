//! Formal-proof narration cue and tooltip citation coverage tracking for
//! Chapters 27-29 (`DAB-1252`, `DAB-586`).

use crate::source_ref::escape_tooltip_html;

/// Maximum basis points (`100.00%`).
pub const MAX_COVERAGE_BPS: u32 = 10_000;

/// One proof-narration concept mapped to a book chapter and citation key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProofNarrationConcept {
    /// 1-based chapter number (`27..=29` for Waves 53-70 additions).
    pub chapter_num: u16,
    /// Stable short concept identifier.
    pub concept_id: &'static str,
    /// Citation key expected in the book bibliography/citation index.
    pub citation_key: &'static str,
    /// True when a pinned commit/line-range source reference is bound.
    pub has_source_ref: bool,
    /// True when an XSS-safe hover/focus tooltip payload is generated.
    pub has_tooltip: bool,
}

/// Canonical proof-narration concept matrix for Chapters 27-29.
pub const CANONICAL_CH27_29_CONCEPTS: &[ProofNarrationConcept] = &[
    ProofNarrationConcept {
        chapter_num: 27,
        concept_id: "cuda_vk_3icd",
        citation_key: "khronos_spirv_spec",
        has_source_ref: true,
        has_tooltip: true,
    },
    ProofNarrationConcept {
        chapter_num: 27,
        concept_id: "cuda_vk_desc_pool_er1",
        citation_key: "khronos_vulkan_spec",
        has_source_ref: true,
        has_tooltip: true,
    },
    ProofNarrationConcept {
        chapter_num: 28,
        concept_id: "zfs_agent_sandbox",
        citation_key: "lattuada2023verus",
        has_source_ref: true,
        has_tooltip: true,
    },
    ProofNarrationConcept {
        chapter_num: 28,
        concept_id: "purple_team_pt1_pt4",
        citation_key: "klein2009sel4",
        has_source_ref: true,
        has_tooltip: true,
    },
    ProofNarrationConcept {
        chapter_num: 29,
        concept_id: "malicious_hw_dma_bounce",
        citation_key: "amd_iommu_spec",
        has_source_ref: true,
        has_tooltip: true,
    },
    ProofNarrationConcept {
        chapter_num: 29,
        concept_id: "desktop_showcase_68l",
        citation_key: "elysian_showcase_68l",
        has_source_ref: true,
        has_tooltip: true,
    },
];

/// Aggregated citation and tooltip coverage report for proof-narration concepts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProofCitationCoverageReport {
    /// Total concepts audited.
    pub total_concepts: usize,
    /// Concepts whose `citation_key` exists in the known bibliography set.
    pub cited_concepts: usize,
    /// Concepts with XSS-safe tooltip payloads enabled.
    pub tooltip_ready: usize,
    /// Concepts backed by pinned source references.
    pub source_ref_backed: usize,
    /// Citation keys missing from the known bibliography set.
    pub missing_keys: Vec<&'static str>,
}

/// Computes overflow-safe coverage in basis points (`0..=10_000`).
/// Fails closed to `0` when `total == 0` and caps at [`MAX_COVERAGE_BPS`] if `covered > total`.
#[must_use]
pub const fn coverage_bps(covered: usize, total: usize) -> u32 {
    if total == 0 {
        return 0;
    }
    let clamped = if covered > total { total } else { covered };
    let num = (clamped as u128) * (MAX_COVERAGE_BPS as u128);
    (num / (total as u128)) as u32
}

/// Audits proof-narration concepts against a slice of known bibliography keys.
#[must_use]
pub fn audit_proof_narration_coverage(
    concepts: &[ProofNarrationConcept],
    known_bib_keys: &[&str],
) -> ProofCitationCoverageReport {
    let mut cited_concepts = 0usize;
    let mut tooltip_ready = 0usize;
    let mut source_ref_backed = 0usize;
    let mut missing_keys = Vec::new();

    for c in concepts {
        if known_bib_keys.contains(&c.citation_key) {
            cited_concepts += 1;
        } else {
            missing_keys.push(c.citation_key);
        }
        if c.has_tooltip {
            tooltip_ready += 1;
        }
        if c.has_source_ref {
            source_ref_backed += 1;
        }
    }

    ProofCitationCoverageReport {
        total_concepts: concepts.len(),
        cited_concepts,
        tooltip_ready,
        source_ref_backed,
        missing_keys,
    }
}

/// Renders an XSS-safe HTML tooltip snippet describing a proof-narration concept.
#[must_use]
pub fn render_proof_concept_tooltip(concept: &ProofNarrationConcept, summary: &str) -> String {
    let escaped_id = escape_tooltip_html(concept.concept_id);
    let escaped_key = escape_tooltip_html(concept.citation_key);
    let escaped_summary = escape_tooltip_html(summary);
    format!(
        "<span data-chapter=\"{}\" data-concept=\"{escaped_id}\" data-cite=\"{escaped_key}\">{escaped_summary}</span>",
        concept.chapter_num
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_ch27_29_coverage_and_missing_detection() {
        let known = [
            "khronos_spirv_spec",
            "khronos_vulkan_spec",
            "lattuada2023verus",
            "klein2009sel4",
            "amd_iommu_spec",
            "elysian_showcase_68l",
        ];
        let full = audit_proof_narration_coverage(CANONICAL_CH27_29_CONCEPTS, &known);
        assert_eq!(full.total_concepts, 6);
        assert_eq!(full.cited_concepts, 6);
        assert_eq!(full.tooltip_ready, 6);
        assert_eq!(full.source_ref_backed, 6);
        assert!(full.missing_keys.is_empty());
        assert_eq!(
            coverage_bps(full.cited_concepts, full.total_concepts),
            10_000
        );

        let partial = audit_proof_narration_coverage(CANONICAL_CH27_29_CONCEPTS, &known[..3]);
        assert_eq!(partial.cited_concepts, 3);
        assert_eq!(partial.missing_keys.len(), 3);
        assert_eq!(
            coverage_bps(partial.cited_concepts, partial.total_concepts),
            5_000
        );
        assert_eq!(coverage_bps(0, 0), 0);
        assert_eq!(coverage_bps(9, 4), 10_000);
    }

    #[test]
    fn tooltip_escapes_html_metacharacters() {
        let rendered = render_proof_concept_tooltip(
            &CANONICAL_CH27_29_CONCEPTS[0],
            "<script>alert(\"x\")</script>",
        );
        assert!(!rendered.contains("<script>"));
        assert!(rendered.contains("&lt;script&gt;"));
        assert!(rendered.contains("&quot;x&quot;"));
        assert!(rendered.contains("data-chapter=\"27\""));
    }
}

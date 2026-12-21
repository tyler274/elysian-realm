//! Pinned source-code line-range reference validation, permalink emission,
//! and XSS-safe hover/focus tooltip rendering.

use crate::CitationError;

/// Exact length of a lowercase hexadecimal Git SHA-1 commit object ID.
pub const SHA1_HEX_LEN: usize = 40;
/// Maximum byte length of a repository slug (`owner/repo`).
pub const MAX_REPO_LEN: usize = 128;
/// Maximum byte length of a relative repository source file path.
pub const MAX_PATH_LEN: usize = 512;

/// Validated pinned source-code line-range reference.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceRef {
    /// Repository slug in `<owner>/<repo>` form (e.g. `tyler274/Elysia`).
    pub repo: String,
    /// Pinned 40-character lowercase hexadecimal commit SHA.
    pub commit_sha: String,
    /// Relative POSIX path inside the repository.
    pub path: String,
    /// 1-based inclusive starting line number.
    pub start_line: u32,
    /// 1-based inclusive ending line number (`>= start_line`).
    pub end_line: u32,
    /// Short human-readable label displayed in the tooltip.
    pub label: String,
}

impl SourceRef {
    /// Constructs and validates a pinned source-code line-range reference.
    pub fn new(
        repo: &str,
        commit_sha: &str,
        path: &str,
        start_line: u32,
        end_line: u32,
        label: &str,
    ) -> Result<Self, CitationError> {
        validate_repo_slug(repo)?;
        validate_commit_sha_hex(commit_sha)?;
        validate_source_path(path)?;
        if start_line == 0 || end_line < start_line {
            return Err(CitationError::InvalidLineRange);
        }
        Ok(Self {
            repo: repo.to_string(),
            commit_sha: commit_sha.to_string(),
            path: path.to_string(),
            start_line,
            end_line,
            label: label.trim_ascii().to_string(),
        })
    }

    /// Re-validates all invariants of this reference.
    pub fn validate(&self) -> Result<(), CitationError> {
        validate_repo_slug(&self.repo)?;
        validate_commit_sha_hex(&self.commit_sha)?;
        validate_source_path(&self.path)?;
        if self.start_line == 0 || self.end_line < self.start_line {
            return Err(CitationError::InvalidLineRange);
        }
        Ok(())
    }

    /// Emits a pinned GitHub permalink URL with exact `#Lstart-Lend` anchor.
    pub fn format_permalink(&self) -> Result<String, CitationError> {
        self.validate()?;
        if self.start_line == self.end_line {
            Ok(format!(
                "https://github.com/{}/blob/{}/{}#L{}",
                self.repo, self.commit_sha, self.path, self.start_line
            ))
        } else {
            Ok(format!(
                "https://github.com/{}/blob/{}/{}#L{}-L{}",
                self.repo, self.commit_sha, self.path, self.start_line, self.end_line
            ))
        }
    }

    /// Renders an HTML-escaped offline tooltip snippet matching the book's
    /// hover/focus citation cards.
    pub fn format_tooltip_html(&self) -> Result<String, CitationError> {
        let url = self.format_permalink()?;
        let short_sha = &self.commit_sha[..12];
        let label = escape_tooltip_html(&self.label);
        let path = escape_tooltip_html(&self.path);
        let repo = escape_tooltip_html(&self.repo);
        let url_esc = escape_tooltip_html(&url);
        let span = if self.start_line == self.end_line {
            format!("L{}", self.start_line)
        } else {
            format!("L{}-L{}", self.start_line, self.end_line)
        };
        Ok(format!(
            "<span class=\"cite-tooltip\" data-sha=\"{short_sha}\">\
             <a href=\"{url_esc}\">{repo}/{path}#{span}</a>\
             <span class=\"cite-label\">{label}</span></span>"
        ))
    }
}

/// Validates a repository slug `<owner>/<repo>` using safe ASCII characters.
pub fn validate_repo_slug(slug: &str) -> Result<(), CitationError> {
    if slug.is_empty() {
        return Err(CitationError::EmptyInput);
    }
    if slug.len() > MAX_REPO_LEN {
        return Err(CitationError::TooLong);
    }
    let slash = slug.find('/').ok_or(CitationError::InvalidRepoSlug)?;
    let owner = &slug[..slash];
    let repo = &slug[slash + 1..];
    if owner.is_empty() || repo.is_empty() || repo.contains('/') {
        return Err(CitationError::InvalidRepoSlug);
    }
    if !is_slug_part_safe(owner) || !is_slug_part_safe(repo) {
        return Err(CitationError::InvalidRepoSlug);
    }
    Ok(())
}

fn is_slug_part_safe(part: &str) -> bool {
    if part == "." || part == ".." {
        return false;
    }
    part.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Validates that `bytes` is exactly 40 lowercase ASCII hex characters.
pub(crate) fn validate_commit_sha_bytes(bytes: &[u8]) -> Result<(), CitationError> {
    if bytes.len() != SHA1_HEX_LEN {
        return Err(CitationError::InvalidCommitSha);
    }
    if !bytes
        .iter()
        .all(|&b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(CitationError::InvalidCommitSha);
    }
    Ok(())
}

/// Validates that `sha` is exactly 40 lowercase ASCII hex characters.
pub fn validate_commit_sha_hex(sha: &str) -> Result<(), CitationError> {
    validate_commit_sha_bytes(sha.as_bytes())
}

/// Validates a relative POSIX source file path as raw bytes.
pub(crate) fn validate_source_path_bytes(bytes: &[u8]) -> Result<(), CitationError> {
    if bytes.is_empty() {
        return Err(CitationError::EmptyInput);
    }
    if bytes.len() > MAX_PATH_LEN {
        return Err(CitationError::TooLong);
    }
    if bytes[0] == b'/' || bytes[bytes.len() - 1] == b'/' {
        return Err(CitationError::InvalidSourcePath);
    }
    let mut seg_start = 0usize;
    let mut i = 0usize;
    while i <= bytes.len() {
        let at_end = i == bytes.len();
        if !at_end {
            let b = bytes[i];
            if b < 0x20 || b == 0x7F || matches!(b, b'\\' | b'#' | b'?' | b'"' | b'\'') {
                return Err(CitationError::InvalidSourcePath);
            }
        }
        if at_end || bytes[i] == b'/' {
            let seg = &bytes[seg_start..i];
            if seg.is_empty() || seg == b"." || seg == b".." {
                return Err(CitationError::InvalidSourcePath);
            }
            seg_start = i + 1;
        }
        i += 1;
    }
    Ok(())
}

/// Validates a relative POSIX source file path, rejecting empty strings,
/// leading/trailing `/`, empty segments, `.`, `..`, backslashes, and control
/// characters.
pub fn validate_source_path(path: &str) -> Result<(), CitationError> {
    validate_source_path_bytes(path.as_bytes())
}

/// Escapes HTML special characters so tooltip text cannot inject markup.
pub fn escape_tooltip_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_SHA: &str = "8c6ea973b5629da9bc628a2733f1a84e193d6047";

    #[test]
    fn validates_and_formats_permalink_and_escaped_tooltip() {
        let r = SourceRef::new(
            "tyler274/Elysia",
            SAMPLE_SHA,
            "src/arch/x86_64/acpi.rs",
            543,
            554,
            "ACPI 6.5 <0xFF> sentinel & x2APIC",
        )
        .unwrap();
        assert_eq!(
            r.format_permalink().unwrap(),
            format!(
                "https://github.com/tyler274/Elysia/blob/{SAMPLE_SHA}/src/arch/x86_64/acpi.rs#L543-L554"
            )
        );
        let html = r.format_tooltip_html().unwrap();
        assert!(html.contains("8c6ea973b562"));
        assert!(html.contains("&lt;0xFF&gt; sentinel &amp; x2APIC"));
        assert!(!html.contains("<0xFF>"));
    }

    #[test]
    fn rejects_traversal_bad_sha_and_inverted_ranges() {
        assert_eq!(
            SourceRef::new("tyler274/Elysia", "ABCDEF", "a.rs", 1, 2, "bad"),
            Err(CitationError::InvalidCommitSha)
        );
        assert_eq!(
            SourceRef::new(
                "tyler274/Elysia",
                &SAMPLE_SHA.to_ascii_uppercase(),
                "a.rs",
                1,
                2,
                "upper"
            ),
            Err(CitationError::InvalidCommitSha)
        );
        assert_eq!(
            validate_source_path("../secret.rs"),
            Err(CitationError::InvalidSourcePath)
        );
        assert_eq!(
            validate_source_path("/etc/passwd"),
            Err(CitationError::InvalidSourcePath)
        );
        assert_eq!(
            validate_source_path("src//lib.rs"),
            Err(CitationError::InvalidSourcePath)
        );
        assert_eq!(
            SourceRef::new("tyler274/Elysia", SAMPLE_SHA, "a.rs", 10, 5, "inv"),
            Err(CitationError::InvalidLineRange)
        );
        assert_eq!(
            SourceRef::new("tyler274/Elysia", SAMPLE_SHA, "a.rs", 0, 5, "zero"),
            Err(CitationError::InvalidLineRange)
        );
        assert_eq!(
            validate_repo_slug("only-one"),
            Err(CitationError::InvalidRepoSlug)
        );
        assert_eq!(
            validate_repo_slug("a/b/c"),
            Err(CitationError::InvalidRepoSlug)
        );
    }
}

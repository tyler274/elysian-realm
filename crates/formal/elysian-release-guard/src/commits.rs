//! Conventional Commit parser and SemVer minimum-bump calculator.

use crate::semver::{SemVer, SemVerError};

/// Minimum required SemVer bump derived from Conventional Commits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum BumpKind {
    /// No release bump required (`chore`, `docs`, `ci`, `test`, `refactor`, `style`).
    None = 0,
    /// Patch bump (`fix`, `perf`, `revert`).
    Patch = 1,
    /// Minor bump (`feat`).
    Minor = 2,
    /// Major breaking bump (`!` marker or `BREAKING CHANGE:` footer).
    Major = 3,
}

/// Parsed Conventional Commit summary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConventionalCommit {
    /// Commit type (e.g. `feat`, `fix`, `chore`).
    pub kind: String,
    /// Optional scope in parentheses.
    pub scope: Option<String>,
    /// Whether `!` or `BREAKING CHANGE:`/`BREAKING-CHANGE:` was present.
    pub breaking: bool,
    /// Subject description after `: `.
    pub description: String,
}

/// Parses a Conventional Commit message (supports optional `[DAB-NNN] ` prefix).
pub fn parse_commit(message: &str) -> Option<ConventionalCommit> {
    let mut lines = message.lines();
    let mut subject = lines.next()?.trim();
    if let Some(after) = subject.strip_prefix('[')
        && let Some((_, rest)) = after.split_once("] ")
    {
        subject = rest.trim();
    }
    let (header, desc) = subject.split_once(": ")?;
    let (base, bang) = match header.strip_suffix('!') {
        Some(b) => (b, true),
        None => (header, false),
    };
    let (kind, scope) = match base.split_once('(') {
        Some((k, rest)) => {
            let s = rest.strip_suffix(')')?;
            if s.is_empty() {
                return None;
            }
            (k, Some(s.to_owned()))
        }
        None => (base, None),
    };
    if kind.is_empty()
        || !kind
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return None;
    }
    let footer_breaking = message.lines().skip(1).any(|line| {
        let t = line.trim_start();
        t.starts_with("BREAKING CHANGE:") || t.starts_with("BREAKING-CHANGE:")
    });
    Some(ConventionalCommit {
        kind: kind.to_owned(),
        scope,
        breaking: bang || footer_breaking,
        description: desc.to_owned(),
    })
}

/// Computes the minimum bump implied by a single Conventional Commit.
#[must_use]
pub fn commit_bump(commit: &ConventionalCommit) -> BumpKind {
    if commit.breaking {
        return BumpKind::Major;
    }
    match commit.kind.as_str() {
        "feat" => BumpKind::Minor,
        "fix" | "perf" | "revert" => BumpKind::Patch,
        _ => BumpKind::None,
    }
}

/// Computes the maximum required bump across a slice of commit messages.
#[must_use]
pub fn min_bump_from_commits(messages: &[&str]) -> BumpKind {
    let mut best = BumpKind::None;
    for msg in messages {
        if let Some(parsed) = parse_commit(msg) {
            let b = commit_bump(&parsed);
            if b > best {
                best = b;
            }
        }
    }
    best
}

/// Applies `bump` to a numeric `(major, minor, patch)` triple with checked arithmetic.
///
/// Under SemVer 2.0.0 section 4, `0.y.z` keeps `major == 0` while both breaking
/// changes and `feat` bump `minor`, and `fix` bumps `patch`.
#[must_use]
pub const fn bump_core(
    major: u64,
    minor: u64,
    patch: u64,
    bump: BumpKind,
) -> Option<(u64, u64, u64)> {
    match bump {
        BumpKind::None => Some((major, minor, patch)),
        BumpKind::Patch => match patch.checked_add(1) {
            Some(p) => Some((major, minor, p)),
            None => None,
        },
        BumpKind::Minor => match minor.checked_add(1) {
            Some(m) => Some((major, m, 0)),
            None => None,
        },
        BumpKind::Major if major == 0 => match minor.checked_add(1) {
            Some(m) => Some((0, m, 0)),
            None => None,
        },
        BumpKind::Major => match major.checked_add(1) {
            Some(mj) => Some((mj, 0, 0)),
            None => None,
        },
    }
}

/// Applies `bump` to `base` using checked arithmetic and SemVer `0.x` semantics.
///
/// Under SemVer 2.0.0 section 4, `0.y.z` keeps `major == 0` while both breaking
/// changes and `feat` bump `minor`, and `fix` bumps `patch`.
pub fn apply_min_bump(base: &SemVer, bump: BumpKind) -> Result<SemVer, SemVerError> {
    let (major, minor, patch) =
        bump_core(base.major, base.minor, base.patch, bump).ok_or(SemVerError::InvalidNumber)?;
    Ok(SemVer {
        major,
        minor,
        patch,
        prerelease: Vec::new(),
        build: Vec::new(),
    })
}

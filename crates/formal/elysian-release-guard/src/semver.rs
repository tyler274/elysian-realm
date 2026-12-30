//! Strict SemVer 2.0.0 parser and section-11 precedence comparator.

use core::cmp::Ordering;
use core::fmt;

/// Errors returned when parsing or comparing SemVer 2.0.0 versions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SemVerError {
    /// Input was empty or missing `major.minor.patch` components.
    InvalidFormat,
    /// Numeric component was empty, non-ASCII-digit, had a leading zero, or overflowed `u64`.
    InvalidNumber,
    /// Prerelease identifier was empty, contained invalid bytes, or had a numeric leading zero.
    InvalidPrerelease,
    /// Build metadata identifier was empty or contained invalid bytes.
    InvalidBuild,
    /// Candidate version regressed below (or failed to exceed) the baseline version.
    NonMonotonic {
        /// Previous baseline version.
        previous: String,
        /// Candidate next version.
        candidate: String,
    },
}

impl fmt::Display for SemVerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidFormat => write!(f, "invalid SemVer 2.0.0 format"),
            Self::InvalidNumber => write!(f, "invalid numeric SemVer component"),
            Self::InvalidPrerelease => write!(f, "invalid SemVer prerelease identifier"),
            Self::InvalidBuild => write!(f, "invalid SemVer build metadata identifier"),
            Self::NonMonotonic {
                previous,
                candidate,
            } => write!(f, "version {candidate} does not advance past {previous}"),
        }
    }
}

/// A single dot-separated prerelease identifier per SemVer 2.0.0 section 9 & 11.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PrereleaseId {
    /// Numeric-only identifier (ordered numerically, lower than alphanumeric).
    Numeric(u64),
    /// Alphanumeric identifier containing at least one non-digit `[A-Za-z-]`.
    AlphaNum(String),
}

impl Ord for PrereleaseId {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::Numeric(a), Self::Numeric(b)) => a.cmp(b),
            (Self::Numeric(_), Self::AlphaNum(_)) => Ordering::Less,
            (Self::AlphaNum(_), Self::Numeric(_)) => Ordering::Greater,
            (Self::AlphaNum(a), Self::AlphaNum(b)) => a.as_bytes().cmp(b.as_bytes()),
        }
    }
}

impl PartialOrd for PrereleaseId {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Parsed SemVer 2.0.0 version (ignores `build` for `PartialEq`/`Ord` precedence).
#[derive(Clone, Debug)]
pub struct SemVer {
    /// Major version number.
    pub major: u64,
    /// Minor version number.
    pub minor: u64,
    /// Patch version number.
    pub patch: u64,
    /// Optional prerelease identifiers (empty means stable release).
    pub prerelease: Vec<PrereleaseId>,
    /// Optional build metadata identifiers (ignored for precedence).
    pub build: Vec<String>,
}

impl PartialEq for SemVer {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for SemVer {}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        let core_ord = self
            .major
            .cmp(&other.major)
            .then_with(|| self.minor.cmp(&other.minor))
            .then_with(|| self.patch.cmp(&other.patch));
        if core_ord != Ordering::Equal {
            return core_ord;
        }
        match (self.prerelease.is_empty(), other.prerelease.is_empty()) {
            (true, true) => Ordering::Equal,
            (true, false) => Ordering::Greater,
            (false, true) => Ordering::Less,
            (false, false) => {
                for (a, b) in self.prerelease.iter().zip(other.prerelease.iter()) {
                    let o = a.cmp(b);
                    if o != Ordering::Equal {
                        return o;
                    }
                }
                self.prerelease.len().cmp(&other.prerelease.len())
            }
        }
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for SemVer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)?;
        if !self.prerelease.is_empty() {
            write!(f, "-")?;
            for (i, id) in self.prerelease.iter().enumerate() {
                if i > 0 {
                    write!(f, ".")?;
                }
                match id {
                    PrereleaseId::Numeric(n) => write!(f, "{n}")?,
                    PrereleaseId::AlphaNum(s) => write!(f, "{s}")?,
                }
            }
        }
        if !self.build.is_empty() {
            write!(f, "+{}", self.build.join("."))?;
        }
        Ok(())
    }
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-'
}

fn parse_no_leading_zero_u64(s: &str) -> Result<u64, SemVerError> {
    let bytes = s.as_bytes();
    if bytes.is_empty() || (bytes.len() > 1 && bytes[0] == b'0') {
        return Err(SemVerError::InvalidNumber);
    }
    let mut acc = 0u64;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return Err(SemVerError::InvalidNumber);
        }
        acc = acc
            .checked_mul(10)
            .and_then(|v| v.checked_add(u64::from(b - b'0')))
            .ok_or(SemVerError::InvalidNumber)?;
    }
    Ok(acc)
}

impl SemVer {
    /// Parses a strict SemVer 2.0.0 string (optional leading `v` stripped only via [`Self::parse_tag`]).
    pub fn parse(input: &str) -> Result<Self, SemVerError> {
        if input.is_empty() || input.contains('\0') {
            return Err(SemVerError::InvalidFormat);
        }
        let (before_build, build) = match input.split_once('+') {
            Some((rest, b)) => {
                if b.is_empty() {
                    return Err(SemVerError::InvalidBuild);
                }
                let mut ids = Vec::new();
                for part in b.split('.') {
                    if part.is_empty() || !part.bytes().all(is_ident_byte) {
                        return Err(SemVerError::InvalidBuild);
                    }
                    ids.push(part.to_owned());
                }
                (rest, ids)
            }
            None => (input, Vec::new()),
        };
        let (core, prerelease) = match before_build.split_once('-') {
            Some((c, pre)) => {
                if pre.is_empty() {
                    return Err(SemVerError::InvalidPrerelease);
                }
                let mut ids = Vec::new();
                for part in pre.split('.') {
                    if part.is_empty() || !part.bytes().all(is_ident_byte) {
                        return Err(SemVerError::InvalidPrerelease);
                    }
                    if part.bytes().all(|b| b.is_ascii_digit()) {
                        let n = parse_no_leading_zero_u64(part)
                            .map_err(|_| SemVerError::InvalidPrerelease)?;
                        ids.push(PrereleaseId::Numeric(n));
                    } else {
                        ids.push(PrereleaseId::AlphaNum(part.to_owned()));
                    }
                }
                (c, ids)
            }
            None => (before_build, Vec::new()),
        };
        let mut parts = core.split('.');
        let major = parse_no_leading_zero_u64(parts.next().ok_or(SemVerError::InvalidFormat)?)?;
        let minor = parse_no_leading_zero_u64(parts.next().ok_or(SemVerError::InvalidFormat)?)?;
        let patch = parse_no_leading_zero_u64(parts.next().ok_or(SemVerError::InvalidFormat)?)?;
        if parts.next().is_some() {
            return Err(SemVerError::InvalidFormat);
        }
        Ok(Self {
            major,
            minor,
            patch,
            prerelease,
            build,
        })
    }

    /// Parses a git release tag of the form `v<semver>`.
    pub fn parse_tag(tag: &str) -> Result<Self, SemVerError> {
        let stripped = tag.strip_prefix('v').ok_or(SemVerError::InvalidFormat)?;
        Self::parse(stripped)
    }

    /// Returns `true` when this version has no prerelease suffix.
    #[must_use]
    pub fn is_stable(&self) -> bool {
        self.prerelease.is_empty()
    }
}

/// Returns `true` when `candidate` advances monotonically past `previous`.
#[must_use]
pub fn is_monotonic(previous: &SemVer, candidate: &SemVer, allow_equal: bool) -> bool {
    if allow_equal {
        candidate >= previous
    } else {
        candidate > previous
    }
}

/// Verifies strict monotonic version progression (`candidate > previous`, or `>=` when `allow_equal`).
pub fn check_monotonic(
    previous: &SemVer,
    candidate: &SemVer,
    allow_equal: bool,
) -> Result<(), SemVerError> {
    if is_monotonic(previous, candidate, allow_equal) {
        Ok(())
    } else {
        Err(SemVerError::NonMonotonic {
            previous: previous.to_string(),
            candidate: candidate.to_string(),
        })
    }
}

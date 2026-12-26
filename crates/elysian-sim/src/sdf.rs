//! Bounded Standard Delay Format (SDF) timing annotations (`min:typ:max`).

use std::collections::BTreeMap;

use crate::error::{Result, SimError};

/// Hard maximum delay value accepted for any single SDF annotation (1 second in ps).
pub const MAX_SDF_DELAY_PS: u64 = 1_000_000_000_000;
/// Hard byte cap for the clean-room SDF text parser.
pub const MAX_SDF_INPUT_BYTES: usize = 256 * 1024;
/// Hard entry cap for parsed SDF delay records.
pub const MAX_SDF_ENTRIES: usize = 16_384;
/// Hard parenthesis nesting depth for the SDF parser.
pub const MAX_SDF_DEPTH: usize = 32;

/// Timing corner selected when annotating gate delays.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum TimingCorner {
    /// Best-case / minimum delay corner.
    Min,
    /// Typical delay corner.
    #[default]
    Typ,
    /// Worst-case / maximum delay corner.
    Max,
}

/// Validated SDF delay triplet in picoseconds (`min <= typ <= max <= MAX_SDF_DELAY_PS`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SdfDelay {
    min_ps: u64,
    typ_ps: u64,
    max_ps: u64,
}

impl SdfDelay {
    /// Validates and constructs an [`SdfDelay`] triplet.
    #[inline]
    pub const fn new(min_ps: u64, typ_ps: u64, max_ps: u64) -> Result<Self> {
        if min_ps > typ_ps || typ_ps > max_ps || max_ps > MAX_SDF_DELAY_PS {
            return Err(SimError::InvalidSdfDelay);
        }
        Ok(Self {
            min_ps,
            typ_ps,
            max_ps,
        })
    }

    /// Zero-delay triplet `(0, 0, 0)`.
    pub const ZERO: Self = Self {
        min_ps: 0,
        typ_ps: 0,
        max_ps: 0,
    };

    /// Minimum delay in picoseconds.
    #[inline]
    pub const fn min_ps(self) -> u64 {
        self.min_ps
    }

    /// Typical delay in picoseconds.
    #[inline]
    pub const fn typ_ps(self) -> u64 {
        self.typ_ps
    }

    /// Maximum delay in picoseconds.
    #[inline]
    pub const fn max_ps(self) -> u64 {
        self.max_ps
    }

    /// Selects the delay in picoseconds for `corner`.
    #[inline]
    pub const fn select(self, corner: TimingCorner) -> u64 {
        match corner {
            TimingCorner::Min => self.min_ps,
            TimingCorner::Typ => self.typ_ps,
            TimingCorner::Max => self.max_ps,
        }
    }
}

/// Map from cell/instance name to validated [`SdfDelay`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SdfAnnotationMap {
    entries: BTreeMap<String, SdfDelay>,
}

impl SdfAnnotationMap {
    /// Creates an empty annotation map.
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts or replaces an instance delay annotation, enforcing [`MAX_SDF_ENTRIES`].
    pub fn insert(&mut self, instance: impl Into<String>, delay: SdfDelay) -> Result<()> {
        let name = instance.into();
        if !is_safe_sdf_name(&name) {
            return Err(SimError::InvalidIdentifier);
        }
        if !self.entries.contains_key(&name) && self.entries.len() >= MAX_SDF_ENTRIES {
            return Err(SimError::MalformedSdf("entry limit exceeded"));
        }
        self.entries.insert(name, delay);
        Ok(())
    }

    /// Looks up the delay for `instance` at `corner`, defaulting to `0` ps if absent.
    pub fn delay_ps(&self, instance: &str, corner: TimingCorner) -> u64 {
        self.entries.get(instance).map_or(0, |d| d.select(corner))
    }

    /// Number of stored SDF entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Checks that an SDF instance name contains only safe printable identifier bytes.
pub(crate) fn is_safe_sdf_name(s: &str) -> bool {
    if s.is_empty() || s.len() > 128 {
        return false;
    }
    s.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'/' | b'[' | b']' | b':'))
}

/// Parses a clean-room subset of SDF delay annotations:
/// lines of the form `(DELAY <instance> (<min>:<typ>:<max>))`.
///
/// Enforces [`MAX_SDF_INPUT_BYTES`], [`MAX_SDF_ENTRIES`], and [`MAX_SDF_DEPTH`],
/// rejecting malformed triplets, overflow, and control bytes without panicking.
pub fn parse_sdf_delays(input: &str) -> Result<SdfAnnotationMap> {
    if input.len() > MAX_SDF_INPUT_BYTES {
        return Err(SimError::MalformedSdf("input exceeds byte cap"));
    }
    let mut depth = 0usize;
    for b in input.bytes() {
        if b < 0x20 && !matches!(b, b'\n' | b'\r' | b'\t') {
            return Err(SimError::MalformedSdf("control byte in SDF input"));
        }
        if b == b'(' {
            depth = depth.saturating_add(1);
            if depth > MAX_SDF_DEPTH {
                return Err(SimError::MalformedSdf("nesting depth exceeded"));
            }
        } else if b == b')' {
            if depth == 0 {
                return Err(SimError::MalformedSdf("unmatched closing parenthesis"));
            }
            depth -= 1;
        }
    }
    if depth != 0 {
        return Err(SimError::MalformedSdf("unclosed parenthesis"));
    }

    let mut map = SdfAnnotationMap::new();
    for raw_line in input.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with("//") {
            continue;
        }
        let inner = line
            .strip_prefix('(')
            .and_then(|s| s.strip_suffix(')'))
            .ok_or(SimError::MalformedSdf("expected parenthesized record"))?;
        let rest = inner
            .trim()
            .strip_prefix("DELAY")
            .ok_or(SimError::MalformedSdf("expected DELAY keyword"))?
            .trim();
        let (inst, triplet_part) = rest
            .split_once('(')
            .ok_or(SimError::MalformedSdf("expected delay triplet"))?;
        let inst = inst.trim();
        let triplet_str = triplet_part
            .strip_suffix(')')
            .ok_or(SimError::MalformedSdf("unterminated delay triplet"))?
            .trim();
        let mut parts = triplet_str.split(':');
        let min_s = parts
            .next()
            .ok_or(SimError::MalformedSdf("missing min delay"))?;
        let typ_s = parts
            .next()
            .ok_or(SimError::MalformedSdf("missing typ delay"))?;
        let max_s = parts
            .next()
            .ok_or(SimError::MalformedSdf("missing max delay"))?;
        if parts.next().is_some() {
            return Err(SimError::MalformedSdf("extra field in delay triplet"));
        }
        let min_ps = min_s
            .trim()
            .parse::<u64>()
            .map_err(|_| SimError::MalformedSdf("invalid min integer"))?;
        let typ_ps = typ_s
            .trim()
            .parse::<u64>()
            .map_err(|_| SimError::MalformedSdf("invalid typ integer"))?;
        let max_ps = max_s
            .trim()
            .parse::<u64>()
            .map_err(|_| SimError::MalformedSdf("invalid max integer"))?;
        let delay = SdfDelay::new(min_ps, typ_ps, max_ps)?;
        map.insert(inst, delay)?;
    }
    Ok(map)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delay_triplet_validation_and_parse() {
        let d = SdfDelay::new(10, 25, 40).expect("valid triplet");
        assert_eq!(d.select(TimingCorner::Min), 10);
        assert_eq!(d.select(TimingCorner::Typ), 25);
        assert_eq!(d.select(TimingCorner::Max), 40);
        assert_eq!(SdfDelay::new(30, 20, 40), Err(SimError::InvalidSdfDelay));
        assert_eq!(
            SdfDelay::new(0, 0, MAX_SDF_DELAY_PS + 1),
            Err(SimError::InvalidSdfDelay)
        );

        let sdf = "\
// example timing annotations
(DELAY u_and0 (12:20:35))
(DELAY u_xor1 (5:10:18))
";
        let map = parse_sdf_delays(sdf).expect("valid sdf");
        assert_eq!(map.len(), 2);
        assert_eq!(map.delay_ps("u_and0", TimingCorner::Min), 12);
        assert_eq!(map.delay_ps("u_and0", TimingCorner::Typ), 20);
        assert_eq!(map.delay_ps("u_and0", TimingCorner::Max), 35);
        assert_eq!(map.delay_ps("missing", TimingCorner::Max), 0);

        let too_deep = format!(
            "{}{}",
            "(".repeat(MAX_SDF_DEPTH + 1),
            ")".repeat(MAX_SDF_DEPTH + 1)
        );
        assert_eq!(
            parse_sdf_delays(&too_deep),
            Err(SimError::MalformedSdf("nesting depth exceeded"))
        );
        assert!(parse_sdf_delays("(DELAY u_bad (1:2))").is_err());
        assert!(parse_sdf_delays("(DELAY u_bad (1:2:3)\x00)").is_err());
    }
}

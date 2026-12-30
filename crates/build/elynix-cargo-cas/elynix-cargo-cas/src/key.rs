//! Deterministic canonical compile-key computation for `elynix-cargo-cas`.

use crate::sha256::{Digest, Sha256};

/// Normalized inputs defining a single deterministic `rustc` compile action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompileKeyInput {
    /// Full output of `rustc --version --verbose`.
    pub rustc_version_verbose: String,
    /// Normalized target triple (e.g. `x86_64-unknown-linux-gnu`).
    pub target_triple: String,
    /// Normalized `rustc` argument vector (worktree paths stripped).
    pub normalized_args: Vec<String>,
    /// Relevant environment variables as sorted `(key, value)` pairs.
    pub env_vars: Vec<(String, String)>,
    /// Source and dep-info inputs as sorted `(relative_path, content_digest)` pairs.
    pub sources: Vec<(String, Digest)>,
    /// External crate inputs (`.rlib` / `.rmeta`) as sorted `(extern_name, content_digest)` pairs.
    pub externs: Vec<(String, Digest)>,
}

impl CompileKeyInput {
    /// Computes the canonical, collision-resistant SHA-256 cache key.
    ///
    /// Ordering of `env_vars`, `sources`, and `externs` is normalized by sorting
    /// before hashing, and every field is length-prefixed so boundary shifts
    /// between adjacent fields cannot produce identical digests.
    #[must_use]
    pub fn compute_key(&self) -> Digest {
        let mut h = Sha256::new();
        h.update_field("schema", b"elynix-cargo-cas-key/v1");
        h.update_field("rustc", self.rustc_version_verbose.as_bytes());
        h.update_field("target", self.target_triple.as_bytes());

        h.update_field(
            "args_len",
            &(self.normalized_args.len() as u64).to_le_bytes(),
        );
        for arg in &self.normalized_args {
            h.update_field("arg", arg.as_bytes());
        }

        let mut env = self.env_vars.clone();
        env.sort();
        h.update_field("env_len", &(env.len() as u64).to_le_bytes());
        for (k, v) in env {
            h.update_field("ek", k.as_bytes());
            h.update_field("ev", v.as_bytes());
        }

        let mut sources = self.sources.clone();
        sources.sort();
        h.update_field("src_len", &(sources.len() as u64).to_le_bytes());
        for (path, digest) in sources {
            h.update_field("sp", path.as_bytes());
            h.update_field("sd", &digest.0);
        }

        let mut externs = self.externs.clone();
        externs.sort();
        h.update_field("ext_len", &(externs.len() as u64).to_le_bytes());
        for (name, digest) in externs {
            h.update_field("xn", name.as_bytes());
            h.update_field("xd", &digest.0);
        }

        h.finalize()
    }
}

/// Encodes bounded compile-key fields into a canonical length-prefixed 27-byte frame.
///
/// Used by both hashing and bounded formal verification to guarantee that any
/// single-field mutation yields a distinct canonical input without boundary ambiguity.
#[must_use]
pub const fn canonical_bounded_frame(
    version_tag: u32,
    target_id: u16,
    arg_flag: u8,
    src_digest: u64,
    dep_digest: u64,
    env_tag: u32,
) -> [u8; 27] {
    let v = version_tag.to_le_bytes();
    let t = target_id.to_le_bytes();
    let s = src_digest.to_le_bytes();
    let d = dep_digest.to_le_bytes();
    let e = env_tag.to_le_bytes();
    [
        v[0], v[1], v[2], v[3], t[0], t[1], arg_flag, s[0], s[1], s[2], s[3], s[4], s[5], s[6],
        s[7], d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7], e[0], e[1], e[2], e[3],
    ]
}

/// Computes a pure fixed-size cache key digest over bounded byte fields for
/// formal verification without dynamic heap allocation.
#[must_use]
pub fn bounded_key_hash(
    version_tag: u32,
    target_id: u16,
    arg_flag: u8,
    src_digest: u64,
    dep_digest: u64,
    env_tag: u32,
) -> Digest {
    let mut h = Sha256::new();
    let frame = canonical_bounded_frame(
        version_tag,
        target_id,
        arg_flag,
        src_digest,
        dep_digest,
        env_tag,
    );
    h.update_field("bounded_key_v1", &frame);
    h.finalize()
}

/// Normalizes an environment variable list to the cache-affecting subset.
#[must_use]
pub fn filter_cache_env<I, K, V>(vars: I) -> Vec<(String, String)>
where
    I: IntoIterator<Item = (K, V)>,
    K: AsRef<str>,
    V: AsRef<str>,
{
    let mut out = Vec::new();
    for (k, v) in vars {
        let key = k.as_ref();
        if is_cache_relevant_env(key) {
            out.push((key.to_string(), v.as_ref().to_string()));
        }
    }
    out.sort();
    out
}

/// Returns `true` if `name` affects compiled artifact output.
#[must_use]
pub fn is_cache_relevant_env(name: &str) -> bool {
    if matches!(
        name,
        "CARGO_PKG_VERSION"
            | "CARGO_PKG_NAME"
            | "CARGO_CRATE_NAME"
            | "CARGO_PRIMARY_PACKAGE"
            | "OPT_LEVEL"
            | "DEBUG"
            | "PROFILE"
            | "TARGET"
            | "HOST"
            | "RUSTFLAGS"
            | "CARGO_ENCODED_RUSTFLAGS"
            | "RUSTC_BOOTSTRAP"
    ) {
        return true;
    }
    name.starts_with("CARGO_CFG_") || name.starts_with("CARGO_FEATURE_")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sha256::sha256;

    fn sample() -> CompileKeyInput {
        CompileKeyInput {
            rustc_version_verbose: "rustc 1.100.1\nhost: x86_64-unknown-linux-gnu".into(),
            target_triple: "x86_64-unknown-linux-gnu".into(),
            normalized_args: vec![
                "--crate-name".into(),
                "demo".into(),
                "--edition=2024".into(),
            ],
            env_vars: vec![
                ("OPT_LEVEL".into(), "0".into()),
                ("PROFILE".into(), "debug".into()),
            ],
            sources: vec![("src/lib.rs".into(), sha256(b"pub fn a() {}"))],
            externs: vec![("core_util".into(), sha256(b"rlib-v1"))],
        }
    }

    #[test]
    fn key_is_order_independent_and_sensitive() {
        let a = sample();
        let mut b = sample();
        b.env_vars.reverse();
        assert_eq!(a.compute_key(), b.compute_key());

        let mut c = sample();
        c.sources[0].1 = sha256(b"pub fn a() { let _ = 1; }");
        assert_ne!(a.compute_key(), c.compute_key());

        let mut d = sample();
        d.externs[0].1 = sha256(b"rlib-v2");
        assert_ne!(a.compute_key(), d.compute_key());

        let mut e = sample();
        e.rustc_version_verbose = "rustc 1.100.2".into();
        assert_ne!(a.compute_key(), e.compute_key());

        let mut f = sample();
        f.target_triple = "aarch64-unknown-linux-gnu".into();
        assert_ne!(a.compute_key(), f.compute_key());
    }
}

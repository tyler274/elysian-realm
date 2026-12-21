//! Pure-Rust `depmod` / `modprobe` dependency graph, `modules.dep` formatter,
//! alias resolver, and fail-closed load planner.

use std::collections::{BTreeMap, BTreeSet};

use crate::rkmod::RkmodError;
use crate::rkmod::elf::{Elf64Module, parse_elf64_module};
use crate::rkmod::sig::{ModuleCryptoVerifier, SigPolicy, verify_module_signature};
use crate::rkmod::zstd_codec::{ZSTD_FRAME_MAGIC, decode_zstd_bounded};

/// Indexed metadata for a single kernel module discovered by `depmod`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModuleMeta {
    /// Canonical module name (e.g., `"nvme_core"`).
    pub name: String,
    /// Relative module path (e.g., `"kernel/drivers/nvme/host/nvme-core.ko.zst"`).
    pub path: String,
    /// Optional `vermagic=` string from `.modinfo`.
    pub vermagic: Option<String>,
    /// Direct dependency module names.
    pub depends: Vec<String>,
    /// Module aliases (e.g., PCI modalias patterns).
    pub aliases: Vec<String>,
    /// Declared license.
    pub license: Option<String>,
}

/// Deterministic `depmod` database supporting alias resolution, `modules.dep`
/// generation, blacklist checks, and 3-color DFS topological load ordering.
#[derive(Clone, Debug, Default)]
pub struct ModuleDatabase {
    modules: BTreeMap<String, ModuleMeta>,
    aliases: BTreeMap<String, String>,
    blacklist: BTreeSet<String>,
}

impl ModuleDatabase {
    /// Creates an empty module database.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts a module record and indexes its aliases.
    pub fn insert(&mut self, meta: ModuleMeta) {
        for alias in &meta.aliases {
            self.aliases.insert(alias.clone(), meta.name.clone());
        }
        self.modules.insert(meta.name.clone(), meta);
    }

    /// Adds a module name to the load-denial blacklist.
    pub fn blacklist_module(&mut self, name: impl Into<String>) {
        self.blacklist.insert(name.into());
    }

    /// Resolves a module name or exact alias to its canonical module name.
    #[must_use]
    pub fn resolve_name<'a>(&'a self, name_or_alias: &'a str) -> Option<&'a str> {
        if self.modules.contains_key(name_or_alias) {
            return Some(name_or_alias);
        }
        self.aliases.get(name_or_alias).map(String::as_str)
    }

    /// Generates deterministic OpenLinux/kmod-compatible `modules.dep` output.
    #[must_use]
    pub fn render_modules_dep(&self) -> String {
        let mut out = String::new();
        for meta in self.modules.values() {
            out.push_str(&meta.path);
            out.push(':');
            for dep in &meta.depends {
                if let Some(dm) = self.modules.get(dep) {
                    out.push(' ');
                    out.push_str(&dm.path);
                }
            }
            out.push('\n');
        }
        out
    }

    /// Resolves dependencies in topological load order (dependencies before target).
    ///
    /// Rejects unknown modules, blacklisted modules, missing dependencies, and cycles.
    pub fn resolve_load_order(&self, name_or_alias: &str) -> Result<Vec<String>, RkmodError> {
        let root = self
            .resolve_name(name_or_alias)
            .ok_or(RkmodError::ModuleNotFound)?;
        let mut state: BTreeMap<String, u8> = BTreeMap::new(); // 1=visiting, 2=visited
        let mut order: Vec<String> = Vec::new();
        self.dfs_visit(root, &mut state, &mut order)?;
        Ok(order)
    }

    fn dfs_visit(
        &self,
        name: &str,
        state: &mut BTreeMap<String, u8>,
        order: &mut Vec<String>,
    ) -> Result<(), RkmodError> {
        if self.blacklist.contains(name) {
            return Err(RkmodError::ModuleBlacklisted);
        }
        match state.get(name).copied().unwrap_or(0) {
            2 => return Ok(()),
            1 => return Err(RkmodError::DependencyCycle),
            _ => {}
        }
        let meta = self
            .modules
            .get(name)
            .ok_or(RkmodError::MissingDependency)?;
        state.insert(String::from(name), 1);
        for dep in &meta.depends {
            if !self.modules.contains_key(dep) {
                return Err(RkmodError::MissingDependency);
            }
            self.dfs_visit(dep, state, order)?;
        }
        state.insert(String::from(name), 2);
        order.push(String::from(name));
        Ok(())
    }
}

/// Request parameters for end-to-end `modprobe` verification and planning.
pub struct ProbeRequest<'a> {
    /// Target module name or alias.
    pub target: &'a str,
    /// Raw `.ko` or `.ko.zst` bytes for `target`.
    pub module_bytes: &'a [u8],
    /// Expected kernel `vermagic` prefix (e.g., `"7.4.0-elysia"`), if enforced.
    pub expected_vermagic_prefix: Option<&'a str>,
    /// Signature enforcement policy (default `SigPolicy::Enforce`).
    pub sig_policy: SigPolicy,
    /// Trusted X.509 signer SHA-256 fingerprints.
    pub trusted_fingerprints: &'a [[u8; 32]],
    /// Optional real asymmetric PKCS#7 verifier callback.
    pub crypto_verifier: Option<&'a dyn ModuleCryptoVerifier>,
    /// Maximum allowed uncompressed module size for `.ko.zst` decompression.
    pub max_uncompressed_bytes: usize,
}

/// Verified load plan produced by [`build_modprobe_plan`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadPlan {
    /// Canonical ordered module names to load (dependencies first, target last).
    pub load_order: Vec<String>,
    /// Parsed ELF64 metadata of the target module.
    pub target_elf: Elf64Module,
    /// Whether the target module had a valid ZSTD container decoded.
    pub was_zstd_compressed: bool,
}

/// End-to-end fail-closed `modprobe` planner:
/// 1. Resolves dependency load order in `db` (checking blacklist & cycles).
/// 2. Optionally verifies signature trailer on raw container or decompressed ELF.
/// 3. Decompresses bounded `.ko.zst` frames if ZSTD magic is present.
/// 4. Parses & strictly bounds-checks ELF64 `ET_REL` and verifies `vermagic`.
pub fn build_modprobe_plan(
    db: &ModuleDatabase,
    req: &ProbeRequest<'_>,
) -> Result<LoadPlan, RkmodError> {
    let load_order = db.resolve_load_order(req.target)?;

    let is_zstd = req.module_bytes.len() >= 4
        && u32::from_le_bytes([
            req.module_bytes[0],
            req.module_bytes[1],
            req.module_bytes[2],
            req.module_bytes[3],
        ]) == ZSTD_FRAME_MAGIC;

    let owned_elf;
    let raw_elf: &[u8] = if is_zstd {
        owned_elf = decode_zstd_bounded(req.module_bytes, req.max_uncompressed_bytes)?;
        verify_module_signature(
            &owned_elf,
            req.sig_policy,
            req.trusted_fingerprints,
            req.crypto_verifier,
        )?
    } else {
        verify_module_signature(
            req.module_bytes,
            req.sig_policy,
            req.trusted_fingerprints,
            req.crypto_verifier,
        )?
    };

    let target_elf = parse_elf64_module(raw_elf)?;
    if let Some(expected) = req.expected_vermagic_prefix {
        let actual = target_elf
            .modinfo
            .vermagic
            .as_deref()
            .ok_or(RkmodError::VermagicMismatch)?;
        if !actual.starts_with(expected) {
            return Err(RkmodError::VermagicMismatch);
        }
    }

    Ok(LoadPlan {
        load_order,
        target_elf,
        was_zstd_compressed: is_zstd,
    })
}

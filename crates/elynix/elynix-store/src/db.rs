//! Pure-Rust ACID valid-path database with reference graph, CA realizations,
//! transactions, and SHA-256-authenticated snapshot serialization.

use std::collections::{BTreeMap, BTreeSet};

use elynix_compat::{DEFAULT_STORE_DIR, Sha256, StorePath};

use crate::{StoreError, StoreResult};

const SNAPSHOT_MAGIC: &[u8; 8] = b"ELNXDB01";
const SNAPSHOT_VERSION: u32 = 1;

/// Metadata record matching Nix's `ValidPathInfo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidPathInfo {
    /// Canonical store path (e.g. `/nix/store/<32-base32>-<name>`).
    pub path: String,
    /// Optional deriver `.drv` store path.
    pub deriver: Option<String>,
    /// Raw SHA-256 digest of the serialized NAR archive.
    pub nar_hash: [u8; 32],
    /// Serialized NAR byte size.
    pub nar_size: u64,
    /// Registration UNIX timestamp (seconds).
    pub registration_time: u64,
    /// Sorted outgoing store-path references (may include self-references).
    pub references: BTreeSet<String>,
    /// Whether this path was built locally / trusted.
    pub ultimate: bool,
    /// Detached cryptographic signatures (`key-name:base64`).
    pub sigs: Vec<String>,
    /// Optional content-addressed marker (`fixed:r:sha256:...` or `text:sha256:...`).
    pub ca: Option<String>,
}

/// Key identifying a content-addressed derivation output realization.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CaRealizationKey {
    /// Derivation store path (`.drv`).
    pub drv_path: String,
    /// Output name (e.g. `"out"`, `"dev"`).
    pub output_name: String,
}

/// Content-addressed realization mapping a derivation output to a store path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaRealization {
    /// Output identity `(drv_path, output_name)`.
    pub key: CaRealizationKey,
    /// Realized output store path.
    pub out_path: String,
    /// Signatures authenticating the realization.
    pub signatures: Vec<String>,
}

/// In-memory ACID valid-path database with explicit snapshot-isolated transactions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreDb {
    store_dir: String,
    paths: BTreeMap<String, ValidPathInfo>,
    /// Reverse index: target path -> set of paths referencing it.
    referrers: BTreeMap<String, BTreeSet<String>>,
    /// Content-addressed output realizations.
    realizations: BTreeMap<CaRealizationKey, CaRealization>,
    /// Monotonic transaction sequence counter.
    tx_seq: u64,
}

impl Default for StoreDb {
    fn default() -> Self {
        Self::new(DEFAULT_STORE_DIR)
    }
}

impl StoreDb {
    /// Creates an empty database rooted at `store_dir`.
    #[must_use]
    pub fn new(store_dir: impl Into<String>) -> Self {
        Self {
            store_dir: store_dir.into(),
            paths: BTreeMap::new(),
            referrers: BTreeMap::new(),
            realizations: BTreeMap::new(),
            tx_seq: 0,
        }
    }

    /// Returns the configured store directory prefix.
    #[must_use]
    pub fn store_dir(&self) -> &str {
        &self.store_dir
    }

    /// Returns the current committed transaction sequence number.
    #[must_use]
    pub const fn tx_seq(&self) -> u64 {
        self.tx_seq
    }

    /// Validates that `path` is a well-formed store path under `self.store_dir`.
    pub fn validate_path(&self, path: &str) -> StoreResult<StorePath> {
        Ok(StorePath::parse_in(&self.store_dir, path)?)
    }

    /// Returns `true` if `path` is registered in the database.
    #[must_use]
    pub fn is_valid_path(&self, path: &str) -> bool {
        self.paths.contains_key(path)
    }

    /// Looks up full [`ValidPathInfo`] metadata for `path`.
    #[must_use]
    pub fn query_path_info(&self, path: &str) -> Option<&ValidPathInfo> {
        self.paths.get(path)
    }

    /// Returns all currently registered valid paths in sorted order.
    #[must_use]
    pub fn all_paths(&self) -> Vec<String> {
        self.paths.keys().cloned().collect()
    }

    /// Returns the number of registered valid paths.
    #[must_use]
    pub fn len(&self) -> usize {
        self.paths.len()
    }

    /// Returns `true` if no valid paths are registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.paths.is_empty()
    }

    /// Returns the set of paths that directly reference `path`.
    #[must_use]
    pub fn query_referrers(&self, path: &str) -> BTreeSet<String> {
        self.referrers.get(path).cloned().unwrap_or_default()
    }

    /// Validates that `path` is a well-formed store path under `self.store_dir` without allocating.
    pub fn check_path(&self, path: &str) -> StoreResult<()> {
        Ok(StorePath::validate_in(&self.store_dir, path)?)
    }

    /// Registers a valid path entry, validating store path syntax and updating
    /// the reverse referrer index.
    pub fn register_valid_path(&mut self, info: ValidPathInfo) -> StoreResult<()> {
        self.check_path(&info.path)?;
        if let Some(ref drv) = info.deriver {
            self.check_path(drv)?;
        }
        for r in &info.references {
            self.check_path(r)?;
        }
        if self.paths.contains_key(&info.path) {
            return Err(StoreError::AlreadyExists(info.path));
        }
        for r in &info.references {
            self.referrers
                .entry(r.clone())
                .or_default()
                .insert(info.path.clone());
        }
        self.paths.insert(info.path.clone(), info);
        self.tx_seq = self.tx_seq.wrapping_add(1);
        Ok(())
    }

    /// Removes a valid path entry and cleans up its reverse referrer index entries.
    pub fn remove_valid_path(&mut self, path: &str) -> StoreResult<ValidPathInfo> {
        let removed = self
            .paths
            .remove(path)
            .ok_or_else(|| StoreError::PathNotFound(path.to_string()))?;
        for r in &removed.references {
            if let Some(set) = self.referrers.get_mut(r) {
                set.remove(path);
                if set.is_empty() {
                    self.referrers.remove(r);
                }
            }
        }
        self.referrers.remove(path);
        self.tx_seq = self.tx_seq.wrapping_add(1);
        Ok(removed)
    }

    /// Records a content-addressed output realization.
    pub fn register_realization(&mut self, realization: CaRealization) -> StoreResult<()> {
        self.check_path(&realization.key.drv_path)?;
        self.check_path(&realization.out_path)?;
        if !self.paths.contains_key(&realization.out_path) {
            return Err(StoreError::PathNotFound(realization.out_path));
        }
        self.realizations
            .insert(realization.key.clone(), realization);
        self.tx_seq = self.tx_seq.wrapping_add(1);
        Ok(())
    }

    /// Looks up a content-addressed realization by `(drv_path, output_name)`.
    #[must_use]
    pub fn query_realization(&self, key: &CaRealizationKey) -> Option<&CaRealization> {
        self.realizations.get(key)
    }

    /// Begins a snapshot-isolated read/write transaction.
    #[must_use]
    pub fn begin_tx(&self) -> StoreTx {
        StoreTx {
            staged: self.clone(),
            base_seq: self.tx_seq,
        }
    }

    /// Rebuilds the reverse referrer index from `self.paths` (used after decode).
    fn rebuild_referrers(&mut self) {
        self.referrers.clear();
        for (path, info) in &self.paths {
            for r in &info.references {
                self.referrers
                    .entry(r.clone())
                    .or_default()
                    .insert(path.clone());
            }
        }
    }
}

/// Snapshot-isolated ACID transaction handle over a [`StoreDb`].
///
/// Dropping without calling [`Self::commit`] rolls back all staged mutations.
pub struct StoreTx {
    staged: StoreDb,
    base_seq: u64,
}

impl StoreTx {
    /// Registers a path inside the staged transaction.
    pub fn register_valid_path(&mut self, info: ValidPathInfo) -> StoreResult<()> {
        self.staged.register_valid_path(info)
    }

    /// Removes a path inside the staged transaction.
    pub fn remove_valid_path(&mut self, path: &str) -> StoreResult<ValidPathInfo> {
        self.staged.remove_valid_path(path)
    }

    /// Registers a CA realization inside the staged transaction.
    pub fn register_realization(&mut self, realization: CaRealization) -> StoreResult<()> {
        self.staged.register_realization(realization)
    }

    /// Reads staged database state.
    #[must_use]
    pub fn db(&self) -> &StoreDb {
        &self.staged
    }

    /// Explicitly discards staged changes and returns the base sequence number.
    #[must_use]
    pub fn rollback(self) -> u64 {
        self.base_seq
    }

    /// Applies all staged mutations atomically to `db` (if no concurrent sequence drift).
    pub fn commit(mut self, db: &mut StoreDb) -> StoreResult<u64> {
        if db.tx_seq != self.base_seq {
            return Err(StoreError::TransactionError(
                "concurrent modification detected during commit".to_string(),
            ));
        }
        self.staged.tx_seq = self.base_seq.wrapping_add(1);
        let new_seq = self.staged.tx_seq;
        *db = self.staged;
        Ok(new_seq)
    }
}

/// Serializes `db` into a deterministic, SHA-256-authenticated binary snapshot.
#[must_use]
pub fn encode_snapshot(db: &StoreDb) -> Vec<u8> {
    let est = 64 + db.paths.len().saturating_mul(256) + db.realizations.len().saturating_mul(192);
    let mut out = Vec::with_capacity(est);
    // Reserve the 8-byte magic + 32-byte SHA-256 header and fill in-place after encoding.
    out.extend_from_slice(&[0u8; 40]);
    put_u32(&mut out, SNAPSHOT_VERSION);
    put_u64(&mut out, db.tx_seq);
    put_str(&mut out, &db.store_dir);

    put_u64(&mut out, db.paths.len() as u64);
    for info in db.paths.values() {
        put_str(&mut out, &info.path);
        put_opt_str(&mut out, info.deriver.as_deref());
        out.extend_from_slice(&info.nar_hash);
        put_u64(&mut out, info.nar_size);
        put_u64(&mut out, info.registration_time);
        put_u64(&mut out, info.references.len() as u64);
        for r in &info.references {
            put_str(&mut out, r);
        }
        out.push(u8::from(info.ultimate));
        put_u64(&mut out, info.sigs.len() as u64);
        for s in &info.sigs {
            put_str(&mut out, s);
        }
        put_opt_str(&mut out, info.ca.as_deref());
    }

    put_u64(&mut out, db.realizations.len() as u64);
    for real in db.realizations.values() {
        put_str(&mut out, &real.key.drv_path);
        put_str(&mut out, &real.key.output_name);
        put_str(&mut out, &real.out_path);
        put_u64(&mut out, real.signatures.len() as u64);
        for s in &real.signatures {
            put_str(&mut out, s);
        }
    }

    let digest = Sha256::digest(&out[40..]);
    out[..8].copy_from_slice(SNAPSHOT_MAGIC);
    out[8..40].copy_from_slice(&digest);
    out
}

/// Decodes and verifies a binary snapshot produced by [`encode_snapshot`].
pub fn decode_snapshot(bytes: &[u8]) -> StoreResult<StoreDb> {
    if bytes.len() < 8 + 32 {
        return Err(StoreError::CorruptSnapshot(
            "snapshot too short".to_string(),
        ));
    }
    if &bytes[..8] != SNAPSHOT_MAGIC {
        return Err(StoreError::CorruptSnapshot(
            "invalid snapshot magic".to_string(),
        ));
    }
    let expected_digest = &bytes[8..40];
    let payload = &bytes[40..];
    let actual_digest = Sha256::digest(payload);
    if actual_digest.as_slice() != expected_digest {
        return Err(StoreError::CorruptSnapshot(
            "snapshot SHA-256 mismatch".to_string(),
        ));
    }

    let mut cur = SnapReader {
        bytes: payload,
        pos: 0,
    };
    let version = cur.get_u32()?;
    if version != SNAPSHOT_VERSION {
        return Err(StoreError::CorruptSnapshot(format!(
            "unsupported snapshot version {version}"
        )));
    }
    let tx_seq = cur.get_u64()?;
    let store_dir = cur.get_str()?;
    let mut db = StoreDb::new(store_dir);
    db.tx_seq = tx_seq;

    let path_count = cur.get_u64()?;
    for _ in 0..path_count {
        let path = cur.get_str()?;
        let deriver = cur.get_opt_str()?;
        let nar_hash = cur.get_hash32()?;
        let nar_size = cur.get_u64()?;
        let registration_time = cur.get_u64()?;
        let ref_count = cur.get_u64()?;
        let mut references = BTreeSet::new();
        for _ in 0..ref_count {
            references.insert(cur.get_str()?);
        }
        let ultimate = cur.get_u8()? != 0;
        let sig_count = cur.get_u64()?;
        let mut sigs = Vec::with_capacity(usize::try_from(sig_count).unwrap_or(0).min(64));
        for _ in 0..sig_count {
            sigs.push(cur.get_str()?);
        }
        let ca = cur.get_opt_str()?;
        db.check_path(&path)?;
        db.paths.insert(
            path.clone(),
            ValidPathInfo {
                path,
                deriver,
                nar_hash,
                nar_size,
                registration_time,
                references,
                ultimate,
                sigs,
                ca,
            },
        );
    }

    let real_count = cur.get_u64()?;
    for _ in 0..real_count {
        let drv_path = cur.get_str()?;
        let output_name = cur.get_str()?;
        let out_path = cur.get_str()?;
        let sig_count = cur.get_u64()?;
        let mut signatures = Vec::with_capacity(usize::try_from(sig_count).unwrap_or(0).min(64));
        for _ in 0..sig_count {
            signatures.push(cur.get_str()?);
        }
        let key = CaRealizationKey {
            drv_path,
            output_name,
        };
        db.realizations.insert(
            key.clone(),
            CaRealization {
                key,
                out_path,
                signatures,
            },
        );
    }

    if cur.pos != cur.bytes.len() {
        return Err(StoreError::CorruptSnapshot(
            "trailing bytes in snapshot".to_string(),
        ));
    }
    db.rebuild_referrers();
    Ok(db)
}

fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn put_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn put_str(out: &mut Vec<u8>, s: &str) {
    put_u64(out, s.len() as u64);
    out.extend_from_slice(s.as_bytes());
}

fn put_opt_str(out: &mut Vec<u8>, s: Option<&str>) {
    match s {
        Some(val) => {
            out.push(1);
            put_str(out, val);
        }
        None => out.push(0),
    }
}

struct SnapReader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> SnapReader<'a> {
    fn take(&mut self, n: usize) -> StoreResult<&'a [u8]> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| StoreError::CorruptSnapshot("offset overflow".to_string()))?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or_else(|| StoreError::CorruptSnapshot("unexpected EOF".to_string()))?;
        self.pos = end;
        Ok(slice)
    }

    fn get_u8(&mut self) -> StoreResult<u8> {
        Ok(self.take(1)?[0])
    }

    fn get_u32(&mut self) -> StoreResult<u32> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn get_u64(&mut self) -> StoreResult<u64> {
        let b = self.take(8)?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn get_hash32(&mut self) -> StoreResult<[u8; 32]> {
        let b = self.take(32)?;
        let mut out = [0u8; 32];
        out.copy_from_slice(b);
        Ok(out)
    }

    fn get_str(&mut self) -> StoreResult<String> {
        let len = usize::try_from(self.get_u64()?)
            .map_err(|_| StoreError::CorruptSnapshot("string length overflow".to_string()))?;
        let b = self.take(len)?;
        std::str::from_utf8(b)
            .map(ToOwned::to_owned)
            .map_err(|_| StoreError::CorruptSnapshot("invalid UTF-8 in snapshot".to_string()))
    }

    fn get_opt_str(&mut self) -> StoreResult<Option<String>> {
        match self.get_u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.get_str()?)),
            _ => Err(StoreError::CorruptSnapshot(
                "invalid Option tag".to_string(),
            )),
        }
    }
}

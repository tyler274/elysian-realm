//! Deterministic SQLite/SeaORM-schema catalog integrity oracle.
//!
//! Validates primary-key uniqueness, normalized slug hygiene, foreign-key
//! referential integrity across `works -> albums -> tracks -> media_assets`,
//! schema version compatibility, and computes a deterministic non-cryptographic
//! order-independent catalog fingerprint for regression comparison.

use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;

/// Minimum supported SeaORM/SQLite catalog schema version.
pub const MIN_SCHEMA_VERSION: u32 = 1;
/// Maximum supported SeaORM/SQLite catalog schema version.
pub const MAX_SCHEMA_VERSION: u32 = 4;
/// Maximum number of rows permitted in any single catalog table snapshot.
pub const MAX_CATALOG_ROWS: usize = 65_536;
/// Maximum UTF-8 byte length of a normalized slug.
pub const MAX_SLUG_LEN: usize = 128;

/// Catalog work record (`works` table).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkRow {
    /// Positive primary key.
    pub id: u32,
    /// Unique URL-safe slug.
    pub slug: String,
    /// Display title.
    pub title: String,
}

/// Catalog album record (`albums` table).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AlbumRow {
    /// Positive primary key.
    pub id: u32,
    /// Foreign key into [`WorkRow::id`].
    pub work_id: u32,
    /// Unique URL-safe slug.
    pub slug: String,
    /// Display title.
    pub title: String,
}

/// Catalog track record (`tracks` table).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrackRow {
    /// Positive primary key.
    pub id: u32,
    /// Foreign key into [`AlbumRow::id`].
    pub album_id: u32,
    /// 1-based ordinal position inside the album.
    pub track_number: u16,
    /// Track duration in milliseconds.
    pub duration_ms: u64,
    /// Unique URL-safe slug.
    pub slug: String,
    /// Display title.
    pub title: String,
}

/// Media asset record (`media_assets` table).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MediaAssetRow {
    /// Positive primary key.
    pub id: u32,
    /// Relative repository/storage path (must be clean and traversal-free).
    pub rel_path: String,
    /// Exact byte size (must be non-zero).
    pub size_bytes: u64,
    /// Lowercase 64-character SHA-256 hex digest.
    pub sha256_hex: String,
}

/// Complete offline snapshot of the SeaORM/SQLite catalog tables.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CatalogSnapshot {
    /// Recorded schema version from `seaql_migrations`.
    pub schema_version: u32,
    /// Works table rows.
    pub works: Vec<WorkRow>,
    /// Albums table rows.
    pub albums: Vec<AlbumRow>,
    /// Tracks table rows.
    pub tracks: Vec<TrackRow>,
    /// Media assets table rows.
    pub assets: Vec<MediaAssetRow>,
}

/// Validation summary emitted when a [`CatalogSnapshot`] passes all checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CatalogSummary {
    /// Schema version verified.
    pub schema_version: u32,
    /// Validated work count.
    pub work_count: usize,
    /// Validated album count.
    pub album_count: usize,
    /// Validated track count.
    pub track_count: usize,
    /// Validated media asset count.
    pub asset_count: usize,
    /// Non-cryptographic order-independent FNV-1a-64 determinism fingerprint.
    pub fingerprint: u64,
}

/// Fail-closed catalog validation error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CatalogError {
    /// Schema version outside `[MIN_SCHEMA_VERSION, MAX_SCHEMA_VERSION]`.
    UnsupportedSchemaVersion,
    /// Table exceeded [`MAX_CATALOG_ROWS`].
    TableTooLarge,
    /// Required catalog table is empty.
    EmptyCatalog,
    /// Primary key was zero.
    ZeroPrimaryKey,
    /// Duplicate primary key inside a table.
    DuplicatePrimaryKey,
    /// Slug was empty, oversized, or contained disallowed characters.
    InvalidSlug,
    /// Duplicate slug inside a table.
    DuplicateSlug,
    /// Title was empty or contained control characters.
    InvalidTitle,
    /// Foreign key referenced a missing parent row.
    DanglingForeignKey,
    /// Track ordinal was zero or duration was zero.
    InvalidTrackMetadata,
    /// Asset path was absolute, empty, contained traversal, or control bytes.
    InvalidAssetPath,
    /// Asset size was zero.
    ZeroAssetSize,
    /// Asset SHA-256 hex digest was malformed.
    InvalidAssetDigest,
}

/// Pure scalar predicate checking schema version compatibility.
#[must_use]
pub const fn is_schema_version_compatible(
    db_version: u32,
    min_supported: u32,
    max_supported: u32,
) -> bool {
    min_supported <= max_supported && db_version >= min_supported && db_version <= max_supported
}

/// Returns `true` for non-empty lowercase ASCII slugs matching `[a-z0-9][a-z0-9_-]*`.
#[must_use]
pub fn is_valid_slug(slug: &str) -> bool {
    let bytes = slug.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_SLUG_LEN {
        return false;
    }
    let first = bytes[0];
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

/// Returns `true` for non-empty titles free of ASCII control characters.
#[must_use]
pub fn is_valid_title(title: &str) -> bool {
    !title.trim().is_empty() && !title.bytes().any(|b| b < 0x20 || b == 0x7f)
}

/// Returns `true` for clean relative asset paths with no duplicate slashes,
/// backslashes, control bytes, or `.`/`..`/`.zfs` segments.
#[must_use]
pub fn is_valid_rel_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    if bytes.is_empty() || bytes[0] == b'/' {
        return false;
    }
    if bytes.iter().any(|&b| b < 0x20 || b == 0x7f || b == b'\\') {
        return false;
    }
    for seg in path.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." || seg == ".zfs" {
            return false;
        }
    }
    true
}

/// Returns `true` for exactly 64 lowercase ASCII hexadecimal characters.
#[must_use]
pub fn is_valid_sha256_hex(hex: &str) -> bool {
    hex.len() == 64
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn fnv1a_update(hash: &mut u64, bytes: &[u8]) {
    const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;
    for &b in bytes {
        *hash ^= u64::from(b);
        *hash = hash.wrapping_mul(FNV_PRIME);
    }
}

/// Computes a non-cryptographic order-independent FNV-1a-64 determinism fingerprint
/// over the canonicalized primary keys and metadata of `snapshot`.
#[must_use]
pub fn catalog_fingerprint(snapshot: &CatalogSnapshot) -> u64 {
    let mut keys: Vec<(u8, u32, u64)> = Vec::new();
    for w in &snapshot.works {
        keys.push((1, w.id, w.slug.len() as u64));
    }
    for a in &snapshot.albums {
        keys.push((2, a.id, u64::from(a.work_id)));
    }
    for t in &snapshot.tracks {
        keys.push((3, t.id, t.duration_ms));
    }
    for m in &snapshot.assets {
        keys.push((4, m.id, m.size_bytes));
    }
    keys.sort_unstable();

    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    fnv1a_update(&mut hash, &snapshot.schema_version.to_le_bytes());
    for (table_tag, id, extra) in keys {
        fnv1a_update(&mut hash, &[table_tag]);
        fnv1a_update(&mut hash, &id.to_le_bytes());
        fnv1a_update(&mut hash, &extra.to_le_bytes());
    }
    hash
}

/// Validates every schema, uniqueness, hygiene, and foreign-key invariant of `snapshot`.
pub fn validate_catalog_schema(snapshot: &CatalogSnapshot) -> Result<CatalogSummary, CatalogError> {
    if !is_schema_version_compatible(
        snapshot.schema_version,
        MIN_SCHEMA_VERSION,
        MAX_SCHEMA_VERSION,
    ) {
        return Err(CatalogError::UnsupportedSchemaVersion);
    }
    if snapshot.works.len() > MAX_CATALOG_ROWS
        || snapshot.albums.len() > MAX_CATALOG_ROWS
        || snapshot.tracks.len() > MAX_CATALOG_ROWS
        || snapshot.assets.len() > MAX_CATALOG_ROWS
    {
        return Err(CatalogError::TableTooLarge);
    }
    if snapshot.works.is_empty()
        || snapshot.albums.is_empty()
        || snapshot.tracks.is_empty()
        || snapshot.assets.is_empty()
    {
        return Err(CatalogError::EmptyCatalog);
    }

    let mut work_ids = BTreeSet::new();
    let mut work_slugs = BTreeSet::new();
    for work in &snapshot.works {
        if work.id == 0 {
            return Err(CatalogError::ZeroPrimaryKey);
        }
        if !work_ids.insert(work.id) {
            return Err(CatalogError::DuplicatePrimaryKey);
        }
        if !is_valid_slug(&work.slug) {
            return Err(CatalogError::InvalidSlug);
        }
        if !work_slugs.insert(work.slug.as_str()) {
            return Err(CatalogError::DuplicateSlug);
        }
        if !is_valid_title(&work.title) {
            return Err(CatalogError::InvalidTitle);
        }
    }

    let mut album_ids = BTreeSet::new();
    let mut album_slugs = BTreeSet::new();
    for album in &snapshot.albums {
        if album.id == 0 {
            return Err(CatalogError::ZeroPrimaryKey);
        }
        if !album_ids.insert(album.id) {
            return Err(CatalogError::DuplicatePrimaryKey);
        }
        if !work_ids.contains(&album.work_id) {
            return Err(CatalogError::DanglingForeignKey);
        }
        if !is_valid_slug(&album.slug) {
            return Err(CatalogError::InvalidSlug);
        }
        if !album_slugs.insert(album.slug.as_str()) {
            return Err(CatalogError::DuplicateSlug);
        }
        if !is_valid_title(&album.title) {
            return Err(CatalogError::InvalidTitle);
        }
    }

    let mut track_ids = BTreeSet::new();
    let mut track_slugs = BTreeSet::new();
    for track in &snapshot.tracks {
        if track.id == 0 {
            return Err(CatalogError::ZeroPrimaryKey);
        }
        if !track_ids.insert(track.id) {
            return Err(CatalogError::DuplicatePrimaryKey);
        }
        if !album_ids.contains(&track.album_id) {
            return Err(CatalogError::DanglingForeignKey);
        }
        if track.track_number == 0 || track.duration_ms == 0 {
            return Err(CatalogError::InvalidTrackMetadata);
        }
        if !is_valid_slug(&track.slug) {
            return Err(CatalogError::InvalidSlug);
        }
        if !track_slugs.insert(track.slug.as_str()) {
            return Err(CatalogError::DuplicateSlug);
        }
        if !is_valid_title(&track.title) {
            return Err(CatalogError::InvalidTitle);
        }
    }

    let mut asset_ids = BTreeSet::new();
    let mut asset_paths = BTreeSet::new();
    for asset in &snapshot.assets {
        if asset.id == 0 {
            return Err(CatalogError::ZeroPrimaryKey);
        }
        if !asset_ids.insert(asset.id) {
            return Err(CatalogError::DuplicatePrimaryKey);
        }
        if !is_valid_rel_path(&asset.rel_path) {
            return Err(CatalogError::InvalidAssetPath);
        }
        if !asset_paths.insert(asset.rel_path.as_str()) {
            return Err(CatalogError::DuplicateSlug);
        }
        if asset.size_bytes == 0 {
            return Err(CatalogError::ZeroAssetSize);
        }
        if !is_valid_sha256_hex(&asset.sha256_hex) {
            return Err(CatalogError::InvalidAssetDigest);
        }
    }

    Ok(CatalogSummary {
        schema_version: snapshot.schema_version,
        work_count: snapshot.works.len(),
        album_count: snapshot.albums.len(),
        track_count: snapshot.tracks.len(),
        asset_count: snapshot.assets.len(),
        fingerprint: catalog_fingerprint(snapshot),
    })
}

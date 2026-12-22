//! Integration tests for `elynix-cache`.

use elynix_cache::{
    CacheError, CacheInfo, DedupTable, MemoryBinaryCache, fetch_and_verify_narinfo,
    validate_cache_rel_path, verify_nar_stream,
};
use elynix_compat::{Sha256, encode_nix_base32};
use elynix_nar::{NarNode, encode_nar};
use elynix_narinfo::parse_narinfo;

#[test]
fn cache_info_roundtrip_and_path_guard() {
    let info = CacheInfo::default();
    let rendered = info.render();
    let parsed = CacheInfo::parse(&rendered).unwrap();
    assert_eq!(parsed, info);

    assert!(validate_cache_rel_path("nar/abcdef.nar").is_ok());
    for bad in [
        "",
        "/etc/passwd",
        "../x",
        "nar/../x",
        "nar/%2e%2e/x",
        "nar/%5cfoo",
        "nar/x?y=1",
        "nar/x#frag",
        "nar/a//b",
    ] {
        assert_eq!(
            validate_cache_rel_path(bad),
            Err(CacheError::InvalidCachePath),
            "expected reject for {bad:?}"
        );
    }
}

#[test]
fn unsigned_and_corrupt_nars_fail_closed() {
    let node = NarNode::Regular {
        executable: false,
        contents: b"hello-cache".to_vec(),
    };
    let nar_bytes = encode_nar(&node).unwrap();
    let digest = Sha256::digest(&nar_bytes);
    let nar_hash = format!("sha256:{}", encode_nix_base32(&digest));
    let nar_text = format!(
        "StorePath: /nix/store/00000000000000000000000000000000-hello\n\
         URL: nar/hello.nar\n\
         Compression: none\n\
         NarHash: {nar_hash}\n\
         NarSize: {}\n",
        nar_bytes.len()
    );

    // Unsigned narinfo must be rejected even with a trusted key list empty or non-empty.
    assert!(fetch_and_verify_narinfo(&nar_text, &[]).is_err());

    let parsed = parse_narinfo(&nar_text).unwrap();
    verify_nar_stream(&parsed, &nar_bytes).unwrap();

    // Truncated NAR rejected.
    assert!(matches!(
        verify_nar_stream(&parsed, &nar_bytes[..nar_bytes.len() - 1]),
        Err(CacheError::NarSizeMismatch { .. })
    ));

    // Bit-flipped NAR rejected.
    let mut bad = nar_bytes.clone();
    let last = bad.len() - 1;
    bad[last] ^= 0x01;
    assert_eq!(
        verify_nar_stream(&parsed, &bad),
        Err(CacheError::NarHashMismatch)
    );

    let cache = MemoryBinaryCache::new(CacheInfo::default());
    assert!(cache.get_cache_info().contains("StoreDir: /nix/store"));
    assert_eq!(
        cache.get_nar("nar/missing.nar", &parsed),
        Err(CacheError::NotFound)
    );

    let dedup = DedupTable::<2>::new();
    assert!(dedup.begin_upload(0));
    assert!(!dedup.begin_upload(0));
    assert!(dedup.publish(0));
    assert!(dedup.is_published(0));
}

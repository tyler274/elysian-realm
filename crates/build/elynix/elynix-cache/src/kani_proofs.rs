//! Zero-`kani::assume` Kani proofs for `elynix-cache`.

use crate::protocol::{is_valid_priority, is_valid_store_dir, validate_cache_rel_path};

#[kani::proof]
#[kani::unwind(20)]
fn kani_cache_rel_path_rejects_traversal_and_controls() {
    assert!(validate_cache_rel_path("").is_err());
    assert!(validate_cache_rel_path("/abs").is_err());
    assert!(validate_cache_rel_path("../x").is_err());
    assert!(validate_cache_rel_path("a/../../b").is_err());
    assert!(validate_cache_rel_path("a/%2e%2e/b").is_err());
    assert!(validate_cache_rel_path("a/%2F").is_err());
    assert!(validate_cache_rel_path("a\\b").is_err());
    assert!(validate_cache_rel_path("a\0b").is_err());
    assert!(validate_cache_rel_path("nar/abc.nar").is_ok());
}

#[kani::proof]
#[kani::unwind(16)]
fn kani_cache_info_guards_fail_closed() {
    let p: u32 = kani::any();
    assert_eq!(is_valid_priority(p), p <= 1000);
    assert!(!is_valid_store_dir("relative"));
    assert!(!is_valid_store_dir("/nix/../etc"));
    assert!(!is_valid_store_dir("/nix/\0store"));
    assert!(is_valid_store_dir("/nix/store"));
}

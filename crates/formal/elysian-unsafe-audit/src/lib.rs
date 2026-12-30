//! Pure-safe (`#![forbid(unsafe_code)]`) Rust unsafe-code inventory, `// SAFETY:` verifier,
//! and monotonic ratchet gate for the Elysian Realm OS Stack.

#![forbid(unsafe_code)]

pub mod lexer;
pub mod ratchet;
pub mod scanner;

mod kani_proofs;

/// Runs a deterministic built-in self-test verifying lexer, scanner, classification,
/// JSON roundtrip, and fail-closed ratchet semantics.
pub fn run_self_test() -> Result<(), String> {
    use std::collections::BTreeMap;

    use crate::ratchet::{
        CrateBaseline, RATCHET_SCHEMA, RatchetDoc, RepoBaseline, evaluate_ratchet,
        format_ratchet_json, parse_ratchet_json,
    };
    use crate::scanner::{RepoReport, scan_source};

    let clean_src = r##"
#![forbid(unsafe_code)]
// unsafe { this is a comment }
/* nested /* unsafe { */ comment */
const S: &str = "unsafe { }";
const R: &str = r#"unsafe fn fake() {}"#;
#[cfg(test)]
mod tests {
    #[test]
    fn t() {
        unsafe { }
    }
}
"##;
    let (has_forbid, st) = scan_source(clean_src);
    if !has_forbid || st.total_items() != 0 {
        return Err(format!(
            "self-test clean_src failed: forbid={has_forbid}, items={}",
            st.total_items()
        ));
    }

    let dirty_src = r#"
struct T {
    cb: unsafe extern "C" fn() -> i32,
}
// SAFETY: pointer is valid for read.
pub fn read_ptr(p: *const u8) -> u8 {
    unsafe { *p }
}
pub fn missing() {
    unsafe { core::hint::unreachable_unchecked(); }
}
"#;
    let (forbid_d, st_d) = scan_source(dirty_src);
    if forbid_d || st_d.unsafe_blocks != 2 || st_d.unsafe_fns != 0 || st_d.missing_safety != 1 {
        return Err(format!(
            "self-test dirty_src failed: forbid={forbid_d}, blk={}, fn={}, nosaf={}",
            st_d.unsafe_blocks, st_d.unsafe_fns, st_d.missing_safety
        ));
    }

    let mut crates = BTreeMap::new();
    crates.insert("a".to_string(), CrateBaseline::from_stats(&st_d));
    let rb = RepoBaseline {
        measured_commit: "deadbeef".to_string(),
        totals: CrateBaseline::from_stats(&st_d),
        categories: st_d.categories.clone(),
        crates,
    };
    let mut repos = BTreeMap::new();
    repos.insert("demo".to_string(), rb.clone());
    let doc = RatchetDoc {
        schema: RATCHET_SCHEMA.to_string(),
        repos,
    };
    let encoded = format_ratchet_json(&doc);
    let parsed = parse_ratchet_json(&encoded)?;
    if parsed != doc {
        return Err("self-test JSON roundtrip mismatch".to_string());
    }

    let mut report_crates = BTreeMap::new();
    let mut regressed = st_d.clone();
    regressed.unsafe_blocks += 1;
    report_crates.insert("a".to_string(), regressed.clone());
    let report = RepoReport {
        repo: "demo".to_string(),
        forbid_crates: 0,
        totals: regressed,
        crates: report_crates,
    };
    if evaluate_ratchet(&rb, &report).is_empty() {
        return Err("self-test ratchet failed to detect regression".to_string());
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use crate::lexer::{cfg_test_mask, has_forbid_unsafe_code, tokenize_rust};
    use crate::ratchet::{
        CrateBaseline, RATCHET_SCHEMA, RatchetDoc, RepoBaseline, evaluate_ratchet,
        format_ratchet_json, parse_ratchet_json,
    };
    use crate::run_self_test;
    use crate::scanner::{CrateStats, RepoReport, UnsafeCategory, classify_snippet, scan_source};

    #[test]
    fn self_test_passes() {
        run_self_test().expect("self-test should pass");
    }

    #[test]
    fn lexer_ignores_nested_comments_raw_strings_and_char_literals() {
        let src = r###"
// unsafe { }
/* outer /* unsafe fn inner() {} */ still comment */
const A: &str = "unsafe impl Send for Foo {}";
const B: &str = r##"unsafe { "# }"##;
const C: char = '{';
const D: char = '\'';
const E: &[u8] = br#"unsafe {}"#;
fn real() {}
"###;
        let tokens = tokenize_rust(src);
        assert!(!has_forbid_unsafe_code(&tokens));
        assert!(!tokens.iter().any(|t| t.text == "unsafe"));
    }

    #[test]
    fn cfg_test_mask_skips_nested_braces_and_stacked_attrs() {
        let src = r##"
#[cfg(test)]
#[allow(dead_code)]
mod tests {
    fn helper() {
        if true {
            unsafe { }
        }
    }
}
pub fn prod() {}
"##;
        let tokens = tokenize_rust(src);
        let mask = cfg_test_mask(&tokens);
        for (tok, masked) in tokens.iter().zip(mask.iter()) {
            if tok.text == "unsafe" {
                assert!(*masked, "unsafe inside #[cfg(test)] must be masked");
            }
            if tok.text == "prod" {
                assert!(!*masked, "prod token must not be masked");
            }
        }
    }

    #[test]
    fn scanner_distinguishes_fn_ptr_types_from_unsafe_fn_defs() {
        let src = r#"
#[repr(C)]
struct Protocol {
    call: unsafe extern "efiapi" fn(x: u32) -> u32,
}
type Cb = unsafe extern "C" fn();
// SAFETY: caller guarantees invariants.
unsafe fn real_impl() {}
// SAFETY: immutable handle.
unsafe impl Sync for Protocol {}
"#;
        let (_, st) = scan_source(src);
        assert_eq!(st.unsafe_fns, 1);
        assert_eq!(st.unsafe_impls, 1);
        assert_eq!(st.missing_safety, 0);
    }

    #[test]
    fn classifier_covers_all_domains() {
        assert!(
            classify_snippet("unsafe { core::arch::asm!(\"nop\"); }")
                .contains(&UnsafeCategory::InlineAsm)
        );
        assert!(
            classify_snippet("unsafe { ptr.read_volatile() }")
                .contains(&UnsafeCategory::MmioRegister)
        );
        assert!(
            classify_snippet("unsafe { phys_to_virt(dma_addr) }")
                .contains(&UnsafeCategory::DmaPhysFrame)
        );
        assert!(
            classify_snippet("unsafe { libc::mmap(p, n, 0, 0, -1, 0) }")
                .contains(&UnsafeCategory::FfiAbi)
        );
        assert!(
            classify_snippet("unsafe impl GlobalAlloc for A {}")
                .contains(&UnsafeCategory::RawAllocator)
        );
        assert!(classify_snippet("unsafe impl Send for H {}").contains(&UnsafeCategory::SendSync));
        assert!(
            classify_snippet("unsafe { core::slice::from_raw_parts(p, n) }")
                .contains(&UnsafeCategory::PtrSliceCast)
        );
        assert_eq!(
            classify_snippet("unsafe { mystery() }"),
            vec![UnsafeCategory::Other]
        );
    }

    #[test]
    fn ratchet_fails_closed_on_forbid_drop_new_unsafe_crate_and_growth() {
        let pure_limit = CrateBaseline {
            require_forbid: true,
            max_unsafe_blocks: 0,
            max_unsafe_fns: 0,
            max_unsafe_impls: 0,
            max_unsafe_traits: 0,
            max_unsafe_externs: 0,
            max_unsafe_lines: 0,
            max_missing_safety: 0,
        };
        let mut crates_b = BTreeMap::new();
        crates_b.insert("pure".to_string(), pure_limit.clone());
        let baseline = RepoBaseline {
            measured_commit: "abc".to_string(),
            totals: pure_limit,
            categories: BTreeMap::new(),
            crates: crates_b,
        };

        // 1. Dropped forbid on pure crate
        let mut crates_r = BTreeMap::new();
        let st_drop = CrateStats {
            all_targets_forbid: false,
            ..CrateStats::default()
        };
        crates_r.insert("pure".to_string(), st_drop);
        // 2. New unclassified crate with unsafe
        let st_new = CrateStats {
            all_targets_forbid: false,
            unsafe_blocks: 1,
            unsafe_lines: 3,
            missing_safety: 1,
            ..CrateStats::default()
        };
        crates_r.insert("new_dirty".to_string(), st_new.clone());
        let report = RepoReport {
            repo: "r".to_string(),
            forbid_crates: 0,
            totals: st_new,
            crates: crates_r,
        };
        let violations = evaluate_ratchet(&baseline, &report);
        assert!(
            violations
                .iter()
                .any(|v| v.crate_key == "pure" && v.reason.contains("forbid"))
        );
        assert!(
            violations
                .iter()
                .any(|v| v.crate_key == "new_dirty" && v.reason.contains("new crate"))
        );
        assert!(
            violations
                .iter()
                .any(|v| v.crate_key == "<repo>" && v.reason.contains("unsafe_blocks"))
        );
    }

    #[test]
    fn safety_comments_do_not_inflate_unsafe_lines() {
        let base = "pub unsafe fn f() {\n    unsafe { }\n}\n";
        let doc = "// SAFETY: caller guarantees invariants.\npub unsafe fn f() {\n    // SAFETY: inner block invariant.\n    unsafe { }\n}\n";
        let (_, st_base) = scan_source(base);
        let (_, st_doc) = scan_source(doc);
        assert_eq!(st_base.unsafe_lines, st_doc.unsafe_lines);
        assert_eq!(st_doc.missing_safety, 0);
    }

    #[test]
    fn json_parser_rejects_bad_schema_and_trailing_garbage() {
        let bad_schema = r#"{"schema":"wrong/v0","repos":{}}"#;
        assert!(parse_ratchet_json(bad_schema).is_err());

        let mut repos = BTreeMap::new();
        repos.insert(
            "r".to_string(),
            RepoBaseline {
                measured_commit: "123".to_string(),
                totals: CrateBaseline {
                    require_forbid: true,
                    max_unsafe_blocks: 0,
                    max_unsafe_fns: 0,
                    max_unsafe_impls: 0,
                    max_unsafe_traits: 0,
                    max_unsafe_externs: 0,
                    max_unsafe_lines: 0,
                    max_missing_safety: 0,
                },
                categories: BTreeMap::new(),
                crates: BTreeMap::new(),
            },
        );
        let doc = RatchetDoc {
            schema: RATCHET_SCHEMA.to_string(),
            repos,
        };
        let s = format_ratchet_json(&doc);
        assert_eq!(parse_ratchet_json(&s).unwrap(), doc);
        assert!(parse_ratchet_json(&format!("{s} trailing")).is_err());
    }

    #[test]
    fn scan_repo_skips_crate_root_proofs_but_scans_src_proofs() {
        use std::fs;
        use std::time::{SystemTime, UNIX_EPOCH};

        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "elysian-unsafe-audit-proofs-test-{}-{stamp}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);

        let crate_dir = root.join("crates/foo");
        let root_proofs = crate_dir.join("proofs/verus");
        let src_proofs = crate_dir.join("src/proofs");
        let nested_proofs = crate_dir.join("extra/proofs");
        fs::create_dir_all(&root_proofs).unwrap();
        fs::create_dir_all(&src_proofs).unwrap();
        fs::create_dir_all(&nested_proofs).unwrap();

        fs::write(
            crate_dir.join("Cargo.toml"),
            "[package]\nname = \"foo\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        fs::write(crate_dir.join("src/lib.rs"), "pub mod proofs;\n").unwrap();
        fs::write(
            root_proofs.join("p.rs"),
            "pub fn proof_fn() { unsafe { } }\n",
        )
        .unwrap();
        fs::write(
            src_proofs.join("bad.rs"),
            "pub fn prod_fn() { unsafe { } }\n",
        )
        .unwrap();
        // A fake Cargo.toml inside src/proofs parent must not allow skipping under src/.
        fs::write(crate_dir.join("src/Cargo.toml"), "[package]\n").unwrap();
        fs::write(
            nested_proofs.join("orphan.rs"),
            "pub fn orphan_fn() { unsafe { } }\n",
        )
        .unwrap();

        let report = crate::scanner::scan_repo(&root, "demo").unwrap();
        let _ = fs::remove_dir_all(&root);

        assert_eq!(report.totals.files, 3);
        assert_eq!(report.totals.unsafe_blocks, 2);
        assert_eq!(report.totals.missing_safety, 2);
    }
}

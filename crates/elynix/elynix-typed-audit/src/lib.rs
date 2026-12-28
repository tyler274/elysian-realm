//! Clean-room independent security audit and adversarial regression harness for
//! Milestone M48 typed `elynix` frontends (`DAB-3296`, separation of duties
//! `DAB-1213`).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod latch;

#[cfg(kani)]
mod kani_proofs;

use std::collections::BTreeMap;
use std::io::Cursor;

use elynix_dep::{
    MAX_LSP_HEADER_LINE_BYTES, MAX_LSP_HEADERS, MAX_NBE_STEPS, MAX_SOURCE_BYTES, StepBudget,
    analyze_source, read_lsp_frame,
};
use elynix_drv::DrvOutput;
use elynix_hs::{
    BridgeStatus, MAX_GHC_TIMEOUT_MS, MAX_JSON_DEPTH, MAX_WIRE_BYTES, clamp_timeout_ms,
    parse_typed_module_json, run_differential_oracle, validate_bridge_path,
};
use elynix_rs_dsl::{Drv, Elysia, MAX_DRV_ARGS, MitOrApache2, X86_64};
use elynix_typed_ir::{
    DENIED_PCI_SAMSUNG_A80A, DENIED_PCI_SAMSUNG_A80C, InputRef, LicenseTag, PolicyConstraint,
    TargetTriple, TypedDrv, TypedModule, lower_drv, lower_module, validate_store_path,
};

pub use latch::{
    AUDIT_COUNT_MASK, AUDIT_EPOCH_MASK, AUDIT_EPOCH_SHIFT, AUDIT_FAULT_BIT, AtomicAuditLatch,
    pack_audit_latch, unpack_audit_latch,
};

/// Maximum LSP header count mirrored from `elynix-dep::lsp`.
pub const MAX_AUDIT_LSP_HEADERS: usize = 64;
/// Maximum LSP header line byte length mirrored from `elynix-dep::lsp`.
pub const MAX_AUDIT_LSP_LINE_BYTES: usize = 4096;

const _: () = assert!(MAX_AUDIT_LSP_HEADERS == MAX_LSP_HEADERS);
const _: () = assert!(MAX_AUDIT_LSP_LINE_BYTES == MAX_LSP_HEADER_LINE_BYTES);

/// Pure check mirroring `elynix-dep::lsp::read_lsp_frame` header bounds.
#[must_use]
pub const fn check_lsp_header_bounds(header_count: usize, line_bytes: usize) -> bool {
    header_count <= MAX_AUDIT_LSP_HEADERS && line_bytes <= MAX_AUDIT_LSP_LINE_BYTES
}

/// Validates a JSON-RPC numeric `id` byte slice (optional single `-` followed by ASCII digits).
#[must_use]
pub const fn is_valid_json_rpc_numeric_id(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    let mut idx = if bytes[0] == b'-' { 1 } else { 0 };
    if idx == bytes.len() {
        return false;
    }
    while idx < bytes.len() {
        let b = bytes[idx];
        if b < b'0' || b > b'9' {
            return false;
        }
        idx += 1;
    }
    true
}

/// Summary counts returned by [`run_full_audit`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditSummary {
    /// Checks passed in `elynix-typed-ir` (`M48.1`).
    pub typed_ir_checks: u32,
    /// Checks passed in `elynix-rs-dsl` (`M48.2`).
    pub rs_dsl_checks: u32,
    /// Checks passed in `elynix-dep` (`M48.3`).
    pub dep_checks: u32,
    /// Checks passed in `elynix-hs` (`M48.4`).
    pub hs_checks: u32,
    /// Differential `.drv` fixtures verified across all four frontends.
    pub oracle_fixtures_matched: u32,
    /// Whether live GHC 9.12+ Mode 2 was present (`false` => `[toolchain-optional]`).
    pub live_ghc_available: bool,
}

fn base_drv() -> TypedDrv {
    let mut env = BTreeMap::new();
    env.insert("ROLE".to_owned(), "audit".to_owned());
    TypedDrv {
        name: "/nix/store/aaaa-audit.drv".to_owned(),
        builder: "/nix/store/bbbb-sh".to_owned(),
        target: TargetTriple::X86_64Elysia,
        license: LicenseTag::MitOrApache2,
        args: vec!["-c".to_owned(), "true".to_owned()],
        outputs: vec![DrvOutput {
            name: "out".to_owned(),
            path: "/nix/store/cccc-audit".to_owned(),
            hash_algo: String::new(),
            hash: String::new(),
        }],
        inputs: Vec::new(),
        env,
        requested_caps: 0,
        pci_devices: Vec::new(),
    }
}

/// Runs adversarial regression checks against `elynix-typed-ir`.
pub fn audit_typed_ir(latch: &AtomicAuditLatch) -> Result<u32, String> {
    let mut passed = 0u32;
    let policy = PolicyConstraint::default();

    // 1. M28.6 PCI denylist rejected unconditionally.
    for pair in [DENIED_PCI_SAMSUNG_A80A, DENIED_PCI_SAMSUNG_A80C] {
        let mut d = base_drv();
        d.pci_devices.push(pair);
        if lower_drv(&d, &policy).is_ok() {
            latch.latch_fault();
            return Err(format!("denied PCI {pair:?} accepted"));
        }
        passed += 1;
        latch.record_pass();
    }

    // 2. IFD rejected when allow_ifd == false.
    let mut ifd_drv = base_drv();
    ifd_drv.inputs.push(InputRef::IfdForbidden {
        expr: "builtins.readFile (import ./gen.nix)".to_owned(),
    });
    if lower_drv(&ifd_drv, &policy).is_ok() {
        latch.latch_fault();
        return Err("IFD input accepted under ZeroIfd policy".to_owned());
    }
    passed += 1;
    latch.record_pass();

    // 3. Bare "/", traversal, control chars, and case-insensitive protected paths rejected.
    for bad in [
        "/",
        "/nix/store/../etc/passwd",
        "/BOOT/efi",
        "/rpool/root",
        "/VAR/LIB/SBCTL/keys",
        "/nix/store/bad\0name",
        "/nix/store//double",
    ] {
        if validate_store_path(bad, 256, &[]).is_ok() {
            latch.latch_fault();
            return Err(format!("unsafe path accepted: {bad:?}"));
        }
        passed += 1;
        latch.record_pass();
    }

    // 4. Excessive argument count (> 128) rejected (M48-3 hardening).
    let mut many_args = base_drv();
    many_args.args = vec!["x".to_owned(); 129];
    if lower_drv(&many_args, &policy).is_ok() {
        latch.latch_fault();
        return Err("129 drv args accepted".to_owned());
    }
    passed += 1;
    latch.record_pass();

    // 5. Dependency cycle rejected by 3-color DFS.
    let mut a = base_drv();
    a.name = "/nix/store/aaaa-a.drv".to_owned();
    a.inputs.push(InputRef::PureDrvOutput {
        drv_path: "/nix/store/bbbb-b.drv".to_owned(),
        output: "out".to_owned(),
    });
    let mut b = base_drv();
    b.name = "/nix/store/bbbb-b.drv".to_owned();
    b.inputs.push(InputRef::PureDrvOutput {
        drv_path: "/nix/store/aaaa-a.drv".to_owned(),
        output: "out".to_owned(),
    });
    let module = TypedModule {
        name: "cycle-audit".to_owned(),
        derivations: vec![a, b],
        policy,
    };
    if lower_module(&module).is_ok() {
        latch.latch_fault();
        return Err("dependency cycle accepted".to_owned());
    }
    passed += 1;
    latch.record_pass();

    Ok(passed)
}

/// Runs adversarial regression checks against `elynix-rs-dsl`.
pub fn audit_rs_dsl(latch: &AtomicAuditLatch) -> Result<u32, String> {
    let mut passed = 0u32;
    let ok = Drv::<X86_64, Elysia, MitOrApache2, _>::new(
        "/nix/store/aaaa-dsl.drv",
        "/nix/store/bbbb-sh",
    )
    .output("out", "/nix/store/cccc-dsl")
    .env("Z", "2")
    .env("A", "1")
    .lower_zero_ifd();
    if ok.is_err() {
        latch.latch_fault();
        return Err("valid ZeroIfd DSL drv failed".to_owned());
    }
    passed += 1;
    latch.record_pass();

    let mut too_many = Drv::<X86_64, Elysia, MitOrApache2, _>::new(
        "/nix/store/aaaa-args.drv",
        "/nix/store/bbbb-sh",
    )
    .output("out", "/nix/store/cccc-args");
    for _ in 0..=MAX_DRV_ARGS {
        too_many = too_many.arg("a");
    }
    if too_many.lower_zero_ifd().is_ok() {
        latch.latch_fault();
        return Err("DSL accepted > MAX_DRV_ARGS".to_owned());
    }
    passed += 1;
    latch.record_pass();

    let bad_path = Drv::<X86_64, Elysia, MitOrApache2, _>::new("/", "/nix/store/bbbb-sh")
        .output("out", "/nix/store/cccc-root")
        .lower_zero_ifd();
    if bad_path.is_ok() {
        latch.latch_fault();
        return Err("DSL accepted bare '/' path".to_owned());
    }
    passed += 1;
    latch.record_pass();

    Ok(passed)
}

/// Runs adversarial regression checks against `elynix-dep` (parser, NbE, QTT, LSP).
pub fn audit_dep_adversarial(latch: &AtomicAuditLatch) -> Result<u32, String> {
    let mut passed = 0u32;

    // 1. Oversized source rejected (> MAX_SOURCE_BYTES).
    let giant = " ".repeat(MAX_SOURCE_BYTES + 16);
    if analyze_source(&giant).is_ok() {
        latch.latch_fault();
        return Err("oversized elynix-dep source accepted".to_owned());
    }
    passed += 1;
    latch.record_pass();

    // 2. Deeply nested parens bomb rejected by depth cap.
    let nested = format!("{}x{}", "(".repeat(200), ")".repeat(200));
    if analyze_source(&format!("boom : Type\nboom = {nested}\n")).is_ok() {
        latch.latch_fault();
        return Err("deeply nested elynix-dep expr accepted".to_owned());
    }
    passed += 1;
    latch.record_pass();

    // 3. NbE StepBudget strictly clamps to MAX_NBE_STEPS.
    let budget = StepBudget::new(MAX_NBE_STEPS.saturating_add(9999));
    if budget.remaining() > MAX_NBE_STEPS {
        latch.latch_fault();
        return Err("StepBudget exceeded MAX_NBE_STEPS".to_owned());
    }
    passed += 1;
    latch.record_pass();

    // 4. QTT multiplicity erasure violation rejected (0-use binder returned at runtime).
    let qtt_bad = "bad : (0 x : Type) -> Type\nbad x = x\n";
    if analyze_source(qtt_bad).is_ok() {
        latch.latch_fault();
        return Err("QTT 0-multiplicity bypass accepted".to_owned());
    }
    passed += 1;
    latch.record_pass();

    // 5. Row-label duplicate / collision rejected.
    let row_bad = "dup : { a : Type, a : Type }\n";
    if analyze_source(row_bad).is_ok() {
        latch.latch_fault();
        return Err("duplicate row label accepted".to_owned());
    }
    passed += 1;
    latch.record_pass();

    // 6. LSP header count bomb rejected (M48-1 hardening).
    let mut hdrs = String::new();
    for i in 0..=MAX_LSP_HEADERS {
        hdrs.push_str(&format!("X-Flood-{i}: x\r\n"));
    }
    hdrs.push_str("Content-Length: 2\r\n\r\n{}");
    let mut cur = Cursor::new(hdrs.as_bytes());
    if read_lsp_frame(&mut cur).is_ok() {
        latch.latch_fault();
        return Err("LSP header flood accepted".to_owned());
    }
    passed += 1;
    latch.record_pass();

    // 7. LSP oversized header line rejected (M48-1 hardening).
    let long_hdr = format!(
        "X-Long: {}\r\nContent-Length: 2\r\n\r\n{{}}",
        "a".repeat(MAX_LSP_HEADER_LINE_BYTES + 8)
    );
    let mut cur_long = Cursor::new(long_hdr.as_bytes());
    if read_lsp_frame(&mut cur_long).is_ok() {
        latch.latch_fault();
        return Err("LSP oversized header line accepted".to_owned());
    }
    passed += 1;
    latch.record_pass();

    // 8. Malformed numeric JSON-RPC id (e.g. "---1") rejected (M48-2 hardening).
    if is_valid_json_rpc_numeric_id(b"---1") || !is_valid_json_rpc_numeric_id(b"42") {
        latch.latch_fault();
        return Err("JSON-RPC numeric id validator mismatch".to_owned());
    }
    let mut ws = elynix_dep::IncrementalWorkspace::new();
    let resps = ws.handle_message(r#"{"jsonrpc":"2.0","id":---1,"method":"shutdown"}"#);
    if resps.iter().any(|r| r.contains("\"id\":---1")) {
        latch.latch_fault();
        return Err("malformed JSON-RPC id echoed by LSP".to_owned());
    }
    passed += 1;
    latch.record_pass();

    Ok(passed)
}

/// Runs adversarial regression checks against `elynix-hs` and the 4-frontend oracle.
pub fn audit_hs_adversarial(latch: &AtomicAuditLatch) -> Result<(u32, u32, bool), String> {
    let mut passed = 0u32;

    // 1. Oversized wire JSON rejected.
    let big = "{".repeat(MAX_WIRE_BYTES + 1);
    if parse_typed_module_json(&big).is_ok() {
        latch.latch_fault();
        return Err("oversized elynix-hs wire JSON accepted".to_owned());
    }
    passed += 1;
    latch.record_pass();

    // 2. Deeply nested JSON rejected.
    let deep = format!(
        "{}{}",
        "[".repeat(MAX_JSON_DEPTH + 4),
        "]".repeat(MAX_JSON_DEPTH + 4)
    );
    if parse_typed_module_json(&deep).is_ok() {
        latch.latch_fault();
        return Err("deeply nested elynix-hs JSON accepted".to_owned());
    }
    passed += 1;
    latch.record_pass();

    // 3. Duplicate key and unknown field rejected.
    for bad_json in [
        r#"{"schema":"elynix-typed-module/v1","schema":"elynix-typed-module/v1"}"#,
        r#"{"schema":"elynix-typed-module/v1","evil":true}"#,
    ] {
        if parse_typed_module_json(bad_json).is_ok() {
            latch.latch_fault();
            return Err(format!("malformed schema accepted: {bad_json}"));
        }
        passed += 1;
        latch.record_pass();
    }

    // 4. Bridge path rejects flag injection & protected paths.
    for bad_path in [
        "--numeric-version",
        "/etc/nixos/ghc",
        "/VAR/LIB/SBCTL/x",
        "/rpool/ghc",
    ] {
        if validate_bridge_path(bad_path).is_ok() {
            latch.latch_fault();
            return Err(format!("unsafe bridge path accepted: {bad_path}"));
        }
        passed += 1;
        latch.record_pass();
    }

    // 5. Timeout clamp strictly bounds into 1..=MAX_GHC_TIMEOUT_MS.
    if clamp_timeout_ms(0) != 1 || clamp_timeout_ms(u64::MAX) != MAX_GHC_TIMEOUT_MS {
        latch.latch_fault();
        return Err("GHC timeout clamp violated".to_owned());
    }
    passed += 1;
    latch.record_pass();

    // 6. Cross-frontend differential oracle: all 4 fixtures must match byte-for-byte.
    let report = run_differential_oracle(None).map_err(|e| format!("oracle error: {e}"))?;
    let matched = report.fixtures.iter().filter(|f| f.all_matched).count() as u32;
    if matched != report.fixtures.len() as u32 || matched == 0 {
        latch.latch_fault();
        return Err("differential .drv oracle mismatch".to_owned());
    }
    let live_ghc = matches!(report.ghc_status, BridgeStatus::Available { .. });
    passed += 1;
    latch.record_pass();

    Ok((passed, matched, live_ghc))
}

/// Runs the complete independent M48.5 security and differential audit suite.
pub fn run_full_audit() -> Result<AuditSummary, String> {
    let latch = AtomicAuditLatch::new();
    let typed_ir_checks = audit_typed_ir(&latch)?;
    let rs_dsl_checks = audit_rs_dsl(&latch)?;
    let dep_checks = audit_dep_adversarial(&latch)?;
    let (hs_checks, oracle_fixtures_matched, live_ghc_available) = audit_hs_adversarial(&latch)?;
    let (_, _, faulted) = latch.snapshot();
    if faulted {
        return Err("audit latch recorded fault".to_owned());
    }
    Ok(AuditSummary {
        typed_ir_checks,
        rs_dsl_checks,
        dep_checks,
        hs_checks,
        oracle_fixtures_matched,
        live_ghc_available,
    })
}

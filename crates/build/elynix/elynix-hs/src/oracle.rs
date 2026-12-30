//! Pure-Rust cross-frontend differential `.drv` hash oracle comparing identical
//! build/policy fixtures across `elynix-lang`/`elynix-eval`, `elynix-rs-dsl`,
//! `elynix-dep`, and `elynix-hs`.

use std::collections::BTreeMap;

use elynix_compat::{Sha256, encode_hex};
use elynix_dep::{analyze_source, lower_checked_to_drvs};
use elynix_drv::{Derivation, DrvOutput, to_aterm};
use elynix_eval::eval_to_json;
use elynix_rs_dsl::{Aarch64, Drv, Elysia, Linux, MitOrApache2, X86_64, ZeroIfd};
use elynix_typed_ir::{
    LicenseTag, PolicyConstraint, TargetTriple, TypedDrv, TypedModule, lower_module,
};

use crate::bridge::{BridgeStatus, probe_ghc};
use crate::latch::AtomicOracleLatch;
use crate::schema::{
    HsBridgeError, SCHEMA_ID, emit_typed_module_json, json_escape, parse_typed_module_json,
};

/// Result of running one fixture through all four `elynix` frontends.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FixtureReport {
    /// Stable fixture identifier.
    pub id: String,
    /// Canonical `.drv` store path key.
    pub drv_name: String,
    /// Canonical target triple string.
    pub target: String,
    /// Lowercase SHA-256 hex digest of canonical `elynix_drv::to_aterm`.
    pub aterm_sha256: String,
    /// Canonical ATerm byte length.
    pub aterm_bytes: usize,
    /// Whether all four frontends produced byte-identical ATerm output.
    pub all_matched: bool,
}

/// Complete differential oracle report across Mode 1 (always-run synthetic)
/// and Mode 2 (opt-in live GHC 9.12+ probe).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OracleReport {
    /// Schema identifier of the oracle JSON file.
    pub oracle_schema: String,
    /// Mode 2 GHC toolchain probe status (`ToolchainOptional` when absent).
    pub ghc_status: BridgeStatus,
    /// Per-fixture differential reports ordered by `id`.
    pub fixtures: Vec<FixtureReport>,
}

/// Canonical fixture specification lowered identically across all four frontends.
#[derive(Clone, Debug)]
pub struct OracleFixture {
    /// Stable fixture identifier.
    pub id: &'static str,
    /// Derivation key path.
    pub name: &'static str,
    /// Builder executable path.
    pub builder: &'static str,
    /// Target platform.
    pub target: TargetTriple,
    /// Builder arguments.
    pub args: &'static [&'static str],
    /// Declared `out` output path.
    pub out_path: &'static str,
    /// Environment key/value pairs (intentionally unsorted to test canonical sorting).
    pub env: &'static [(&'static str, &'static str)],
}

/// Computes canonical ATerm text and its lowercase FIPS 180-4 SHA-256 hex digest.
#[must_use]
pub fn hash_drv_aterm(drv: &Derivation) -> (String, String) {
    let aterm = to_aterm(drv);
    let mut hasher = Sha256::new();
    hasher.update(aterm.as_bytes());
    let digest = hasher.finalize();
    (aterm, encode_hex(&digest))
}

/// Returns the default canonical fixture set for the differential `.drv` oracle.
#[must_use]
pub fn default_fixtures() -> Vec<OracleFixture> {
    vec![
        OracleFixture {
            id: "01-hello-x86_64-elysia",
            name: "/nix/store/aaaa-hello.drv",
            builder: "/nix/store/bbbb-sh",
            target: TargetTriple::X86_64Elysia,
            args: &["-c", "echo hello"],
            out_path: "/nix/store/cccc-hello",
            env: &[("Z_FLAG", "last"), ("A_FLAG", "first")],
        },
        OracleFixture {
            id: "02-init-aarch64-elysia",
            name: "/nix/store/dddd-init.drv",
            builder: "/nix/store/eeee-elysian-init",
            target: TargetTriple::Aarch64Elysia,
            args: &["--check"],
            out_path: "/nix/store/ffff-init",
            env: &[("ROLE", "pid1"), ("ARCH", "aarch64")],
        },
        OracleFixture {
            id: "03-tool-x86_64-linux",
            name: "/nix/store/1111-tool.drv",
            builder: "/nix/store/2222-busybox",
            target: TargetTriple::X86_64Linux,
            args: &["sh", "-e", "build.sh"],
            out_path: "/nix/store/3333-tool",
            env: &[("LC_ALL", "C"), ("SOURCE_DATE_EPOCH", "0")],
        },
        OracleFixture {
            id: "04-minimal-elysia",
            name: "/nix/store/4444-min.drv",
            builder: "/nix/store/5555-builder",
            target: TargetTriple::X86_64Elysia,
            args: &[],
            out_path: "/nix/store/6666-min",
            env: &[],
        },
    ]
}

fn fixture_to_typed_module(fx: &OracleFixture) -> TypedModule {
    let mut env = BTreeMap::new();
    for &(k, v) in fx.env {
        env.insert(k.to_owned(), v.to_owned());
    }
    TypedModule {
        name: fx.id.to_owned(),
        policy: PolicyConstraint::default(),
        derivations: vec![TypedDrv {
            name: fx.name.to_owned(),
            target: fx.target,
            license: LicenseTag::MitOrApache2,
            builder: fx.builder.to_owned(),
            args: fx.args.iter().map(|s| (*s).to_owned()).collect(),
            outputs: vec![DrvOutput {
                name: "out".to_owned(),
                path: fx.out_path.to_owned(),
                hash_algo: String::new(),
                hash: String::new(),
            }],
            inputs: Vec::new(),
            env,
            requested_caps: 0,
            pci_devices: Vec::new(),
        }],
    }
}

fn lower_via_nix_lang(fx: &OracleFixture) -> Result<Derivation, HsBridgeError> {
    let args_nix: Vec<String> = fx
        .args
        .iter()
        .map(|a| format!("\"{}\"", json_escape(a)))
        .collect();
    let env_nix: Vec<String> = fx
        .env
        .iter()
        .map(|(k, v)| format!("\"{}\" = \"{}\";", json_escape(k), json_escape(v)))
        .collect();
    let src = format!(
        "{{ schema = \"{SCHEMA_ID}\"; name = \"{}\"; derivations = [ {{ name = \"{}\"; builder = \"{}\"; target = \"{}\"; license = \"MIT OR Apache-2.0\"; args = [ {} ]; outputs = [ {{ name = \"out\"; path = \"{}\"; hash_algo = \"\"; hash = \"\"; }} ]; inputs = []; env = {{ {} }}; caps = 0; pci = []; }} ]; }}",
        json_escape(fx.id),
        json_escape(fx.name),
        json_escape(fx.builder),
        fx.target.as_platform_str(),
        args_nix.join(" "),
        json_escape(fx.out_path),
        env_nix.join(" "),
    );
    let json =
        eval_to_json(&src).map_err(|e| HsBridgeError::Frontend(format!("elynix-eval: {e}")))?;
    let module = parse_typed_module_json(&json)?;
    let lowered = lower_module(&module)?;
    lowered
        .get(fx.name)
        .cloned()
        .ok_or_else(|| HsBridgeError::Frontend("elynix-eval missing derivation".to_owned()))
}

fn lower_via_rs_dsl(fx: &OracleFixture) -> Result<Derivation, HsBridgeError> {
    fn build<A, O>(fx: &OracleFixture) -> Result<Derivation, HsBridgeError>
    where
        A: elynix_rs_dsl::ArchMarker,
        O: elynix_rs_dsl::OsMarker,
    {
        let mut drv =
            Drv::<A, O, MitOrApache2, ZeroIfd>::new(fx.name, fx.builder).output("out", fx.out_path);
        for &arg in fx.args {
            drv = drv.arg(arg);
        }
        for &(k, v) in fx.env {
            drv = drv.env(k, v);
        }
        drv.lower_zero_ifd()
            .map_err(|e| HsBridgeError::Frontend(format!("elynix-rs-dsl: {e}")))
    }

    match fx.target {
        TargetTriple::X86_64Elysia => build::<X86_64, Elysia>(fx),
        TargetTriple::Aarch64Elysia => build::<Aarch64, Elysia>(fx),
        TargetTriple::X86_64Linux => build::<X86_64, Linux>(fx),
        TargetTriple::Aarch64Linux => build::<Aarch64, Linux>(fx),
    }
}

fn lower_via_dep(fx: &OracleFixture) -> Result<Derivation, HsBridgeError> {
    let args_part = if fx.args.is_empty() {
        String::new()
    } else {
        let items: Vec<String> = fx
            .args
            .iter()
            .map(|a| format!("\"{}\"", json_escape(a)))
            .collect();
        format!(",\n  args = [{}]", items.join(", "))
    };
    let env_part = if fx.env.is_empty() {
        String::new()
    } else {
        let items: Vec<String> = fx
            .env
            .iter()
            .map(|(k, v)| format!("{k} = \"{}\"", json_escape(v)))
            .collect();
        format!(",\n  env = {{ {} }}", items.join(", "))
    };
    let src = format!(
        "module Oracle where\ndrv = {{\n  name = \"{}\",\n  builder = \"{}\",\n  target = \"{}\",\n  license = \"MIT OR Apache-2.0\",\n  out = \"{}\"{args_part}{env_part}\n}}\n",
        json_escape(fx.name),
        json_escape(fx.builder),
        fx.target.as_platform_str(),
        json_escape(fx.out_path),
    );
    let checked = analyze_source(&src)
        .map_err(|diags| HsBridgeError::Frontend(format!("elynix-dep: {diags:?}")))?;
    let lowered = lower_checked_to_drvs(&checked, PolicyConstraint::default())
        .map_err(|e| HsBridgeError::Frontend(format!("elynix-dep lowering: {e:?}")))?;
    lowered
        .get(fx.name)
        .cloned()
        .ok_or_else(|| HsBridgeError::Frontend("elynix-dep missing derivation".to_owned()))
}

fn lower_via_hs_wire(fx: &OracleFixture) -> Result<Derivation, HsBridgeError> {
    let module = fixture_to_typed_module(fx);
    let json = emit_typed_module_json(&module)?;
    let decoded = parse_typed_module_json(&json)?;
    let lowered = lower_module(&decoded)?;
    lowered
        .get(fx.name)
        .cloned()
        .ok_or_else(|| HsBridgeError::Frontend("elynix-hs missing derivation".to_owned()))
}

/// Executes one fixture across all four frontends and fails closed on any divergence.
pub fn run_fixture_across_frontends(fx: &OracleFixture) -> Result<FixtureReport, HsBridgeError> {
    let (a_lang, h_lang) = hash_drv_aterm(&lower_via_nix_lang(fx)?);
    let (a_dsl, h_dsl) = hash_drv_aterm(&lower_via_rs_dsl(fx)?);
    let (a_dep, h_dep) = hash_drv_aterm(&lower_via_dep(fx)?);
    let (a_hs, h_hs) = hash_drv_aterm(&lower_via_hs_wire(fx)?);

    let all_matched = a_lang == a_dsl
        && a_lang == a_dep
        && a_lang == a_hs
        && h_lang == h_dsl
        && h_lang == h_dep
        && h_lang == h_hs;
    if !all_matched {
        return Err(HsBridgeError::OracleMismatch(format!(
            "fixture `{}` diverged: lang={h_lang} dsl={h_dsl} dep={h_dep} hs={h_hs}",
            fx.id
        )));
    }
    Ok(FixtureReport {
        id: fx.id.to_owned(),
        drv_name: fx.name.to_owned(),
        target: fx.target.as_platform_str().to_owned(),
        aterm_sha256: h_lang,
        aterm_bytes: a_lang.len(),
        all_matched: true,
    })
}

/// Runs the complete differential oracle (Mode 1 synthetic + optional Mode 2 GHC probe).
pub fn run_differential_oracle(ghc_path: Option<&str>) -> Result<OracleReport, HsBridgeError> {
    let latch = AtomicOracleLatch::new(0, 0);
    let mut reports = Vec::new();
    for fx in default_fixtures() {
        match run_fixture_across_frontends(&fx) {
            Ok(rep) => {
                latch.record_verified();
                reports.push(rep);
            }
            Err(err) => {
                latch.record_mismatch();
                return Err(err);
            }
        }
    }
    let ghc_status = probe_ghc(ghc_path);
    Ok(OracleReport {
        oracle_schema: "elynix-drv-oracle/v1".to_owned(),
        ghc_status,
        fixtures: reports,
    })
}

/// Formats an [`OracleReport`] as canonical JSON matching `tests/typed-elynix-drv-oracle.json`.
#[must_use]
pub fn format_oracle_json(report: &OracleReport) -> String {
    let items: Vec<String> = report
        .fixtures
        .iter()
        .map(|f| {
            format!(
                "    {{\"all_matched\":{},\"aterm_bytes\":{},\"aterm_sha256\":\"{}\",\"drv_name\":\"{}\",\"id\":\"{}\",\"target\":\"{}\"}}",
                f.all_matched,
                f.aterm_bytes,
                json_escape(&f.aterm_sha256),
                json_escape(&f.drv_name),
                json_escape(&f.id),
                json_escape(&f.target),
            )
        })
        .collect();
    let mode2 = match &report.ghc_status {
        BridgeStatus::Available { version } => {
            format!(
                "available:{}.{}.{}",
                version.major, version.minor, version.patch
            )
        }
        BridgeStatus::ToolchainOptional { .. } => "toolchain-optional".to_owned(),
        BridgeStatus::UnsupportedVersion { version } => {
            format!(
                "unsupported:{}.{}.{}",
                version.major, version.minor, version.patch
            )
        }
    };
    format!(
        "{{\n  \"fixtures\": [\n{}\n  ],\n  \"frontends\": [\"elynix-lang\", \"elynix-rs-dsl\", \"elynix-dep\", \"elynix-hs\"],\n  \"mode2_ghc\": \"{}\",\n  \"oracle_schema\": \"{}\"\n}}\n",
        items.join(",\n"),
        json_escape(&mode2),
        json_escape(&report.oracle_schema),
    )
}

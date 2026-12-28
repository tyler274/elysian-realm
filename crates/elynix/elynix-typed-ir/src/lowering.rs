//! Pure deterministic lowering from [`TypedModule`] / [`TypedDrv`] to
//! [`elynix_drv::Derivation`] with strict fail-closed policy enforcement.

use std::collections::{BTreeMap, BTreeSet};

use elynix_drv::{Derivation, DrvOutput, EnvVar, InputDrv};

use crate::types::{
    DENIED_PCI_SAMSUNG_A80A, DENIED_PCI_SAMSUNG_A80C, InputRef, LoweringError, MAX_ENV_VARS,
    MAX_INPUT_REFS, MAX_MODULE_DRVS, MAX_OUTPUTS, MAX_PATH_BYTES, PolicyConstraint, TypedDrv,
    TypedModule,
};

/// Returns `true` when `digest` is exactly 64 lowercase ASCII hex digits.
#[must_use]
pub fn is_lower_hex_64(digest: &str) -> bool {
    let bytes = digest.as_bytes();
    if bytes.len() != 64 {
        return false;
    }
    bytes.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Returns `true` when `(vendor, device)` is unconditionally denied (`M28.6`)
/// or appears in `extra_denied`.
#[must_use]
pub fn is_pci_denied(vendor: u16, device: u16, extra_denied: &[(u16, u16)]) -> bool {
    let pair = (vendor, device);
    pair == DENIED_PCI_SAMSUNG_A80A
        || pair == DENIED_PCI_SAMSUNG_A80C
        || extra_denied.contains(&pair)
}

/// Returns `true` when `requested` holds all `required` caps and stays within `allowed`.
#[must_use]
pub const fn is_caps_allowed(requested: u64, required: u64, allowed: u64) -> bool {
    (requested & !allowed) == 0 && (required & !requested) == 0
}

/// Validates an absolute store or builder path against bounds, traversal, and denylist.
pub fn validate_store_path(
    path: &str,
    max_path_bytes: usize,
    extra_denied_segments: &[String],
) -> Result<(), LoweringError> {
    let cap = max_path_bytes.min(MAX_PATH_BYTES);
    let bytes = path.as_bytes();
    if bytes.is_empty() || bytes.len() > cap || bytes[0] != b'/' {
        return Err(LoweringError::InvalidPath(path.to_owned()));
    }
    if path.contains("//") || path.contains('\\') {
        return Err(LoweringError::InvalidPath(path.to_owned()));
    }
    if bytes.iter().any(|&b| b < 0x20 || b == 0x7f) {
        return Err(LoweringError::InvalidPath(path.to_owned()));
    }
    for seg in path.split('/') {
        if seg == "." || seg == ".." {
            return Err(LoweringError::InvalidPath(path.to_owned()));
        }
    }
    let Some(first) = path.split('/').find(|s| !s.is_empty()) else {
        return Err(LoweringError::InvalidPath(path.to_owned()));
    };
    if first.eq_ignore_ascii_case("boot")
        || first.eq_ignore_ascii_case("dev")
        || first.eq_ignore_ascii_case("etc")
        || first.eq_ignore_ascii_case("proc")
        || first.eq_ignore_ascii_case("sys")
        || first.eq_ignore_ascii_case("rpool")
        || extra_denied_segments
            .iter()
            .any(|d| first.eq_ignore_ascii_case(d))
    {
        return Err(LoweringError::DeniedPath(path.to_owned()));
    }
    if path
        .split('/')
        .nth(1)
        .is_some_and(|s| s.eq_ignore_ascii_case("var"))
        && path
            .split('/')
            .nth(2)
            .is_some_and(|s| s.eq_ignore_ascii_case("lib"))
        && path
            .split('/')
            .nth(3)
            .is_some_and(|s| s.eq_ignore_ascii_case("sbctl"))
    {
        return Err(LoweringError::DeniedPath(path.to_owned()));
    }
    Ok(())
}

/// Lowers a single [`TypedDrv`] into a canonical [`Derivation`], enforcing `policy`.
pub fn lower_drv(drv: &TypedDrv, policy: &PolicyConstraint) -> Result<Derivation, LoweringError> {
    if drv.name.is_empty() {
        return Err(LoweringError::EmptyField("name"));
    }
    validate_store_path(
        &drv.name,
        policy.max_path_bytes,
        &policy.extra_denied_segments,
    )?;
    if drv.builder.is_empty() {
        return Err(LoweringError::EmptyField("builder"));
    }
    validate_store_path(
        &drv.builder,
        policy.max_path_bytes,
        &policy.extra_denied_segments,
    )?;
    if drv.outputs.is_empty() {
        return Err(LoweringError::EmptyField("outputs"));
    }
    if drv.outputs.len() > MAX_OUTPUTS {
        return Err(LoweringError::TooManyEntries("outputs"));
    }
    if drv.args.len() > 128 {
        return Err(LoweringError::TooManyEntries("args"));
    }
    if drv.inputs.len() > MAX_INPUT_REFS {
        return Err(LoweringError::TooManyEntries("inputs"));
    }
    if drv.env.len() > MAX_ENV_VARS {
        return Err(LoweringError::TooManyEntries("env"));
    }
    if policy.require_permissive_license && !drv.license.is_permissive() {
        return Err(LoweringError::LicenseViolation(drv.name.clone()));
    }
    if !is_caps_allowed(
        drv.requested_caps,
        policy.required_caps,
        policy.allowed_caps,
    ) {
        return Err(LoweringError::CapabilityViolation);
    }
    for &(vendor, device) in &drv.pci_devices {
        if is_pci_denied(vendor, device, &policy.extra_denied_pci) {
            return Err(LoweringError::DeniedPciDevice(vendor, device));
        }
    }

    let mut out_map: BTreeMap<String, DrvOutput> = BTreeMap::new();
    for out in &drv.outputs {
        if out.name.is_empty() {
            return Err(LoweringError::EmptyField("output.name"));
        }
        if !out.path.is_empty() {
            validate_store_path(
                &out.path,
                policy.max_path_bytes,
                &policy.extra_denied_segments,
            )?;
        }
        if out_map.insert(out.name.clone(), out.clone()).is_some() {
            return Err(LoweringError::DuplicateOutput(out.name.clone()));
        }
    }

    let mut drv_inputs: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut src_inputs: BTreeSet<String> = BTreeSet::new();
    for input in &drv.inputs {
        match input {
            InputRef::IfdForbidden { expr } => {
                if !policy.allow_ifd {
                    return Err(LoweringError::IfdViolation(expr.clone()));
                }
            }
            InputRef::PureStorePath { path, sha256_hex } => {
                validate_store_path(path, policy.max_path_bytes, &policy.extra_denied_segments)?;
                if !is_lower_hex_64(sha256_hex) {
                    return Err(LoweringError::InvalidHashDigest(sha256_hex.clone()));
                }
                src_inputs.insert(path.clone());
            }
            InputRef::PureDrvOutput { drv_path, output } => {
                validate_store_path(
                    drv_path,
                    policy.max_path_bytes,
                    &policy.extra_denied_segments,
                )?;
                if output.is_empty() {
                    return Err(LoweringError::EmptyField("input.output"));
                }
                drv_inputs
                    .entry(drv_path.clone())
                    .or_default()
                    .insert(output.clone());
            }
        }
    }

    let outputs: Vec<DrvOutput> = out_map.into_values().collect();
    let input_drvs: Vec<InputDrv> = drv_inputs
        .into_iter()
        .map(|(path, outs)| InputDrv {
            path,
            outputs: outs.into_iter().collect(),
        })
        .collect();
    let input_srcs: Vec<String> = src_inputs.into_iter().collect();
    let env: Vec<EnvVar> = drv
        .env
        .iter()
        .map(|(k, v)| EnvVar {
            key: k.clone(),
            value: v.clone(),
        })
        .collect();

    Ok(Derivation {
        outputs,
        input_drvs,
        input_srcs,
        platform: drv.target.as_platform_str().to_owned(),
        builder: drv.builder.clone(),
        args: drv.args.clone(),
        env,
    })
}

fn dfs_check_cycle(
    node: &str,
    graph: &BTreeMap<String, Derivation>,
    color: &mut BTreeMap<String, u8>,
) -> Result<(), LoweringError> {
    color.insert(node.to_owned(), 1);
    if let Some(drv) = graph.get(node) {
        for dep in &drv.input_drvs {
            if !graph.contains_key(&dep.path) {
                continue;
            }
            match color.get(&dep.path).copied().unwrap_or(0) {
                1 => return Err(LoweringError::CycleDetected(dep.path.clone())),
                0 => dfs_check_cycle(&dep.path, graph, color)?,
                _ => {}
            }
        }
    }
    color.insert(node.to_owned(), 2);
    Ok(())
}

/// Lowers an entire [`TypedModule`] into canonically ordered derivations,
/// enforcing policy constraints and rejecting dependency cycles.
pub fn lower_module(module: &TypedModule) -> Result<BTreeMap<String, Derivation>, LoweringError> {
    if module.derivations.is_empty() {
        return Err(LoweringError::EmptyModule);
    }
    if module.derivations.len() > MAX_MODULE_DRVS {
        return Err(LoweringError::TooManyEntries("derivations"));
    }

    let mut lowered = BTreeMap::new();
    for drv in &module.derivations {
        let out = lower_drv(drv, &module.policy)?;
        if lowered.insert(drv.name.clone(), out).is_some() {
            return Err(LoweringError::DuplicateDerivation(drv.name.clone()));
        }
    }

    let mut color: BTreeMap<String, u8> = BTreeMap::new();
    let keys: Vec<String> = lowered.keys().cloned().collect();
    for key in &keys {
        if color.get(key).copied().unwrap_or(0) == 0 {
            dfs_check_cycle(key, &lowered, &mut color)?;
        }
    }
    Ok(lowered)
}

//! Deterministic lowering from checked [`RtModule`] to `elynix-typed-ir` and `elynix-drv`.

use std::collections::BTreeMap;

use elynix_drv::DrvOutput;
use elynix_typed_ir::{TypedDrv, TypedModule, lower_module};

use crate::RattleError;
use crate::ast::RtModule;
use crate::checker::{check_module, hit_normalize_inputs};

/// Validates `module` and lowers it into an [`elynix_typed_ir::TypedModule`]
/// with ghost fields erased and derivation input sets HIT-normalized.
pub fn lower_rt_to_typed_module(module: &RtModule) -> Result<TypedModule, RattleError> {
    check_module(module)?;
    let mut derivations = Vec::with_capacity(module.configs.len());
    for cfg in &module.configs {
        let mut env: BTreeMap<String, String> = cfg.env.clone();
        for field in &cfg.fields {
            if !field.is_ghost
                && let Some(val) = &field.value
            {
                env.entry(field.name.clone()).or_insert_with(|| val.clone());
            }
        }
        let outputs = cfg
            .outputs
            .iter()
            .map(|(name, path)| DrvOutput {
                name: name.clone(),
                path: path.clone(),
                hash_algo: String::new(),
                hash: String::new(),
            })
            .collect();
        derivations.push(TypedDrv {
            name: cfg.name.clone(),
            target: cfg.target,
            license: cfg.license,
            builder: cfg.builder.clone(),
            args: cfg.args.clone(),
            outputs,
            inputs: hit_normalize_inputs(&cfg.inputs),
            env,
            requested_caps: cfg.requested_caps,
            pci_devices: cfg.pci_devices.clone(),
        });
    }
    Ok(TypedModule {
        name: module.name.clone(),
        policy: module.policy.clone(),
        derivations,
    })
}

/// Validates, lowers to [`TypedModule`], and executes `elynix_typed_ir::lower_module`
/// to prove end-to-end deterministic derivation lowering.
pub fn lower_rt_verified(module: &RtModule) -> Result<TypedModule, RattleError> {
    let typed = lower_rt_to_typed_module(module)?;
    lower_module(&typed)?;
    Ok(typed)
}

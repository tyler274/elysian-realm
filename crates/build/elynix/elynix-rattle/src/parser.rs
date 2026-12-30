//! Bounded parser for `.rt` refinement configuration modules.

use elynix_typed_ir::{InputRef, LicenseTag, PolicyConstraint, TargetTriple};

use crate::RattleError;
use crate::ast::{
    LinearKind, LinearToken, MAX_CLAUSES, MAX_CONFIGS, MAX_FIELDS, MAX_INPUT_SET, MAX_MOUNTS,
    MAX_PORTS, MAX_SOURCE_BYTES, MAX_SOURCE_LINES, MAX_ZFS_DATASETS, MountClaim, PortClaim,
    PortProto, RtClause, RtConfig, RtField, RtModule, RtType, ZfsClaim,
};

fn parse_err(line: usize, message: &'static str) -> RattleError {
    RattleError::ParseError { line, message }
}

fn parse_target(raw: &str, line: usize) -> Result<TargetTriple, RattleError> {
    match raw {
        "x86_64-linux" => Ok(TargetTriple::X86_64Linux),
        "aarch64-linux" => Ok(TargetTriple::Aarch64Linux),
        "x86_64-elysia" => Ok(TargetTriple::X86_64Elysia),
        "aarch64-elysia" => Ok(TargetTriple::Aarch64Elysia),
        _ => Err(parse_err(line, "unknown target triple")),
    }
}

fn parse_license(raw: &str, line: usize) -> Result<LicenseTag, RattleError> {
    match raw {
        "MIT" => Ok(LicenseTag::Mit),
        "Apache-2.0" => Ok(LicenseTag::Apache2),
        "MIT OR Apache-2.0" => Ok(LicenseTag::MitOrApache2),
        "BSD-2-Clause" => Ok(LicenseTag::Bsd2),
        "BSD-3-Clause" => Ok(LicenseTag::Bsd3),
        "ISC" => Ok(LicenseTag::Isc),
        "Restricted" => Ok(LicenseTag::Restricted),
        _ => Err(parse_err(line, "unknown license tag")),
    }
}

fn parse_rt_type(raw: &str, line: usize) -> Result<RtType, RattleError> {
    match raw {
        "u16" => Ok(RtType::U16),
        "u64" => Ok(RtType::U64),
        "bool" => Ok(RtType::Bool),
        "str" => Ok(RtType::Str),
        "StorePath" => Ok(RtType::StorePath),
        "CapMask" => Ok(RtType::CapMask),
        "SecretToken" => Ok(RtType::SecretToken),
        "Ghost" => Ok(RtType::Ghost),
        _ => Err(parse_err(line, "unknown refinement type")),
    }
}

fn parse_u64_lit(raw: &str, line: usize) -> Result<u64, RattleError> {
    if let Some(hex) = raw.strip_prefix("0x") {
        u64::from_str_radix(hex, 16).map_err(|_| parse_err(line, "invalid hex u64 literal"))
    } else {
        raw.parse::<u64>()
            .map_err(|_| parse_err(line, "invalid decimal u64 literal"))
    }
}

fn parse_pci_pair(raw: &str, line: usize) -> Result<(u16, u16), RattleError> {
    let Some((v, d)) = raw.split_once(':') else {
        return Err(parse_err(line, "expected vendor:device hex pair"));
    };
    let vendor =
        u16::from_str_radix(v.trim(), 16).map_err(|_| parse_err(line, "invalid PCI vendor id"))?;
    let device =
        u16::from_str_radix(d.trim(), 16).map_err(|_| parse_err(line, "invalid PCI device id"))?;
    Ok((vendor, device))
}

fn parse_field_decl(rest: &str, is_ghost: bool, line: usize) -> Result<RtField, RattleError> {
    let Some((name, after_colon)) = rest.split_once(':') else {
        return Err(parse_err(line, "expected `name: type [= value]`"));
    };
    let name = name.trim();
    if name.is_empty() {
        return Err(parse_err(line, "empty field name"));
    }
    let (ty_raw, value) = match after_colon.split_once('=') {
        Some((t, v)) => (t.trim(), Some(v.trim().to_string())),
        None => (after_colon.trim(), None),
    };
    let ty = if is_ghost && ty_raw == "Ghost" {
        RtType::Ghost
    } else {
        parse_rt_type(ty_raw, line)?
    };
    Ok(RtField {
        name: name.to_string(),
        ty,
        is_ghost,
        value,
    })
}

fn parse_config_line(cfg: &mut RtConfig, trimmed: &str, line: usize) -> Result<(), RattleError> {
    if let Some(rest) = trimmed.strip_prefix("target = ") {
        cfg.target = parse_target(rest.trim(), line)?;
    } else if let Some(rest) = trimmed.strip_prefix("license = ") {
        cfg.license = parse_license(rest.trim(), line)?;
    } else if let Some(rest) = trimmed.strip_prefix("builder = ") {
        cfg.builder = rest.trim().to_string();
    } else if let Some(rest) = trimmed.strip_prefix("arg ") {
        if cfg.args.len() >= 128 {
            return Err(RattleError::LimitExceeded("too many config args"));
        }
        cfg.args.push(rest.trim().to_string());
    } else if let Some(rest) = trimmed.strip_prefix("output ") {
        let Some((k, v)) = rest.split_once('=') else {
            return Err(parse_err(line, "expected `output name = path`"));
        };
        if cfg.outputs.len() >= elynix_typed_ir::MAX_OUTPUTS {
            return Err(RattleError::LimitExceeded("too many outputs"));
        }
        cfg.outputs
            .push((k.trim().to_string(), v.trim().to_string()));
    } else if let Some(rest) = trimmed.strip_prefix("env ") {
        let Some((k, v)) = rest.split_once('=') else {
            return Err(parse_err(line, "expected `env KEY = VAL`"));
        };
        let key = k.trim();
        if key.is_empty() {
            return Err(parse_err(line, "empty env key"));
        }
        if !cfg.env.contains_key(key) && cfg.env.len() >= elynix_typed_ir::MAX_ENV_VARS {
            return Err(RattleError::LimitExceeded("too many env vars"));
        }
        cfg.env.insert(key.to_string(), v.trim().to_string());
    } else if let Some(rest) = trimmed.strip_prefix("input_store ") {
        if cfg.inputs.len() >= MAX_INPUT_SET {
            return Err(RattleError::LimitExceeded("too many inputs"));
        }
        let mut parts = rest.split_whitespace();
        let (Some(path), Some(sha), None) = (parts.next(), parts.next(), parts.next()) else {
            return Err(parse_err(line, "expected `input_store <path> <sha256>`"));
        };
        cfg.inputs.push(InputRef::PureStorePath {
            path: path.to_string(),
            sha256_hex: sha.to_string(),
        });
    } else if let Some(rest) = trimmed.strip_prefix("input_drv ") {
        if cfg.inputs.len() >= MAX_INPUT_SET {
            return Err(RattleError::LimitExceeded("too many inputs"));
        }
        let mut parts = rest.split_whitespace();
        let (Some(drv_path), Some(output), None) = (parts.next(), parts.next(), parts.next())
        else {
            return Err(parse_err(line, "expected `input_drv <drv_path> <output>`"));
        };
        cfg.inputs.push(InputRef::PureDrvOutput {
            drv_path: drv_path.to_string(),
            output: output.to_string(),
        });
    } else if let Some(rest) = trimmed.strip_prefix("input_ifd ") {
        if cfg.inputs.len() >= MAX_INPUT_SET {
            return Err(RattleError::LimitExceeded("too many inputs"));
        }
        cfg.inputs.push(InputRef::IfdForbidden {
            expr: rest.trim().to_string(),
        });
    } else if let Some(rest) = trimmed.strip_prefix("caps = ") {
        cfg.requested_caps = parse_u64_lit(rest.trim(), line)?;
    } else if let Some(rest) = trimmed.strip_prefix("pci = ") {
        cfg.pci_devices.push(parse_pci_pair(rest.trim(), line)?);
    } else if let Some(rest) = trimmed.strip_prefix("ghost ") {
        if cfg.fields.len() >= MAX_FIELDS {
            return Err(RattleError::LimitExceeded("too many fields"));
        }
        cfg.fields.push(parse_field_decl(rest, true, line)?);
    } else if let Some(rest) = trimmed.strip_prefix("field ") {
        if cfg.fields.len() >= MAX_FIELDS {
            return Err(RattleError::LimitExceeded("too many fields"));
        }
        cfg.fields.push(parse_field_decl(rest, false, line)?);
    } else if let Some(rest) = trimmed.strip_prefix("requires ") {
        if cfg.clauses.len() >= MAX_CLAUSES {
            return Err(RattleError::LimitExceeded("too many clauses"));
        }
        cfg.clauses.push(RtClause {
            expr: rest.trim().to_string(),
            is_requires: true,
        });
    } else if let Some(rest) = trimmed.strip_prefix("ensures ") {
        if cfg.clauses.len() >= MAX_CLAUSES {
            return Err(RattleError::LimitExceeded("too many clauses"));
        }
        cfg.clauses.push(RtClause {
            expr: rest.trim().to_string(),
            is_requires: false,
        });
    } else if let Some(rest) = trimmed.strip_prefix("linear ") {
        let mut parts = rest.split_whitespace();
        let (Some(kind_raw), Some(tok), None) = (parts.next(), parts.next(), parts.next()) else {
            return Err(parse_err(line, "expected `linear cap|secret <name>`"));
        };
        let kind = match kind_raw {
            "cap" => LinearKind::Capability,
            "secret" => LinearKind::Secret,
            _ => return Err(parse_err(line, "unknown linear token kind")),
        };
        cfg.linear_tokens.push(LinearToken {
            name: tok.to_string(),
            kind,
            consume_count: 0,
        });
    } else if let Some(rest) = trimmed.strip_prefix("consume ") {
        let tok = rest.trim();
        if tok.is_empty() {
            return Err(parse_err(line, "empty consume token name"));
        }
        cfg.consumptions.push(tok.to_string());
    } else if let Some(rest) = trimmed.strip_prefix("port ") {
        if cfg.ports.len() >= MAX_PORTS {
            return Err(RattleError::LimitExceeded("too many port claims"));
        }
        let mut parts = rest.split_whitespace();
        let (Some(proto_raw), Some(port_raw), None) = (parts.next(), parts.next(), parts.next())
        else {
            return Err(parse_err(line, "expected `port tcp|udp <number>`"));
        };
        let proto = match proto_raw {
            "tcp" => PortProto::Tcp,
            "udp" => PortProto::Udp,
            _ => return Err(parse_err(line, "unknown port protocol")),
        };
        let port = port_raw
            .parse::<u16>()
            .map_err(|_| parse_err(line, "invalid port number"))?;
        cfg.ports.push(PortClaim { proto, port });
    } else if let Some(rest) = trimmed.strip_prefix("mount ") {
        if cfg.mounts.len() >= MAX_MOUNTS {
            return Err(RattleError::LimitExceeded("too many mount claims"));
        }
        cfg.mounts.push(MountClaim {
            path: rest.trim().to_string(),
        });
    } else if let Some(rest) = trimmed.strip_prefix("zfs ") {
        if cfg.zfs_datasets.len() >= MAX_ZFS_DATASETS {
            return Err(RattleError::LimitExceeded("too many zfs claims"));
        }
        cfg.zfs_datasets.push(ZfsClaim {
            dataset: rest.trim().to_string(),
        });
    } else {
        return Err(parse_err(line, "unknown directive inside config block"));
    }
    Ok(())
}

/// Parses a bounded `.rt` refinement module from UTF-8 source text.
pub fn parse_rt_module(module_name: &str, src: &str) -> Result<RtModule, RattleError> {
    if module_name.is_empty() {
        return Err(parse_err(1, "empty module name"));
    }
    if src.len() > MAX_SOURCE_BYTES {
        return Err(RattleError::LimitExceeded(
            "source exceeds MAX_SOURCE_BYTES",
        ));
    }
    if src
        .bytes()
        .any(|b| b == 0 || (b < 0x20 && b != b'\n' && b != b'\r' && b != b'\t') || b == 0x7f)
    {
        return Err(parse_err(1, "source contains forbidden control byte"));
    }

    let mut configs: Vec<RtConfig> = Vec::new();
    let mut current: Option<RtConfig> = None;
    let mut pending_total = false;
    let mut pending_never_panics = false;
    let mut line_count = 0usize;

    for raw in src.lines() {
        line_count += 1;
        if line_count > MAX_SOURCE_LINES {
            return Err(RattleError::LimitExceeded(
                "source exceeds MAX_SOURCE_LINES",
            ));
        }
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with("//") {
            continue;
        }
        if let Some(cfg) = current.as_mut() {
            if trimmed == "}" {
                configs.push(current.take().expect("current is Some"));
            } else {
                parse_config_line(cfg, trimmed, line_count)?;
            }
            continue;
        }
        if trimmed == "#[total]" {
            if pending_total {
                return Err(parse_err(line_count, "duplicate #[total] attribute"));
            }
            pending_total = true;
        } else if trimmed == "#[never_panics]" {
            if pending_never_panics {
                return Err(parse_err(line_count, "duplicate #[never_panics] attribute"));
            }
            pending_never_panics = true;
        } else if let Some(rest) = trimmed.strip_prefix("config ") {
            let Some(name) = rest.strip_suffix('{').map(str::trim) else {
                return Err(parse_err(line_count, "expected `config <name> {`"));
            };
            if name.is_empty() {
                return Err(parse_err(line_count, "empty config name"));
            }
            if configs.len() >= MAX_CONFIGS {
                return Err(RattleError::LimitExceeded("too many configs in module"));
            }
            let mut cfg = RtConfig::new(name.to_string());
            cfg.total = pending_total;
            cfg.never_panics = pending_never_panics;
            pending_total = false;
            pending_never_panics = false;
            current = Some(cfg);
        } else {
            return Err(parse_err(line_count, "unexpected top-level statement"));
        }
    }

    if current.is_some() {
        return Err(parse_err(line_count, "unclosed config block"));
    }
    if pending_total || pending_never_panics {
        return Err(parse_err(line_count, "dangling attribute without config"));
    }

    Ok(RtModule {
        name: module_name.to_string(),
        policy: PolicyConstraint::default(),
        configs,
    })
}

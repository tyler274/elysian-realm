//! Multi-kernel CLI prober and honest availability reporter.
//!
//! Never executes `.olean` or `lakefile.lean` artifacts during referee
//! judgment; only probes external independent kernel binaries and reports
//! exact `available` / `unavailable` status without fabricating results.

use std::env;
use std::fs;
use std::process::{Command, Stdio};

use crate::json::json_escape;

/// Known external Lean proof exporters and independent kernel checkers.
pub const KNOWN_KERNELS: [&str; 7] = [
    "lean",
    "leanchecker",
    "leanexport",
    "lean4export",
    "nanoda_bin",
    "con-leche",
    "con-ron",
];

/// Probe result for a single external kernel tool.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KernelProbe {
    /// Executable name queried.
    pub name: String,
    /// `true` if the binary was executed successfully on `PATH`.
    pub available: bool,
    /// First line of `--version` output when available.
    pub version: Option<String>,
    /// Honest explanation when unavailable.
    pub note: String,
}

/// Probes all [`KNOWN_KERNELS`] binaries on `PATH`.
pub fn probe_external_kernels() -> Vec<KernelProbe> {
    KNOWN_KERNELS
        .iter()
        .map(|&tool| probe_single_kernel(tool))
        .collect()
}

/// Finds an executable file named `tool` in `PATH`.
fn find_in_path(tool: &str) -> Option<std::path::PathBuf> {
    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        let candidate = dir.join(tool);
        if fs::metadata(&candidate).is_ok_and(|m| m.is_file()) {
            return Some(candidate);
        }
    }
    None
}

/// Probes one external kernel binary without shell invocation.
///
/// Only runs `--version` with `stdin(null)` for tools known to exit cleanly
/// on that flag; bundled `leanchecker` and `leanexport` are detected directly
/// on `PATH` because `leanexport` does not implement `--version`.
pub fn probe_single_kernel(tool: &str) -> KernelProbe {
    let Some(path) = find_in_path(tool) else {
        return KernelProbe {
            name: tool.to_string(),
            available: false,
            version: None,
            note: "unavailable".to_string(),
        };
    };

    if matches!(tool, "leanchecker" | "leanexport") {
        return KernelProbe {
            name: tool.to_string(),
            available: true,
            version: None,
            note: "available (no --version flag)".to_string(),
        };
    }

    match Command::new(path)
        .arg("--version")
        .stdin(Stdio::null())
        .output()
    {
        Ok(out) => {
            let text = if !out.stdout.is_empty() {
                String::from_utf8_lossy(&out.stdout)
            } else {
                String::from_utf8_lossy(&out.stderr)
            };
            let first_line = text.lines().next().unwrap_or("").trim().to_string();
            let note = if out.status.success() {
                "available".to_string()
            } else {
                format!("present (exit {})", out.status.code().unwrap_or(-1))
            };
            KernelProbe {
                name: tool.to_string(),
                available: true,
                version: if first_line.is_empty() {
                    None
                } else {
                    Some(first_line)
                },
                note,
            }
        }
        Err(_) => KernelProbe {
            name: tool.to_string(),
            available: false,
            version: None,
            note: "unavailable".to_string(),
        },
    }
}

/// Serializes kernel probe results as deterministic JSON.
pub fn probes_to_json(probes: &[KernelProbe]) -> String {
    let mut out = String::new();
    out.push('[');
    for (i, p) in probes.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("{\"name\":");
        out.push_str(&json_escape(&p.name));
        out.push_str(",\"available\":");
        out.push_str(if p.available { "true" } else { "false" });
        out.push_str(",\"version\":");
        match &p.version {
            Some(v) => out.push_str(&json_escape(v)),
            None => out.push_str("null"),
        }
        out.push_str(",\"note\":");
        out.push_str(&json_escape(&p.note));
        out.push('}');
    }
    out.push(']');
    out
}

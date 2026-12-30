// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Differential probe runner comparing host `git` against `elygit-core`,
//! `elygit-merge`, and `elygit-transport` (and optionally an `elygit` binary)
//! and emitting strict TAP 14 streams.

use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use crate::HarnessError;
use crate::tap::{TapDirective, TapTestResult, format_tap14, parse_tap};

/// Outcome of a single differential probe.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbeOutcome {
    /// Short probe name.
    pub name: String,
    /// `true` if the probe passed.
    pub ok: bool,
    /// Optional reason when skipped or failed.
    pub detail: String,
}

/// Output captured from running a Git-compatible CLI binary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommandResult {
    /// Exit status code (`None` if terminated by signal).
    pub code: Option<i32>,
    /// Captured UTF-8 stdout (lossy).
    pub stdout: String,
    /// Captured UTF-8 stderr (lossy).
    pub stderr: String,
}

/// Execute a command in `cwd` with optional stdin bytes.
pub fn run_command(
    bin: &str,
    cwd: Option<&Path>,
    args: &[&str],
    stdin_bytes: Option<&[u8]>,
) -> Result<CommandResult, HarnessError> {
    let mut cmd = Command::new(bin);
    cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    if stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| HarnessError::CommandFailed(format!("spawn {bin}: {e}")))?;
    if let Some(data) = stdin_bytes {
        let mut pipe = child
            .stdin
            .take()
            .ok_or_else(|| HarnessError::CommandFailed(format!("missing stdin for {bin}")))?;
        pipe.write_all(data)
            .map_err(|e| HarnessError::CommandFailed(format!("write stdin to {bin}: {e}")))?;
    }
    let Output {
        status,
        stdout,
        stderr,
    } = child
        .wait_with_output()
        .map_err(|e| HarnessError::CommandFailed(format!("wait {bin}: {e}")))?;
    Ok(CommandResult {
        code: status.code(),
        stdout: String::from_utf8_lossy(&stdout).into_owned(),
        stderr: String::from_utf8_lossy(&stderr).into_owned(),
    })
}

/// Compare two CLI binaries (`git` vs `elygit`) on identical arguments and stdin.
pub fn run_binary_diff_case(
    name: &str,
    git_bin: &str,
    elygit_bin: &str,
    cwd: Option<&Path>,
    args: &[&str],
    stdin_bytes: Option<&[u8]>,
) -> Result<ProbeOutcome, HarnessError> {
    let ref_out = run_command(git_bin, cwd, args, stdin_bytes)?;
    let dut_out = run_command(elygit_bin, cwd, args, stdin_bytes)?;
    let ok = ref_out.code == dut_out.code && ref_out.stdout == dut_out.stdout;
    let detail = if ok {
        String::new()
    } else {
        format!(
            "code {:?} vs {:?}, stdout len {} vs {}",
            ref_out.code,
            dut_out.code,
            ref_out.stdout.len(),
            dut_out.stdout.len()
        )
    };
    Ok(ProbeOutcome {
        name: name.to_string(),
        ok,
        detail,
    })
}

/// Emit a strict TAP 14 document from a slice of [`ProbeOutcome`] entries.
#[must_use]
pub fn emit_tap14(outcomes: &[ProbeOutcome], diagnostics: &[String]) -> String {
    let results: Vec<TapTestResult> = outcomes
        .iter()
        .enumerate()
        .map(|(idx, o)| {
            let description = if o.detail.is_empty() {
                o.name.clone()
            } else {
                format!("{} ({})", o.name, o.detail)
            };
            TapTestResult {
                ok: o.ok,
                number: Some((idx + 1) as u64),
                description,
                directive: TapDirective::None,
            }
        })
        .collect();
    format_tap14(&results, diagnostics)
}

/// Run the core in-process differential probes against `git_bin` and return
/// the emitted TAP 14 document alongside the parsed [`crate::tap::TapStream`].
pub fn run_differential_suite(
    git_bin: &str,
) -> Result<(String, crate::tap::TapStream), HarnessError> {
    let version = run_command(git_bin, None, &["--version"], None)?;
    let ver_line = version.stdout.trim().to_string();
    let diagnostics = vec![format!("differential harness against {ver_line}")];

    let outcomes = vec![
        probe_oid_and_header(git_bin)?,
        probe_ref_and_fsck(git_bin)?,
        probe_pktline_and_security_policies(),
        probe_unified_diff(git_bin)?,
    ];

    let tap_text = emit_tap14(&outcomes, &diagnostics);
    let parsed = parse_tap(&tap_text)?;
    Ok((tap_text, parsed))
}

fn probe_oid_and_header(git_bin: &str) -> Result<ProbeOutcome, HarnessError> {
    let payload = b"hello elygit tap harness\n";
    let res = run_command(
        git_bin,
        None,
        &["hash-object", "-t", "blob", "--stdin"],
        Some(payload),
    )?;
    if res.code != Some(0) {
        return Ok(ProbeOutcome {
            name: "oid_and_header_parity".to_string(),
            ok: false,
            detail: format!("git hash-object exit {:?}", res.code),
        });
    }
    let hex = res.stdout.trim();
    let oid_ok = elygit_core::object::ObjectId::from_hex(hex.as_bytes()).is_ok();
    let header_bytes = format!("blob {}\0", payload.len());
    let mut framed = Vec::with_capacity(header_bytes.len() + payload.len());
    framed.extend_from_slice(header_bytes.as_bytes());
    framed.extend_from_slice(payload);
    let parsed_ok = matches!(
        elygit_core::object::parse_object_frame(&framed),
        Ok((elygit_core::object::ObjectHeader { kind: elygit_core::object::ObjectKind::Blob, size, .. }, body))
            if size == payload.len() as u64 && body == payload
    );
    Ok(ProbeOutcome {
        name: "oid_and_header_parity".to_string(),
        ok: oid_ok && parsed_ok,
        detail: if oid_ok && parsed_ok {
            String::new()
        } else {
            format!("oid_ok={oid_ok} parsed_ok={parsed_ok}")
        },
    })
}

fn probe_ref_and_fsck(git_bin: &str) -> Result<ProbeOutcome, HarnessError> {
    let valid_git = run_command(
        git_bin,
        None,
        &["check-ref-format", "refs/heads/main"],
        None,
    )?
    .code
        == Some(0);
    let invalid_git = run_command(
        git_bin,
        None,
        &["check-ref-format", "refs/heads/../escape"],
        None,
    )?
    .code
        != Some(0);
    let valid_core = elygit_core::refs::validate_refname("refs/heads/main").is_ok();
    let invalid_core = elygit_core::refs::validate_refname("refs/heads/../escape").is_err();
    let fsck_ok = elygit_core::fsck::validate_tree_entry_name(b".git").is_err()
        && elygit_core::fsck::validate_tree_entry_name(b"src").is_ok();
    let ok = valid_git && invalid_git && valid_core && invalid_core && fsck_ok;
    Ok(ProbeOutcome {
        name: "ref_and_fsck_parity".to_string(),
        ok,
        detail: if ok {
            String::new()
        } else {
            format!(
                "valid_git={valid_git} invalid_git={invalid_git} valid_core={valid_core} invalid_core={invalid_core} fsck_ok={fsck_ok}"
            )
        },
    })
}

fn probe_pktline_and_security_policies() -> ProbeOutcome {
    let frame = elygit_transport::pktline::PktFrame::Data(b"version 2\n".to_vec());
    let pkt = elygit_transport::pktline::encode_pkt_stream(&[
        frame.clone(),
        elygit_transport::pktline::PktFrame::Flush,
    ]);
    let roundtrip = match pkt {
        Ok(ref bytes) => matches!(
            elygit_transport::pktline::decode_pkt_stream(bytes),
            Ok(ref frames) if frames.len() == 2 && frames[0] == frame && frames[1] == elygit_transport::pktline::PktFrame::Flush
        ),
        Err(_) => false,
    };
    let tls_policy = elygit_transport::url::TlsPolicy::default();
    let tls_reject_12 =
        elygit_transport::url::verify_tls_handshake(&tls_policy, 3, 3, true, &[0u8; 32]).is_err();
    let url_reject_file = elygit_transport::url::parse_remote_url("file:///etc/passwd").is_err();
    let ok = roundtrip && tls_reject_12 && url_reject_file;
    ProbeOutcome {
        name: "pktline_and_security_policies".to_string(),
        ok,
        detail: if ok {
            String::new()
        } else {
            format!(
                "roundtrip={roundtrip} tls_reject_12={tls_reject_12} url_reject_file={url_reject_file}"
            )
        },
    }
}

fn probe_unified_diff(git_bin: &str) -> Result<ProbeOutcome, HarnessError> {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!("elygit-tap-{}-{stamp}", std::process::id()));
    std::fs::create_dir_all(&dir)
        .map_err(|e| HarnessError::IoError(format!("create {}: {e}", dir.display())))?;
    let a = dir.join("a.txt");
    let b = dir.join("b.txt");
    let write_res = std::fs::write(&a, "line1\nline2\nline3\n")
        .and_then(|()| std::fs::write(&b, "line1\nline2-mod\nline3\n"));
    if let Err(e) = write_res {
        let _ = std::fs::remove_dir_all(&dir);
        return Err(HarnessError::IoError(format!("write temp files: {e}")));
    }
    let a_str = a.to_string_lossy().into_owned();
    let b_str = b.to_string_lossy().into_owned();
    let diff = run_command(
        git_bin,
        None,
        &["diff", "--no-index", "-u", &a_str, &b_str],
        None,
    );
    let _ = std::fs::remove_dir_all(&dir);
    let diff = diff?;
    // `git diff --no-index` exits 1 when files differ.
    let status_ok = diff.code == Some(1);
    let parse_ok = elygit_merge::patch::parse_unified_patch(&diff.stdout).is_ok();
    let ok = status_ok && parse_ok;
    Ok(ProbeOutcome {
        name: "unified_diff_patch_parity".to_string(),
        ok,
        detail: if ok {
            String::new()
        } else {
            format!("status_ok={status_ok} parse_ok={parse_ok}")
        },
    })
}

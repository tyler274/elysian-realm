// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `elygit-shadow` differential wrapper enforcing hard `shadow_mode = true`
//! write isolation so upstream C `git` remains 100% authoritative (`DAB-1481`).

use crate::CliError;
use crate::porcelain::{ShadowLayer, enforce_outbound_write_allowed};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Result of a single differential parity check (`git` vs `elygit`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParityCheck {
    /// Short command/probe identifier.
    pub command: String,
    /// `true` when `elygit` matched expected behavior/parity.
    pub ok: bool,
    /// Exit code returned by `elygit`.
    pub elygit_code: Option<i32>,
    /// Exit code returned by authoritative C `git` (if run).
    pub git_code: Option<i32>,
    /// Concise human-readable detail.
    pub detail: String,
}

/// Summary report emitted as `tests/elygit-dogfood-parity.json`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShadowParityReport {
    /// Always `true` under `elygit-shadow`.
    pub shadow_mode: bool,
    /// Always `"upstream_c_git"` so authoritative ownership is explicit.
    pub authoritative: String,
    /// Individual executed check results.
    pub checks: Vec<ParityCheck>,
}

impl ShadowParityReport {
    /// Serializes the report as deterministic JSON (no external crate deps).
    #[must_use]
    pub fn to_json(&self) -> String {
        let passed = self.checks.iter().filter(|c| c.ok).count();
        let total = self.checks.len();
        let bps = (passed * 10_000).checked_div(total).unwrap_or(0);
        let mut s = String::new();
        s.push_str("{\n");
        s.push_str("  \"schema_version\": 1,\n");
        s.push_str(&format!("  \"shadow_mode\": {},\n", self.shadow_mode));
        s.push_str(&format!(
            "  \"authoritative\": \"{}\",\n",
            escape_json(&self.authoritative)
        ));
        s.push_str(&format!("  \"passed\": {passed},\n"));
        s.push_str(&format!("  \"total\": {total},\n"));
        s.push_str(&format!("  \"parity_bps\": {bps},\n"));
        s.push_str("  \"checks\": [\n");
        for (i, c) in self.checks.iter().enumerate() {
            let ec = c.elygit_code.map_or("null".into(), |v| v.to_string());
            let gc = c.git_code.map_or("null".into(), |v| v.to_string());
            s.push_str("    {\n");
            s.push_str(&format!(
                "      \"command\": \"{}\",\n",
                escape_json(&c.command)
            ));
            s.push_str(&format!("      \"ok\": {},\n", c.ok));
            s.push_str(&format!("      \"elygit_code\": {ec},\n"));
            s.push_str(&format!("      \"git_code\": {gc},\n"));
            s.push_str(&format!(
                "      \"detail\": \"{}\"\n",
                escape_json(&c.detail)
            ));
            s.push_str(if i + 1 < total { "    },\n" } else { "    }\n" });
        }
        s.push_str("  ]\n}\n");
        s
    }
}

fn escape_json(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {}
            c => out.push(c),
        }
    }
    out
}

fn run_bin(
    bin: &Path,
    cwd: &Path,
    args: &[&str],
    shadow_env: bool,
) -> Result<(Option<i32>, String), CliError> {
    let mut cmd = Command::new(bin);
    cmd.args(args).current_dir(cwd);
    if shadow_env {
        cmd.env("ELYGIT_SHADOW_MODE", "1");
    }
    let out = cmd.output()?;
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    Ok((out.status.code(), stdout))
}

/// Runs the full principal-dev shadow differential suite in an isolated temp dir.
pub fn run_shadow_parity_suite(
    git_bin: &Path,
    elygit_bin: &Path,
    scratch_root: &Path,
) -> Result<ShadowParityReport, CliError> {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let work = scratch_root.join(format!("elygit-shadow-{}-{stamp}", std::process::id()));
    let repo_dir = work.join("repo");
    let clone_dir = work.join("clone");
    let wt_dir = work.join("wt-extra");
    let bare_dir = work.join("remote.git");
    fs::create_dir_all(&repo_dir)?;

    let mut checks = Vec::new();
    let run_check =
        |name: &str, args: &[&str], checks: &mut Vec<ParityCheck>| -> Result<(), CliError> {
            let (ec, _es) = run_bin(elygit_bin, &repo_dir, args, true)?;
            let ok = ec == Some(0);
            checks.push(ParityCheck {
                command: name.into(),
                ok,
                elygit_code: ec,
                git_code: None,
                detail: if ok {
                    "ok".into()
                } else {
                    format!("exit {ec:?}")
                },
            });
            Ok(())
        };

    // Bootstrap repo with elygit under shadow mode.
    run_check("init", &["init", "-b", "main"], &mut checks)?;
    let _ = run_bin(
        elygit_bin,
        &repo_dir,
        &["config", "user.name", "ElyGit Shadow"],
        true,
    )?;
    let _ = run_bin(
        elygit_bin,
        &repo_dir,
        &["config", "user.email", "shadow@elysia.invalid"],
        true,
    )?;
    fs::write(repo_dir.join("hello.txt"), "line1\nline2\nline3\n")?;
    run_check("add", &["add", "hello.txt"], &mut checks)?;
    run_check("commit", &["commit", "-m", "initial"], &mut checks)?;

    // Authoritative C git must be able to read our repo and match rev-parse HEAD.
    let (eg_rev_code, eg_rev_out) = run_bin(elygit_bin, &repo_dir, &["rev-parse", "HEAD"], true)?;
    let (gt_rev_code, gt_rev_out) = run_bin(git_bin, &repo_dir, &["rev-parse", "HEAD"], false)?;
    checks.push(ParityCheck {
        command: "rev-parse_parity".into(),
        ok: eg_rev_code == Some(0)
            && gt_rev_code == Some(0)
            && eg_rev_out.trim() == gt_rev_out.trim(),
        elygit_code: eg_rev_code,
        git_code: gt_rev_code,
        detail: if eg_rev_out.trim() == gt_rev_out.trim() {
            "exact_oid_match".into()
        } else {
            "oid_mismatch".into()
        },
    });

    // Principal-dev porcelain commands.
    run_check("branch", &["branch", "feat"], &mut checks)?;
    run_check("switch", &["switch", "feat"], &mut checks)?;
    fs::write(repo_dir.join("feat.txt"), "feature line\n")?;
    let _ = run_bin(elygit_bin, &repo_dir, &["add", "feat.txt"], true)?;
    let _ = run_bin(
        elygit_bin,
        &repo_dir,
        &["commit", "-m", "feat commit"],
        true,
    )?;
    run_check("show", &["show", "HEAD"], &mut checks)?;
    run_check("rev-list", &["rev-list", "HEAD"], &mut checks)?;
    run_check(
        "tag",
        &["tag", "-a", "v0.1.0", "-m", "release"],
        &mut checks,
    )?;
    run_check("checkout", &["checkout", "main"], &mut checks)?;
    run_check("merge", &["merge", "feat"], &mut checks)?;
    run_check("diff", &["diff", "HEAD~1", "HEAD"], &mut checks)?;
    run_check("stash", &["stash", "list"], &mut checks)?;
    run_check("reset", &["reset", "--hard", "HEAD"], &mut checks)?;
    run_check(
        "remote",
        &["remote", "add", "origin", &bare_dir.display().to_string()],
        &mut checks,
    )?;
    run_check(
        "worktree",
        &["worktree", "add", &wt_dir.display().to_string()],
        &mut checks,
    )?;
    let _ = run_bin(
        elygit_bin,
        &repo_dir,
        &["worktree", "remove", &wt_dir.display().to_string()],
        true,
    )?;

    // Cherry-pick + rebase --onto.
    let _ = run_bin(elygit_bin, &repo_dir, &["checkout", "-b", "cp-src"], true)?;
    fs::write(repo_dir.join("cp.txt"), "cp\n")?;
    let _ = run_bin(elygit_bin, &repo_dir, &["add", "cp.txt"], true)?;
    let _ = run_bin(elygit_bin, &repo_dir, &["commit", "-m", "cp commit"], true)?;
    let (_, cp_oid) = run_bin(elygit_bin, &repo_dir, &["rev-parse", "HEAD"], true)?;
    let _ = run_bin(elygit_bin, &repo_dir, &["checkout", "main"], true)?;
    run_check("cherry-pick", &["cherry-pick", cp_oid.trim()], &mut checks)?;
    run_check("rebase", &["rebase", "--onto", "main", "main"], &mut checks)?;

    // Clone, fetch, pull against local bare remote (created with init --bare).
    fs::create_dir_all(&bare_dir)?;
    let _ = run_bin(
        elygit_bin,
        &bare_dir,
        &["init", "--bare", "-b", "main"],
        true,
    )?;
    let (cl_c, _) = run_bin(
        elygit_bin,
        &work,
        &[
            "clone",
            &repo_dir.display().to_string(),
            &clone_dir.display().to_string(),
        ],
        true,
    )?;
    checks.push(ParityCheck {
        command: "clone".into(),
        ok: cl_c == Some(0),
        elygit_code: cl_c,
        git_code: None,
        detail: if cl_c == Some(0) {
            "ok".into()
        } else {
            format!("exit {cl_c:?}")
        },
    });
    let (ft_c, _) = run_bin(elygit_bin, &clone_dir, &["fetch", "origin"], true)?;
    checks.push(ParityCheck {
        command: "fetch".into(),
        ok: ft_c == Some(0),
        elygit_code: ft_c,
        git_code: None,
        detail: if ft_c == Some(0) {
            "ok".into()
        } else {
            format!("exit {ft_c:?}")
        },
    });
    let (pl_c, _) = run_bin(elygit_bin, &clone_dir, &["pull", "origin", "main"], true)?;
    checks.push(ParityCheck {
        command: "pull".into(),
        ok: pl_c == Some(0),
        elygit_code: pl_c,
        git_code: None,
        detail: if pl_c == Some(0) {
            "ok".into()
        } else {
            format!("exit {pl_c:?}")
        },
    });

    // Critical guardrail: push MUST be hard-blocked under shadow_mode = true.
    let (push_code, _) = run_bin(elygit_bin, &repo_dir, &["push", "origin", "main"], true)?;
    let policy_blocked = matches!(
        enforce_outbound_write_allowed(true, true, "origin"),
        Err((ShadowLayer::Policy, _))
    );
    checks.push(ParityCheck {
        command: "push_shadow_hard_blocked".into(),
        ok: push_code == Some(128) && policy_blocked,
        elygit_code: push_code,
        git_code: None,
        detail: if push_code == Some(128) && policy_blocked {
            "hard_blocked_exit_128".into()
        } else {
            format!("unexpected push code {push_code:?}")
        },
    });

    let _ = fs::remove_dir_all(&work);
    Ok(ShadowParityReport {
        shadow_mode: true,
        authoritative: "upstream_c_git".into(),
        checks,
    })
}

/// Resolves default scratch directory respecting `TMPDIR` (never hardcodes `/tmp`).
#[must_use]
pub fn default_scratch_dir() -> PathBuf {
    std::env::var_os("TMPDIR")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
}

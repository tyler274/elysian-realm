//! Smart HTTP (`axum`) Git transport with staged atomic pre-receive
//! verification (`DAB-1014`, `DAB-1012`).

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use ssh_key::PublicKey;

use crate::policy::{
    MAX_PACK_EXPANSION_RATIO, MAX_PACK_OBJECTS, MAX_PUSH_UPDATES, MAX_RECEIVE_PACK_BYTES,
    PushUpdateFence, find_pack_offset_in_receive_pack, is_valid_repo_slug,
    validate_packfile_limits,
};
use crate::pre_receive::{is_zero_oid, verify_push_range_in_repo};
use crate::snapshot::{SnapshotMode, SnapshotOutcome, trigger_post_push_snapshot};

/// Supported Git Smart HTTP services.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmartHttpService {
    /// Read-only clone/fetch (`git-upload-pack`).
    UploadPack,
    /// Authenticated push (`git-receive-pack`).
    ReceivePack,
}

impl SmartHttpService {
    /// Parses the `?service=` query parameter strictly.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "git-upload-pack" => Some(Self::UploadPack),
            "git-receive-pack" => Some(Self::ReceivePack),
            _ => None,
        }
    }

    /// Returns the wire service name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UploadPack => "git-upload-pack",
            Self::ReceivePack => "git-receive-pack",
        }
    }

    /// Returns the `git` subcommand name.
    #[must_use]
    pub const fn git_subcommand(self) -> &'static str {
        match self {
            Self::UploadPack => "upload-pack",
            Self::ReceivePack => "receive-pack",
        }
    }
}

/// One `(old_oid, new_oid, ref_name)` ref update parsed from receive-pack pkt-lines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefUpdateCommand {
    /// Previous object ID (or all zeroes on creation).
    pub old_oid: String,
    /// Proposed new object ID (or all zeroes on deletion).
    pub new_oid: String,
    /// Target ref name (for example `refs/heads/main`).
    pub ref_name: String,
}

/// Shared state served by the Smart HTTP Git router.
pub struct ForgeGitState {
    /// Root directory containing `<slug>.git` bare repositories.
    pub repos_root: PathBuf,
    /// Allowlisted ED25519 SSH public keys permitted to sign pushed commits.
    pub allowed_keys: Vec<PublicKey>,
    /// Whether the request actor is authorized to push (controlled by auth middleware).
    pub actor_authorized: bool,
    /// Post-push snapshot hook configuration.
    pub snapshot_mode: SnapshotMode,
    /// Atomic push/snapshot sequence fence.
    pub fence: PushUpdateFence,
    /// Recorded snapshot outcomes for auditing and tests.
    pub snapshots: Mutex<Vec<SnapshotOutcome>>,
}

impl ForgeGitState {
    /// Constructs a new Smart HTTP state container.
    #[must_use]
    pub fn new(
        repos_root: PathBuf,
        allowed_keys: Vec<PublicKey>,
        actor_authorized: bool,
        snapshot_mode: SnapshotMode,
    ) -> Self {
        Self {
            repos_root,
            allowed_keys,
            actor_authorized,
            snapshot_mode,
            fence: PushUpdateFence::new(0),
            snapshots: Mutex::new(Vec::new()),
        }
    }

    /// Resolves a validated repository slug to an existing bare repository path.
    #[must_use]
    pub fn resolve_repo(&self, raw_slug: &str) -> Option<PathBuf> {
        if !is_valid_repo_slug(raw_slug) {
            return None;
        }
        let dir_name = if raw_slug.ends_with(".git") {
            raw_slug.to_owned()
        } else {
            format!("{raw_slug}.git")
        };
        let path = self.repos_root.join(dir_name);
        if path.is_dir() && path.join("HEAD").is_file() {
            Some(path)
        } else {
            None
        }
    }
}

/// Encodes one payload into Git pkt-line format (`4-hex-len + payload`).
#[must_use]
pub fn pkt_line(payload: &[u8]) -> Vec<u8> {
    let total = payload.len() + 4;
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(format!("{total:04x}").as_bytes());
    out.extend_from_slice(payload);
    out
}

/// Parses `(old_oid, new_oid, ref_name)` commands from the leading pkt-lines of
/// a `git-receive-pack` request body using checked arithmetic and rejecting
/// duplicate ref updates in one batch.
#[must_use]
pub fn parse_receive_pack_commands(body: &[u8]) -> Option<Vec<RefUpdateCommand>> {
    let mut pos = 0usize;
    let mut commands: Vec<RefUpdateCommand> = Vec::new();
    while let Some(hdr_end) = pos.checked_add(4) {
        if hdr_end > body.len() {
            break;
        }
        let len_str = std::str::from_utf8(&body[pos..hdr_end]).ok()?;
        let pkt_len = usize::from_str_radix(len_str, 16).ok()?;
        pos = hdr_end;
        if pkt_len == 0 {
            break;
        }
        let payload_len = pkt_len.checked_sub(4)?;
        let line_end = pos.checked_add(payload_len)?;
        if line_end > body.len() {
            return None;
        }
        let line = &body[pos..line_end];
        pos = line_end;
        // Strip capabilities suffix after first NUL byte on the initial command.
        let before_nul = line.split(|&b| b == 0).next().unwrap_or(line);
        let text = std::str::from_utf8(before_nul).ok()?.trim_end_matches('\n');
        let mut parts = text.split_ascii_whitespace();
        let (Some(old_oid), Some(new_oid), Some(ref_name)) =
            (parts.next(), parts.next(), parts.next())
        else {
            return None;
        };
        if commands.len() >= MAX_PUSH_UPDATES || commands.iter().any(|c| c.ref_name == ref_name) {
            return None;
        }
        commands.push(RefUpdateCommand {
            old_oid: old_oid.to_owned(),
            new_oid: new_oid.to_owned(),
            ref_name: ref_name.to_owned(),
        });
    }
    Some(commands)
}

/// Encodes a Smart HTTP `git-receive-pack` report-status response.
#[must_use]
pub fn build_receive_pack_report(results: &[(String, Result<(), String>)]) -> Vec<u8> {
    let mut inner = Vec::new();
    let unpack_ok = results.iter().all(|(_, r)| r.is_ok());
    if unpack_ok {
        inner.extend_from_slice(&pkt_line(b"unpack ok\n"));
    } else {
        inner.extend_from_slice(&pkt_line(b"unpack rejected by pre-receive policy\n"));
    }
    for (ref_name, res) in results {
        let line = match res {
            Ok(()) => format!("ok {ref_name}\n"),
            Err(reason) => format!("ng {ref_name} {reason}\n"),
        };
        inner.extend_from_slice(&pkt_line(line.as_bytes()));
    }
    inner.extend_from_slice(b"0000");

    // Wrap inside side-band-64k channel 1 when the client negotiates it.
    let mut wrapped = Vec::with_capacity(inner.len() + 8);
    let mut band = Vec::with_capacity(1 + inner.len());
    band.push(1);
    band.extend_from_slice(&inner);
    wrapped.extend_from_slice(&pkt_line(&band));
    wrapped.extend_from_slice(b"0000");
    wrapped
}

fn receive_pack_wants_sideband(body: &[u8]) -> bool {
    let mut pos = 0usize;
    while pos + 4 <= body.len() {
        let Ok(len_str) = std::str::from_utf8(&body[pos..pos + 4]) else {
            return false;
        };
        let Ok(pkt_len) = usize::from_str_radix(len_str, 16) else {
            return false;
        };
        pos += 4;
        if pkt_len == 0 || pkt_len < 4 || pos + (pkt_len - 4) > body.len() {
            return false;
        }
        let line = &body[pos..pos + pkt_len - 4];
        if let Some(nul) = line.iter().position(|&b| b == 0) {
            let caps = String::from_utf8_lossy(&line[nul + 1..]);
            return caps.contains("side-band-64k");
        }
        pos += pkt_len - 4;
    }
    false
}

fn plain_receive_pack_report(results: &[(String, Result<(), String>)]) -> Vec<u8> {
    let mut inner = Vec::new();
    let unpack_ok = results.iter().all(|(_, r)| r.is_ok());
    if unpack_ok {
        inner.extend_from_slice(&pkt_line(b"unpack ok\n"));
    } else {
        inner.extend_from_slice(&pkt_line(b"unpack rejected by pre-receive policy\n"));
    }
    for (ref_name, res) in results {
        let line = match res {
            Ok(()) => format!("ok {ref_name}\n"),
            Err(reason) => format!("ng {ref_name} {reason}\n"),
        };
        inner.extend_from_slice(&pkt_line(line.as_bytes()));
    }
    inner.extend_from_slice(b"0000");
    inner
}

/// Builds the `axum::Router` serving Smart HTTP Git endpoints.
pub fn build_router(state: Arc<ForgeGitState>) -> Router {
    Router::new()
        .route("/{repo}/info/refs", get(handle_info_refs))
        .route("/{repo}/git-upload-pack", post(handle_upload_pack))
        .route("/{repo}/git-receive-pack", post(handle_receive_pack))
        .with_state(state)
}

async fn handle_info_refs(
    State(state): State<Arc<ForgeGitState>>,
    AxumPath(repo): AxumPath<String>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    if !is_valid_repo_slug(&repo) {
        return (StatusCode::BAD_REQUEST, "invalid repository name").into_response();
    }
    let Some(service_raw) = params.get("service") else {
        return (StatusCode::BAD_REQUEST, "missing service parameter").into_response();
    };
    let Some(service) = SmartHttpService::parse(service_raw) else {
        return (StatusCode::FORBIDDEN, "unsupported git service").into_response();
    };
    let Some(repo_path) = state.resolve_repo(&repo) else {
        return (StatusCode::NOT_FOUND, "repository not found").into_response();
    };

    let output = Command::new("git")
        .arg(service.git_subcommand())
        .args(["--stateless-rpc", "--advertise-refs"])
        .arg(&repo_path)
        .output();

    let Ok(out) = output else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "git invocation failed").into_response();
    };
    if !out.status.success() {
        return (StatusCode::INTERNAL_SERVER_ERROR, "git advertise failed").into_response();
    }

    let mut body = Vec::with_capacity(64 + out.stdout.len());
    body.extend_from_slice(&pkt_line(
        format!("# service={}\n", service.as_str()).as_bytes(),
    ));
    body.extend_from_slice(b"0000");
    body.extend_from_slice(&out.stdout);

    let content_type = format!("application/x-{}-advertisement", service.as_str());
    let mut resp = (StatusCode::OK, body).into_response();
    if let Ok(val) = HeaderValue::from_str(&content_type) {
        resp.headers_mut().insert(header::CONTENT_TYPE, val);
    }
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    resp
}

async fn handle_upload_pack(
    State(state): State<Arc<ForgeGitState>>,
    AxumPath(repo): AxumPath<String>,
    body: Bytes,
) -> Response {
    if !is_valid_repo_slug(&repo) {
        return (StatusCode::BAD_REQUEST, "invalid repository name").into_response();
    }
    let Some(repo_path) = state.resolve_repo(&repo) else {
        return (StatusCode::NOT_FOUND, "repository not found").into_response();
    };

    let mut child = match Command::new("git")
        .args(["upload-pack", "--stateless-rpc"])
        .arg(&repo_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(_) => {
            return (StatusCode::INTERNAL_SERVER_ERROR, "git invocation failed").into_response();
        }
    };
    if let Some(mut stdin) = child.stdin.take() {
        use std::io::Write;
        let _ = stdin.write_all(&body);
    }
    let Ok(out) = child.wait_with_output() else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "git wait failed").into_response();
    };
    if !out.status.success() {
        return (StatusCode::INTERNAL_SERVER_ERROR, "upload-pack failed").into_response();
    }

    let mut resp = (StatusCode::OK, out.stdout).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/x-git-upload-pack-result"),
    );
    resp
}

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn create_staging_bare_repo(real_repo: &Path) -> std::io::Result<TempDirGuard> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!(
        "elysian-forge-stage-{}-{nanos}",
        std::process::id()
    ));
    let status = Command::new("git")
        .args(["init", "--bare"])
        .arg(&dir)
        .status()?;
    if !status.success() {
        return Err(std::io::Error::other("git init --bare failed"));
    }
    let guard = TempDirGuard(dir.clone());

    let alt_path = dir.join("objects").join("info").join("alternates");
    if let Some(parent) = alt_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let real_objs = fs::canonicalize(real_repo.join("objects"))?;
    fs::write(alt_path, format!("{}\n", real_objs.display()))?;

    // Copy current refs so fast-forward checks and receive-pack agree with real_repo.
    let refs = Command::new("git")
        .arg("-C")
        .arg(real_repo)
        .args(["for-each-ref", "--format=%(objectname) %(refname)"])
        .output()?;
    if refs.status.success() {
        let mut updates = String::new();
        for line in String::from_utf8_lossy(&refs.stdout).lines() {
            let mut parts = line.split_ascii_whitespace();
            if let (Some(oid), Some(ref_name)) = (parts.next(), parts.next()) {
                updates.push_str(&format!("create {ref_name} {oid}\n"));
            }
        }
        if !updates.is_empty() {
            let mut updater = Command::new("git")
                .arg("-C")
                .arg(&dir)
                .args(["update-ref", "--stdin"])
                .stdin(Stdio::piped())
                .spawn()?;
            if let Some(mut stdin) = updater.stdin.take() {
                use std::io::Write;
                stdin.write_all(updates.as_bytes())?;
            }
            let _ = updater.wait();
        }
    }

    // Point HEAD to match real_repo.
    if let Ok(head) = fs::read_to_string(real_repo.join("HEAD")) {
        let _ = fs::write(dir.join("HEAD"), head);
    }

    // Disable non-fast-forward rejection inside staging so our own policy engine
    // emits the exact deterministic verdict for every rejected force-push.
    let _ = Command::new("git")
        .arg("-C")
        .arg(&dir)
        .args(["config", "receive.denyNonFastForwards", "false"])
        .status();
    let _ = Command::new("git")
        .arg("-C")
        .arg(&dir)
        .args(["config", "receive.denyCurrentBranch", "ignore"])
        .status();

    Ok(guard)
}

fn copy_objects_into_real(staging: &Path, real_repo: &Path) -> std::io::Result<()> {
    let status = Command::new("git")
        .arg("-C")
        .arg(real_repo)
        .args(["fetch", "--quiet"])
        .arg(staging)
        .args(["refs/*:refs/tmp-elysian-stage/*"])
        .status()?;
    if !status.success() {
        return Err(std::io::Error::other("object transfer from staging failed"));
    }
    // Remove temporary staging refs while keeping imported objects intact.
    let refs = Command::new("git")
        .arg("-C")
        .arg(real_repo)
        .args([
            "for-each-ref",
            "--format=delete %(refname)",
            "refs/tmp-elysian-stage/",
        ])
        .output()?;
    if refs.status.success() && !refs.stdout.is_empty() {
        let mut child = Command::new("git")
            .arg("-C")
            .arg(real_repo)
            .args(["update-ref", "--stdin"])
            .stdin(Stdio::piped())
            .spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            use std::io::Write;
            let _ = stdin.write_all(&refs.stdout);
        }
        let _ = child.wait();
    }
    Ok(())
}

async fn handle_receive_pack(
    State(state): State<Arc<ForgeGitState>>,
    AxumPath(repo): AxumPath<String>,
    body: Bytes,
) -> Response {
    if !is_valid_repo_slug(&repo) {
        return (StatusCode::BAD_REQUEST, "invalid repository name").into_response();
    }
    let Some(real_repo) = state.resolve_repo(&repo) else {
        return (StatusCode::NOT_FOUND, "repository not found").into_response();
    };
    let wants_sideband = receive_pack_wants_sideband(&body);
    let Some(commands) = parse_receive_pack_commands(&body) else {
        return (StatusCode::BAD_REQUEST, "malformed receive-pack header").into_response();
    };
    if commands.is_empty() {
        return (StatusCode::BAD_REQUEST, "empty receive-pack command list").into_response();
    }
    if body.len() > MAX_RECEIVE_PACK_BYTES {
        return (StatusCode::PAYLOAD_TOO_LARGE, "receive-pack body too large").into_response();
    }
    if let Some(pack_off) = find_pack_offset_in_receive_pack(&body)
        && validate_packfile_limits(
            &body[pack_off..],
            MAX_RECEIVE_PACK_BYTES,
            MAX_PACK_OBJECTS,
            MAX_PACK_EXPANSION_RATIO,
        )
        .is_err()
    {
        return (
            StatusCode::BAD_REQUEST,
            "packfile rejected by size or integrity guard",
        )
            .into_response();
    }

    let Ok(staging) = create_staging_bare_repo(&real_repo) else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to create staging repository",
        )
            .into_response();
    };

    // Unpack client packfile strictly into the isolated staging bare repo.
    let mut unpacker = match Command::new("git")
        .args(["receive-pack", "--stateless-rpc"])
        .arg(&staging.0)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(_) => {
            return (StatusCode::INTERNAL_SERVER_ERROR, "git invocation failed").into_response();
        }
    };
    if let Some(mut stdin) = unpacker.stdin.take() {
        use std::io::Write;
        let _ = stdin.write_all(&body);
    }
    let Ok(unpack_out) = unpacker.wait_with_output() else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "git wait failed").into_response();
    };
    if !unpack_out.status.success() {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to unpack incoming push",
        )
            .into_response();
    }

    // Verify EVERY ref update command with our pure-Rust gitoxide + ssh-key verifier.
    let mut results: Vec<(String, Result<(), String>)> = Vec::with_capacity(commands.len());
    let mut all_ok = true;
    for cmd in &commands {
        let res = verify_push_range_in_repo(
            &staging.0,
            &cmd.old_oid,
            &cmd.new_oid,
            &cmd.ref_name,
            &state.allowed_keys,
            state.actor_authorized,
        );
        if res.verdict.is_accepted() {
            results.push((cmd.ref_name.clone(), Ok(())));
        } else {
            all_ok = false;
            results.push((
                cmd.ref_name.clone(),
                Err(res.verdict.reason_str().to_owned()),
            ));
        }
    }

    if all_ok {
        // Atomically promote verified objects & refs into real_repo under CAS check.
        if copy_objects_into_real(&staging.0, &real_repo).is_err() {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                "failed to import verified objects",
            )
                .into_response();
        }
        let mut updates = String::new();
        for cmd in &commands {
            if is_zero_oid(&cmd.new_oid) {
                updates.push_str(&format!("delete {} {}\n", cmd.ref_name, cmd.old_oid));
            } else {
                updates.push_str(&format!(
                    "update {} {} {}\n",
                    cmd.ref_name, cmd.new_oid, cmd.old_oid
                ));
            }
        }
        let mut updater = match Command::new("git")
            .arg("-C")
            .arg(&real_repo)
            .args(["update-ref", "--stdin"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
        {
            Ok(c) => c,
            Err(_) => {
                return (StatusCode::INTERNAL_SERVER_ERROR, "git update-ref failed")
                    .into_response();
            }
        };
        if let Some(mut stdin) = updater.stdin.take() {
            use std::io::Write;
            let _ = stdin.write_all(updates.as_bytes());
        }
        let Ok(update_out) = updater.wait_with_output() else {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                "git update-ref wait failed",
            )
                .into_response();
        };
        if !update_out.status.success() {
            results = commands
                .iter()
                .map(|c| {
                    (
                        c.ref_name.clone(),
                        Err("concurrent ref update conflict".to_owned()),
                    )
                })
                .collect();
        } else {
            let seq = state.fence.current_seq();
            let next_seq = state.fence.try_begin_push(seq).unwrap_or_else(|| {
                state
                    .fence
                    .record_snapshot(seq.saturating_add(1))
                    .saturating_add(1)
            });
            for cmd in &commands {
                if !is_zero_oid(&cmd.new_oid) {
                    let outcome = trigger_post_push_snapshot(
                        &state.snapshot_mode,
                        &cmd.ref_name,
                        &cmd.new_oid,
                        next_seq,
                    );
                    if let Ok(mut guard) = state.snapshots.lock() {
                        guard.push(outcome);
                    }
                }
            }
        }
    }

    let payload = if wants_sideband {
        build_receive_pack_report(&results)
    } else {
        plain_receive_pack_report(&results)
    };
    let mut resp = (StatusCode::OK, payload).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/x-git-receive-pack-result"),
    );
    resp
}

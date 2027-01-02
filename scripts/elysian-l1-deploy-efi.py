#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Zero-sudo automated L1 Elysia EFI deployment and reboot verifier (DAB-3680, DAB-3504)."""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import pathlib
import re
import stat
import subprocess
import sys
import time
from typing import Any, Callable

DEFAULT_REPO = "tyler274/Elysia"
DEFAULT_ARTIFACT_NAME = "elysia-x86_64-release-efi"
DEFAULT_CACHE_ROOT = "/agents/elysian/host/tmp"
DEFAULT_DEV_ENV_BIN = "elysian-dev-env"
DEFAULT_REMOTE_STAGE = "/tmp/elysia-deploy.efi"
DEFAULT_TARGET_EFI = "/boot/EFI/elysia/elysia-x86_64.efi"
SELF_UPDATE_BIN = "/run/current-system/sw/bin/elysian-l1-self-update"
REMOTE_UPDATE_MARKER_PREFIX = "ELYSIAN_L1_KERNEL_UPDATED sha256="
MIN_EFI_BYTES = 1024 * 1024
MAX_EFI_BYTES = 256 * 1024 * 1024
PE_MZ_MAGIC = b"MZ"
DEFAULT_WAIT_SECS = 240
MAX_WAIT_SECS = 600
DEFAULT_DEV_AGENT_SOCK_NAME = "elysian-dev-ssh-agent.sock"
DEFAULT_POLL_INTERVAL_SECS = 2.0
DEFAULT_INITIAL_REBOOT_WAIT_SECS = 2.0
HASH_CHUNK_BYTES = 65536
REMOTE_UPLOAD_CMD = (
    "umask 077 && rm -f -- /tmp/elysia-deploy.efi && set -C && "
    "cat > /tmp/elysia-deploy.efi"
)

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
HEAD_SHA_RE = re.compile(r"^[0-9a-f]{7,40}$")
RUN_ID_RE = re.compile(r"^[0-9]{1,20}$")
REPO_RE = re.compile(r"^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$")
ARTIFACT_RE = re.compile(r"^[A-Za-z0-9._-]+$")
USER_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
WRAPPED_SSH_RC255_RE = re.compile(
    r"(?:^|\n)(?:elysian-dev-env:\s+)?'ssh'\s+exited with status\s+exit status:\s+255(?:\s|$)"
)

CommandRunner = Callable[..., subprocess.CompletedProcess[bytes]]


def _has_control_bytes(raw: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw)


def validate_sha256_hex(value: str) -> str:
    """Validate an exact 64-character lowercase ASCII hex SHA-256 digest."""
    if not SHA256_RE.match(value):
        raise ValueError(f"invalid sha256 hex digest: expected 64 lowercase hex chars")
    return value


def validate_run_id(run_id: str) -> str:
    """Validate a numeric GitHub Actions workflow run ID."""
    if not RUN_ID_RE.match(run_id):
        raise ValueError("invalid --run-id: expected digits only")
    return run_id


def validate_repo(repo: str) -> str:
    """Validate an owner/repo slug."""
    if not REPO_RE.match(repo) or ".." in repo:
        raise ValueError("invalid --repo: expected owner/name")
    return repo


def validate_artifact_name(name: str) -> str:
    """Validate a GitHub Actions artifact name."""
    if not ARTIFACT_RE.match(name) or ".." in name:
        raise ValueError("invalid --artifact name")
    return name


def validate_head_sha(sha: str) -> str:
    """Validate a lowercase hexadecimal git commit SHA."""
    trimmed = sha.strip()
    if not HEAD_SHA_RE.match(trimmed):
        raise ValueError("invalid head SHA returned from gh run view")
    return trimmed


def validate_wait_secs(wait_secs: int) -> int:
    """Validate reboot SSH readiness timeout."""
    if wait_secs < 1 or wait_secs > MAX_WAIT_SECS:
        raise ValueError(f"invalid --wait-secs: must be in 1..={MAX_WAIT_SECS}")
    return wait_secs


def validate_path_safety(path: pathlib.Path, label: str) -> None:
    """Reject traversal segments and control characters in filesystem paths."""
    raw = str(path)
    if not raw or _has_control_bytes(raw) or ".." in path.parts:
        raise ValueError(f"unsafe {label} path")


def validate_efi_file(
    efi_path: pathlib.Path, expected_sha256: str | None = None
) -> tuple[str, int]:
    """Validate regular non-symlink EFI binary, size bounds, MZ magic, and SHA-256."""
    validate_path_safety(efi_path, "EFI")
    if expected_sha256 is not None:
        expected_sha256 = validate_sha256_hex(expected_sha256)

    st = os.lstat(efi_path)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise ValueError("EFI path must be a regular non-symlink file")
    if st.st_size < MIN_EFI_BYTES:
        raise ValueError(f"EFI file too small: {st.st_size} bytes < {MIN_EFI_BYTES}")
    if st.st_size > MAX_EFI_BYTES:
        raise ValueError(f"EFI file too large: {st.st_size} bytes > {MAX_EFI_BYTES}")

    hasher = hashlib.sha256()
    total = 0
    magic = b""
    with efi_path.open("rb") as fh:
        while True:
            chunk = fh.read(HASH_CHUNK_BYTES)
            if not chunk:
                break
            if len(magic) < len(PE_MZ_MAGIC):
                need = len(PE_MZ_MAGIC) - len(magic)
                magic += chunk[:need]
            hasher.update(chunk)
            total += len(chunk)

    if total != st.st_size:
        raise ValueError("EFI file size changed during read")
    if magic != PE_MZ_MAGIC:
        raise ValueError(f"EFI file missing MZ PE magic (got {magic.hex()})")

    digest = hasher.hexdigest()
    if expected_sha256 is not None and not hmac.compare_digest(digest, expected_sha256):
        raise ValueError("EFI sha256 mismatch")
    return digest, total


def parse_sha256_sidecar(text: str, target_filename: str | None = None) -> str:
    """Parse a sha256sum sidecar or bare 64-hex digest file."""
    matches: list[tuple[str, str | None]] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if SHA256_RE.match(line):
            matches.append((line, None))
            continue
        parts = line.split(None, 1)
        if len(parts) != 2 or not SHA256_RE.match(parts[0]):
            raise ValueError("malformed sha256 sidecar line")
        name = parts[1].lstrip("*").strip()
        matches.append((parts[0], pathlib.PurePosixPath(name).name))

    if not matches:
        raise ValueError("empty sha256 sidecar")
    if target_filename is not None:
        for digest, name in matches:
            if name == target_filename:
                return digest
        if len(matches) == 1 and matches[0][1] is None:
            return matches[0][0]
        raise ValueError(f"sha256 sidecar has no entry for {target_filename}")
    if len(matches) != 1:
        raise ValueError("sha256 sidecar contains multiple entries")
    return matches[0][0]


def parse_remote_sha256(stdout: str, expected_path: str) -> str:
    """Parse `sha256sum -- <path>` stdout and enforce exact digest and path match."""
    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            raise ValueError("malformed remote sha256sum output")
        digest, reported_path = parts[0], parts[1].lstrip("*").strip()
        validate_sha256_hex(digest)
        if reported_path != expected_path:
            raise ValueError("remote sha256sum path mismatch")
        return digest
    raise ValueError("empty remote sha256sum output")


def parse_update_marker(stdout: str) -> str | None:
    """Extract the installed SHA-256 from `elysian-l1-self-update` stdout."""
    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        if line.startswith(REMOTE_UPDATE_MARKER_PREFIX):
            candidate = line[len(REMOTE_UPDATE_MARKER_PREFIX) :].strip()
            if SHA256_RE.match(candidate):
                return candidate
    return None


def resolve_preferred_agent_sock(
    xdg_runtime_dir: str | None = None,
    uid: int | None = None,
) -> str | None:
    """Return `$XDG_RUNTIME_DIR/elysian-dev-ssh-agent.sock` when present as a socket."""
    candidates: list[pathlib.Path] = []
    if xdg_runtime_dir is None:
        xdg_runtime_dir = os.environ.get("XDG_RUNTIME_DIR")
    if xdg_runtime_dir:
        candidates.append(pathlib.Path(xdg_runtime_dir.rstrip("/")) / DEFAULT_DEV_AGENT_SOCK_NAME)
    if uid is None:
        uid = os.getuid()
    candidates.append(pathlib.Path(f"/run/user/{uid}/{DEFAULT_DEV_AGENT_SOCK_NAME}"))
    for cand in candidates:
        raw = str(cand)
        if not raw.startswith("/run/") or _has_control_bytes(raw) or ".." in cand.parts:
            continue
        try:
            st = os.lstat(cand)
        except OSError:
            continue
        if stat.S_ISSOCK(st.st_mode):
            return raw
    return None


def build_non_interactive_ssh_env(agent_sock: str | None = None) -> dict[str, str]:
    """Build a child environment that never hangs on graphical SSH askpass."""
    env = dict(os.environ)
    env["SSH_ASKPASS_REQUIRE"] = "never"
    env.pop("SSH_ASKPASS", None)
    env.pop("DISPLAY", None)
    env.pop("WAYLAND_DISPLAY", None)
    if agent_sock is not None:
        env["SSH_AUTH_SOCK"] = agent_sock
    return env


def default_runner(
    argv: list[str],
    *,
    input_file: pathlib.Path | None = None,
    env: dict[str, str] | None = None,
    timeout: int = 120,
) -> subprocess.CompletedProcess[bytes]:
    """Execute an argv-only subprocess with shell=False and captured output."""
    if input_file is not None:
        with input_file.open("rb") as fh:
            return subprocess.run(
                argv,
                shell=False,
                stdin=fh,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=env,
                timeout=timeout,
                check=False,
            )
    return subprocess.run(
        argv,
        shell=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        timeout=timeout,
        check=False,
    )


def _decode_err(data: bytes, limit: int = 240) -> str:
    text = data.decode("utf-8", errors="replace").strip().replace("\n", " ")
    return text[:limit]


def build_dev_env_ssh_argv(
    remote_cmd: str,
    *,
    dev_env_bin: str = DEFAULT_DEV_ENV_BIN,
    port: int | None = None,
    user: str | None = None,
    key_path: str | None = None,
    agent_sock: str | None = None,
) -> list[str]:
    """Build an argv-only `elysian-dev-env ssh` invocation with zero L0 sudo."""
    if not dev_env_bin or _has_control_bytes(dev_env_bin):
        raise ValueError("invalid --dev-env-bin")
    argv = [dev_env_bin, "ssh"]
    if port is not None:
        if port < 1024 or port > 65535:
            raise ValueError("invalid --port: must be in 1024..=65535")
        argv.extend(["--port", str(port)])
    if user is not None:
        if not USER_RE.match(user):
            raise ValueError("invalid --user")
        argv.extend(["--user", user])
    if key_path is not None:
        validate_path_safety(pathlib.Path(key_path), "key")
        argv.extend(["--key-path", key_path])
    if agent_sock is not None:
        if not agent_sock.startswith("/run/") or _has_control_bytes(agent_sock) or ".." in pathlib.PurePosixPath(agent_sock).parts:
            raise ValueError("invalid --agent-sock")
        argv.extend(["--agent-sock", agent_sock])
    argv.extend(["--", remote_cmd])
    return argv


def _locate_downloaded_efi(dest_dir: pathlib.Path) -> tuple[pathlib.Path, pathlib.Path | None]:
    preferred = dest_dir / "elysia-x86_64.efi"
    if preferred.exists() or preferred.is_symlink():
        efi_path = preferred
    else:
        candidates = sorted(
            p for p in dest_dir.rglob("*.efi") if p.is_file() or p.is_symlink()
        )
        if len(candidates) != 1:
            raise ValueError(
                f"expected exactly 1 EFI file in artifact directory, found {len(candidates)}"
            )
        efi_path = candidates[0]

    sidecar: pathlib.Path | None = None
    for candidate in (
        efi_path.parent / f"{efi_path.name}.sha256",
        efi_path.with_suffix(".sha256"),
        efi_path.parent / "SHA256SUMS",
        dest_dir / "SHA256SUMS",
    ):
        if candidate.is_file() and not candidate.is_symlink():
            sidecar = candidate
            break
    if sidecar is None:
        sha_files = sorted(
            p
            for p in dest_dir.rglob("*.sha256")
            if p.is_file() and not p.is_symlink()
        )
        if len(sha_files) == 1:
            sidecar = sha_files[0]
    return efi_path, sidecar


def download_ci_efi(
    run_id: str,
    *,
    repo: str = DEFAULT_REPO,
    artifact: str = DEFAULT_ARTIFACT_NAME,
    cache_root: pathlib.Path = pathlib.Path(DEFAULT_CACHE_ROOT),
    expected_sha256: str | None = None,
    runner: CommandRunner = default_runner,
) -> tuple[pathlib.Path, str, int, str]:
    """Download a CI EFI artifact into `<cache_root>/ci-efi-<sha>/` and verify it."""
    run_id = validate_run_id(run_id)
    repo = validate_repo(repo)
    artifact = validate_artifact_name(artifact)
    validate_path_safety(cache_root, "cache root")
    if expected_sha256 is not None:
        expected_sha256 = validate_sha256_hex(expected_sha256)

    view = runner(
        ["gh", "run", "view", run_id, "--repo", repo, "--json", "headSha", "--jq", ".headSha"],
        timeout=60,
    )
    if view.returncode != 0:
        raise RuntimeError(f"gh run view failed (rc={view.returncode}): {_decode_err(view.stderr)}")
    head_sha = validate_head_sha(view.stdout.decode("utf-8", errors="strict"))

    dest_dir = cache_root / f"ci-efi-{head_sha[:12]}"
    dest_dir.mkdir(parents=True, exist_ok=True)
    dl = runner(
        ["gh", "run", "download", run_id, "--repo", repo, "--name", artifact, "--dir", str(dest_dir)],
        timeout=180,
    )
    if dl.returncode != 0:
        raise RuntimeError(
            f"gh run download failed (rc={dl.returncode}): {_decode_err(dl.stderr)}"
        )

    efi_path, sidecar = _locate_downloaded_efi(dest_dir)
    sidecar_sha: str | None = None
    if sidecar is not None:
        sidecar_sha = parse_sha256_sidecar(
            sidecar.read_text(encoding="utf-8"),
            target_filename=efi_path.name,
        )
    if sidecar_sha is None and expected_sha256 is None:
        raise ValueError("missing .sha256 sidecar in CI artifact; pass --sha256 to verify")
    if sidecar_sha is not None and expected_sha256 is not None:
        if not hmac.compare_digest(sidecar_sha, expected_sha256):
            raise ValueError("CI sidecar sha256 does not match --sha256")
    verify_sha = expected_sha256 if expected_sha256 is not None else sidecar_sha
    digest, size = validate_efi_file(efi_path, expected_sha256=verify_sha)
    return efi_path, digest, size, head_sha


def deploy_efi(
    *,
    efi_path: pathlib.Path,
    expected_sha256: str | None = None,
    source: str = "local",
    head_sha: str | None = None,
    dev_env_bin: str = DEFAULT_DEV_ENV_BIN,
    port: int | None = None,
    user: str | None = None,
    key_path: str | None = None,
    agent_sock: str | None = None,
    reboot: bool = True,
    wait_secs: int = DEFAULT_WAIT_SECS,
    poll_interval_secs: float = DEFAULT_POLL_INTERVAL_SECS,
    initial_wait_secs: float = DEFAULT_INITIAL_REBOOT_WAIT_SECS,
    dry_run: bool = False,
    runner: CommandRunner = default_runner,
    sleep_fn: Callable[[float], None] = time.sleep,
    monotonic_fn: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    """Upload, verify, activate, and optionally reboot-verify an Elysia EFI on L1."""
    wait_secs = validate_wait_secs(wait_secs)
    start = monotonic_fn()
    local_sha256, efi_bytes = validate_efi_file(efi_path, expected_sha256=expected_sha256)
    preferred_sock = agent_sock if agent_sock is not None else resolve_preferred_agent_sock()
    ssh_env = build_non_interactive_ssh_env(preferred_sock)

    def ssh_cmd(remote_cmd: str) -> list[str]:
        return build_dev_env_ssh_argv(
            remote_cmd,
            dev_env_bin=dev_env_bin,
            port=port,
            user=user,
            key_path=key_path,
            agent_sock=preferred_sock,
        )

    def run_ssh(
        remote_cmd: str,
        *,
        input_file: pathlib.Path | None = None,
        timeout: int = 120,
    ) -> subprocess.CompletedProcess[bytes]:
        return runner(ssh_cmd(remote_cmd), input_file=input_file, env=ssh_env, timeout=timeout)

    update_cmd = f"sudo -n {SELF_UPDATE_BIN} --kernel-efi {DEFAULT_REMOTE_STAGE}"
    if reboot:
        update_cmd += " --reboot"

    result: dict[str, Any] = {
        "status": "ok",
        "source": source,
        "head_sha": head_sha,
        "efi_path": str(efi_path),
        "efi_bytes": efi_bytes,
        "local_sha256": local_sha256,
        "remote_stage_sha256": None,
        "reboot_requested": reboot,
        "reboot_disconnect_observed": False,
        "dry_run": dry_run,
        "pre_uname_v": None,
        "post_uname_v": None,
        "uname_changed": False,
        "boot_efi_sha256": None,
        "boot_efi_sha256_matched": None,
        "update_marker_sha256": None,
        "elyld_probe_ok": False,
        "elapsed_secs": 0.0,
        "error": None,
    }

    if dry_run:
        result["planned_remote_commands"] = [
            "uname -v",
            REMOTE_UPLOAD_CMD,
            f"sha256sum -- {DEFAULT_REMOTE_STAGE}",
            update_cmd,
        ]
        result["elapsed_secs"] = round(max(0.0, monotonic_fn() - start), 3)
        return result

    pre_uname_res = run_ssh("uname -v", timeout=30)
    if pre_uname_res.returncode != 0:
        raise RuntimeError(
            f"pre-reboot uname -v failed (rc={pre_uname_res.returncode}): "
            f"{_decode_err(pre_uname_res.stderr)}"
        )
    pre_uname = pre_uname_res.stdout.decode("utf-8", errors="replace").strip()
    result["pre_uname_v"] = pre_uname

    upload_res = run_ssh(REMOTE_UPLOAD_CMD, input_file=efi_path, timeout=180)
    if upload_res.returncode != 0:
        raise RuntimeError(
            f"EFI upload failed (rc={upload_res.returncode}): {_decode_err(upload_res.stderr)}"
        )

    stage_sha_res = run_ssh(f"sha256sum -- {DEFAULT_REMOTE_STAGE}", timeout=30)
    if stage_sha_res.returncode != 0:
        raise RuntimeError(
            f"remote stage sha256sum failed (rc={stage_sha_res.returncode}): "
            f"{_decode_err(stage_sha_res.stderr)}"
        )
    remote_stage_sha = parse_remote_sha256(
        stage_sha_res.stdout.decode("utf-8", errors="replace"),
        DEFAULT_REMOTE_STAGE,
    )
    result["remote_stage_sha256"] = remote_stage_sha
    if not hmac.compare_digest(remote_stage_sha, local_sha256):
        raise RuntimeError("remote stage sha256 mismatch against local EFI")

    upd_res = run_ssh(update_cmd, timeout=120)
    upd_stdout = upd_res.stdout.decode("utf-8", errors="replace")
    upd_stderr = upd_res.stderr.decode("utf-8", errors="replace")
    marker_sha = parse_update_marker(upd_stdout)
    result["update_marker_sha256"] = marker_sha
    if marker_sha is not None and not hmac.compare_digest(marker_sha, local_sha256):
        raise RuntimeError("elysian-l1-self-update reported unexpected sha256")
    # During --reboot, sshd may drop with rc=255 before buffered stdout flushes.
    # Older elysian-dev-env binaries wrap child SSH rc=255 as rc=1 with
    # "'ssh' exited with status exit status: 255" on stderr.
    wrapped_rc255 = (
        upd_res.returncode != 0
        and WRAPPED_SSH_RC255_RE.search(upd_stderr) is not None
    )
    reboot_disconnect_ok = reboot and (upd_res.returncode == 255 or wrapped_rc255)
    result["reboot_disconnect_observed"] = reboot_disconnect_ok
    if reboot_disconnect_ok:
        note = "marker matched" if marker_sha is not None else "no marker before disconnect"
        wrap_note = (
            " (wrapped by elysian-dev-env)"
            if wrapped_rc255 and upd_res.returncode != 255
            else ""
        )
        print(
            f"elysian-l1-deploy-efi: expected SSH rc=255{wrap_note} during reboot ({note}); polling readiness",
            file=sys.stderr,
        )
    elif upd_res.returncode != 0:
        raise RuntimeError(
            f"elysian-l1-self-update failed (rc={upd_res.returncode}): "
            f"{_decode_err(upd_res.stderr or upd_res.stdout)}"
        )

    if reboot:
        if initial_wait_secs > 0:
            sleep_fn(initial_wait_secs)
        deadline = monotonic_fn() + wait_secs
        ssh_ready = False
        while True:
            try:
                probe = run_ssh("true", timeout=10)
            except subprocess.TimeoutExpired:
                probe = None
            if probe is not None and probe.returncode == 0:
                ssh_ready = True
                break
            if monotonic_fn() >= deadline:
                break
            sleep_fn(poll_interval_secs)
        if not ssh_ready:
            raise RuntimeError(f"L1 SSH did not become ready within {wait_secs}s after reboot")

        post_uname_res = run_ssh("uname -v", timeout=30)
        if post_uname_res.returncode != 0:
            raise RuntimeError(
                f"post-reboot uname -v failed (rc={post_uname_res.returncode}): "
                f"{_decode_err(post_uname_res.stderr)}"
            )
        post_uname = post_uname_res.stdout.decode("utf-8", errors="replace").strip()
        result["post_uname_v"] = post_uname
        result["uname_changed"] = post_uname != pre_uname

    boot_sha_res = run_ssh(f"sha256sum -- {DEFAULT_TARGET_EFI}", timeout=30)
    if boot_sha_res.returncode == 0:
        boot_sha = parse_remote_sha256(
            boot_sha_res.stdout.decode("utf-8", errors="replace"),
            DEFAULT_TARGET_EFI,
        )
        result["boot_efi_sha256"] = boot_sha
        result["boot_efi_sha256_matched"] = hmac.compare_digest(boot_sha, local_sha256)

    if reboot:
        if not result["uname_changed"] and result["boot_efi_sha256_matched"] is not True:
            raise RuntimeError(
                "post-reboot verification failed: uname -v unchanged and boot EFI sha256 not matched"
            )
    else:
        marker_matched = marker_sha is not None and hmac.compare_digest(marker_sha, local_sha256)
        if not marker_matched and result["boot_efi_sha256_matched"] is not True:
            raise RuntimeError("no-reboot update did not confirm installed EFI sha256")

    elyld_res = run_ssh("elysia-elyld-probe --require-elymalloc", timeout=30)
    result["elyld_probe_ok"] = elyld_res.returncode == 0
    if not result["elyld_probe_ok"]:
        raise RuntimeError(
            f"elysia-elyld-probe --require-elymalloc failed (rc={elyld_res.returncode}): "
            f"{_decode_err(elyld_res.stderr or elyld_res.stdout)}"
        )

    result["elapsed_secs"] = round(max(0.0, monotonic_fn() - start), 3)
    return result


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Zero-sudo L1 Elysia EFI deployment and reboot verification helper."
    )
    src = parser.add_mutually_exclusive_group(required=True)
    src.add_argument("--run-id", help="GitHub Actions run ID containing elysia-x86_64-release-efi")
    src.add_argument("--efi", help="Local path to a validated elysia-x86_64.efi binary")
    parser.add_argument("--sha256", help="Expected lowercase 64-hex SHA-256 digest")
    parser.add_argument("--repo", default=DEFAULT_REPO, help="GitHub repo for --run-id")
    parser.add_argument("--artifact", default=DEFAULT_ARTIFACT_NAME, help="Artifact name for --run-id")
    parser.add_argument("--cache-root", default=DEFAULT_CACHE_ROOT, help="Download cache parent dir")
    parser.add_argument("--dev-env-bin", default=DEFAULT_DEV_ENV_BIN, help="Path to elysian-dev-env")
    parser.add_argument("--port", type=int, default=None, help="Optional loopback SSH port")
    parser.add_argument("--user", default=None, help="Optional SSH user")
    parser.add_argument("--key-path", default=None, help="Optional ED25519 private key path")
    parser.add_argument("--agent-sock", default=None, help="Optional SSH agent socket under /run/")
    parser.add_argument("--no-reboot", action="store_true", help="Install EFI without rebooting")
    parser.add_argument(
        "--wait-secs",
        type=int,
        default=DEFAULT_WAIT_SECS,
        help=f"SSH readiness poll timeout after reboot (1..={MAX_WAIT_SECS})",
    )
    parser.add_argument("--dry-run", action="store_true", help="Validate only; skip SSH and reboot")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.run_id is not None:
            efi_path, digest, _size, head_sha = download_ci_efi(
                args.run_id,
                repo=args.repo,
                artifact=args.artifact,
                cache_root=pathlib.Path(args.cache_root),
                expected_sha256=args.sha256,
            )
            source = "ci-run"
            expected = digest
        else:
            efi_path = pathlib.Path(args.efi)
            head_sha = None
            source = "local"
            expected = args.sha256

        payload = deploy_efi(
            efi_path=efi_path,
            expected_sha256=expected,
            source=source,
            head_sha=head_sha,
            dev_env_bin=args.dev_env_bin,
            port=args.port,
            user=args.user,
            key_path=args.key_path,
            agent_sock=args.agent_sock,
            reboot=not args.no_reboot,
            wait_secs=args.wait_secs,
            dry_run=args.dry_run,
        )
        print(json.dumps(payload, sort_keys=True))
        return 0
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as exc:
        print(json.dumps({"status": "error", "error": str(exc)}, sort_keys=True))
        return 1


if __name__ == "__main__":
    sys.exit(main())

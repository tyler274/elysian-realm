#!/usr/bin/env python3
"""Zero-sudo L1 runtime profiling and regression capture script.

Invokes `elysian-dev-env ssh` (non-interactive, BatchMode=yes, shell=False)
to collect read-only systemd boot timing, failed units, `/proc/{meminfo,vmstat,stat}`,
`/proc/mounts` (ext4/virtual FS checks), and optional syscall/VFS micro-latencies.
Emits JSON or Markdown with zero fabricated numbers; skips gracefully when L1
is unreachable.
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import re
import stat
import subprocess
import sys
import tempfile
from typing import Any, Callable

SCHEMA_VERSION = "1.0"
DEFAULT_DEV_ENV_BIN = "elysian-dev-env"
DEFAULT_TIMEOUT_SECS = 20
MAX_FIXTURE_BYTES = 16 * 1024 * 1024
PING_MARKER = "ELYSIAN_L1_PING"

EXIT_OK = 0
EXIT_ERROR = 2

USER_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
TIME_TOKEN_RE = re.compile(r"(\d+(?:\.\d+)?)\s*(min|ms|us|s)")
BOOT_TOTAL_RE = re.compile(r"=\s*([^\n]+)$")
BLAME_LINE_RE = re.compile(r"^\s*(\d+(?:\.\d+)?(?:min|ms|us|s)(?:\s+\d+(?:\.\d+)?(?:min|ms|us|s))?)\s+(\S+)\s*$")
MEMINFO_RE = re.compile(r"^([A-Za-z0-9_()]+):\s+(\d+)\s*(?:kB)?\s*$")
KV_INT_RE = re.compile(r"^([A-Za-z0-9_]+)\s+(\d+)\s*$")

REMOTE_VFS_MICROBENCH_CMD = (
    "command -v python3 >/dev/null 2>&1 && python3 -c "
    "'import os,time,json;"
    "N=2000;"
    "t0=time.perf_counter_ns();[os.getpid() for _ in range(N)];t1=time.perf_counter_ns();"
    "t2=time.perf_counter_ns();[os.stat(\"/proc/self/stat\") for _ in range(500)];t3=time.perf_counter_ns();"
    "print(json.dumps({\"getpid_avg_ns\":round((t1-t0)/N,1),\"stat_proc_avg_ns\":round((t3-t2)/500,1)}))' "
    "|| echo PENDING_NO_PYTHON3"
)

PROBE_COMMANDS: dict[str, str] = {
    "uname": "uname -a",
    "systemd_analyze": "systemd-analyze 2>/dev/null || echo PENDING_UNAVAILABLE",
    "systemd_blame": "systemd-analyze blame --no-pager 2>/dev/null | head -n 15 || true",
    "systemctl_failed": "systemctl --failed --no-legend --plain --no-pager 2>/dev/null || echo PENDING_UNAVAILABLE",
    "proc_meminfo": "cat /proc/meminfo",
    "proc_vmstat": "cat /proc/vmstat",
    "proc_stat": "cat /proc/stat",
    "proc_mounts": "cat /proc/mounts",
    "vfs_microbench": REMOTE_VFS_MICROBENCH_CMD,
}

MEMINFO_KEYS = (
    "MemTotal",
    "MemFree",
    "MemAvailable",
    "Buffers",
    "Cached",
    "SwapTotal",
    "SwapFree",
)
VMSTAT_KEYS = (
    "pgfault",
    "pgmajfault",
    "pgpgin",
    "pgpgout",
    "pswpin",
    "pswpout",
)
STAT_SCALAR_KEYS = (
    "ctxt",
    "intr",
    "processes",
    "procs_running",
    "procs_blocked",
)

RunnerFn = Callable[[list[str], dict[str, str], int], subprocess.CompletedProcess[bytes]]


class SecurityError(ValueError):
    """Raised on symlink, non-regular file, or unsafe path violations."""


def _has_control_bytes(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def _check_no_symlinks(path: pathlib.Path, *, allow_missing_leaf: bool) -> None:
    abs_path = pathlib.Path(os.path.abspath(str(path)))
    cur = pathlib.Path(abs_path.anchor)
    parts = abs_path.parts[1:]
    for idx, part in enumerate(parts):
        cur = cur / part
        is_leaf = idx == len(parts) - 1
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            if is_leaf and allow_missing_leaf:
                return
            raise SecurityError(f"missing path component: {cur}") from None
        if stat.S_ISLNK(st.st_mode):
            raise SecurityError(f"symlink rejected: {cur}")
        if not is_leaf and not stat.S_ISDIR(st.st_mode):
            raise SecurityError(f"non-directory parent: {cur}")
        if is_leaf and not stat.S_ISREG(st.st_mode):
            raise SecurityError(f"non-regular file rejected: {cur}")


def _read_regular_text(path: pathlib.Path, max_bytes: int = MAX_FIXTURE_BYTES) -> str:
    _check_no_symlinks(path, allow_missing_leaf=False)
    st = os.lstat(path)
    if st.st_size > max_bytes:
        raise SecurityError(f"file exceeds {max_bytes} bytes: {path}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(path), flags)
    with os.fdopen(fd, "rb") as fh:
        data = fh.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise SecurityError(f"file grew beyond {max_bytes} bytes: {path}")
    return data.decode("utf-8")


def atomic_write_text(path: pathlib.Path, content: str) -> None:
    """Atomically write UTF-8 text to `path`, rejecting symlinks."""
    _check_no_symlinks(path, allow_missing_leaf=True)
    tmp_path: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=str(path.parent),
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as fh:
            tmp_path = fh.name
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, str(path))
        tmp_path = None
    finally:
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def build_non_interactive_env(agent_sock: str | None = None) -> dict[str, str]:
    """Ensure child SSH invocation never blocks on interactive askpass prompts."""
    env = dict(os.environ)
    env["SSH_ASKPASS_REQUIRE"] = "never"
    env.pop("SSH_ASKPASS", None)
    env.pop("DISPLAY", None)
    env.pop("WAYLAND_DISPLAY", None)
    if agent_sock is not None:
        env["SSH_AUTH_SOCK"] = agent_sock
    return env


def build_ssh_argv(
    remote_cmd: str,
    *,
    dev_env_bin: str = DEFAULT_DEV_ENV_BIN,
    port: int | None = None,
    user: str | None = None,
    key_path: str | None = None,
    agent_sock: str | None = None,
) -> list[str]:
    """Build an argv-only `elysian-dev-env ssh` command (zero sudo, shell=False)."""
    if not dev_env_bin or _has_control_bytes(dev_env_bin):
        raise ValueError("invalid --dev-env-bin")
    argv = [dev_env_bin, "ssh"]
    if port is not None:
        if port < 1024 or port > 65535:
            raise ValueError("invalid --port: expected 1024..=65535")
        argv.extend(["--port", str(port)])
    if user is not None:
        if not USER_RE.match(user):
            raise ValueError("invalid --user")
        argv.extend(["--user", user])
    if key_path is not None:
        _check_no_symlinks(pathlib.Path(key_path), allow_missing_leaf=False)
        argv.extend(["--key-path", key_path])
    if agent_sock is not None:
        if (
            not agent_sock.startswith("/run/")
            or _has_control_bytes(agent_sock)
            or ".." in pathlib.PurePosixPath(agent_sock).parts
        ):
            raise ValueError("invalid --agent-sock")
        argv.extend(["--agent-sock", agent_sock])
    argv.extend(["--", remote_cmd])
    return argv


def default_runner(argv: list[str], env: dict[str, str], timeout: int) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        argv,
        shell=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        timeout=timeout,
        check=False,
    )


def parse_duration_ms(expr: str) -> float | None:
    """Parse systemd duration strings such as `1min 2.345s` or `412ms` into ms."""
    matches = TIME_TOKEN_RE.findall(expr)
    if not matches:
        return None
    total_ms = 0.0
    for raw_num, unit in matches:
        val = float(raw_num)
        if unit == "min":
            total_ms += val * 60_000.0
        elif unit == "s":
            total_ms += val * 1_000.0
        elif unit == "ms":
            total_ms += val
        elif unit == "us":
            total_ms += val / 1_000.0
    return round(total_ms, 3)


def parse_systemd_analyze(text: str) -> dict[str, Any]:
    stripped = text.strip()
    if not stripped or "PENDING_UNAVAILABLE" in stripped:
        return {"status": "PendingLive", "raw": None, "phases_ms": {}, "total_ms": None}
    first_line = stripped.splitlines()[0]
    phases: dict[str, float] = {}
    for label in ("firmware", "loader", "kernel", "initrd", "userspace"):
        match = re.search(rf"(\d+(?:\.\d+)?(?:min|ms|us|s)(?:\s+\d+(?:\.\d+)?(?:min|ms|us|s))?)\s*\({label}\)", first_line)
        if match:
            parsed = parse_duration_ms(match.group(1))
            if parsed is not None:
                phases[label] = parsed
    total_ms: float | None = None
    total_match = BOOT_TOTAL_RE.search(first_line)
    if total_match:
        total_ms = parse_duration_ms(total_match.group(1))
    return {
        "status": "ok" if (phases or total_ms is not None) else "PendingLive",
        "raw": first_line,
        "phases_ms": phases,
        "total_ms": total_ms,
    }


def parse_systemd_blame(text: str) -> list[dict[str, Any]]:
    units: list[dict[str, Any]] = []
    for line in text.splitlines():
        match = BLAME_LINE_RE.match(line)
        if not match:
            continue
        dur_ms = parse_duration_ms(match.group(1))
        if dur_ms is None:
            continue
        units.append({"unit": match.group(2), "duration_ms": dur_ms})
    return units


def parse_systemctl_failed(text: str, *, probe_failed: bool = False) -> dict[str, Any]:
    if probe_failed:
        return {"status": "error", "failed_count": None, "failed_units": []}
    stripped = text.strip()
    if "PENDING_UNAVAILABLE" in stripped:
        return {"status": "PendingLive", "failed_count": None, "failed_units": []}
    units: list[str] = []
    for line in stripped.splitlines():
        parts = line.split()
        if parts:
            units.append(parts[0])
    return {
        "status": "ok" if not units else "degraded",
        "failed_count": len(units),
        "failed_units": units,
    }


def parse_proc_meminfo(text: str) -> dict[str, int]:
    out: dict[str, int] = {}
    for line in text.splitlines():
        match = MEMINFO_RE.match(line)
        if match and match.group(1) in MEMINFO_KEYS:
            out[match.group(1)] = int(match.group(2))
    return out


def parse_proc_vmstat(text: str) -> dict[str, int]:
    out: dict[str, int] = {}
    for line in text.splitlines():
        match = KV_INT_RE.match(line)
        if match and match.group(1) in VMSTAT_KEYS:
            out[match.group(1)] = int(match.group(2))
    return out


def parse_proc_stat(text: str) -> dict[str, Any]:
    cpu_agg: dict[str, int] = {}
    scalars: dict[str, int] = {}
    for line in text.splitlines():
        parts = line.split()
        if not parts:
            continue
        if parts[0] == "cpu" and len(parts) >= 5:
            fields = ("user", "nice", "system", "idle", "iowait", "irq", "softirq", "steal")
            for idx, name in enumerate(fields, start=1):
                if idx < len(parts) and parts[idx].isdigit():
                    cpu_agg[name] = int(parts[idx])
        elif parts[0] == "intr" and len(parts) >= 2 and parts[1].isdigit():
            scalars["intr"] = int(parts[1])
        elif parts[0] in STAT_SCALAR_KEYS and len(parts) >= 2 and parts[1].isdigit():
            scalars[parts[0]] = int(parts[1])
    return {"cpu_jiffies": cpu_agg, "counters": scalars}


def parse_proc_mounts(text: str) -> dict[str, Any]:
    mounts: list[dict[str, Any]] = []
    ext4_count = 0
    ext4_ro_count = 0
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        dev, mnt, fstype, opts = parts[0], parts[1], parts[2], parts[3].split(",")
        read_only = "ro" in opts
        if fstype == "ext4":
            ext4_count += 1
            if read_only:
                ext4_ro_count += 1
        if fstype in ("ext4", "zfs", "vfat", "tmpfs", "proc", "sysfs", "devtmpfs"):
            mounts.append(
                {
                    "device": dev,
                    "mountpoint": mnt,
                    "fstype": fstype,
                    "read_only": read_only,
                }
            )
    return {
        "mount_count": len(mounts),
        "ext4_count": ext4_count,
        "ext4_ro_count": ext4_ro_count,
        "mounts": mounts,
    }


def parse_vfs_microbench(text: str) -> dict[str, Any]:
    stripped = text.strip()
    if not stripped or "PENDING_NO_PYTHON3" in stripped:
        return {"status": "PendingLive", "getpid_avg_ns": None, "stat_proc_avg_ns": None}
    try:
        parsed = json.loads(stripped.splitlines()[-1])
    except json.JSONDecodeError:
        return {"status": "error", "getpid_avg_ns": None, "stat_proc_avg_ns": None}
    if not isinstance(parsed, dict):
        return {"status": "error", "getpid_avg_ns": None, "stat_proc_avg_ns": None}
    return {
        "status": "ok",
        "getpid_avg_ns": parsed.get("getpid_avg_ns"),
        "stat_proc_avg_ns": parsed.get("stat_proc_avg_ns"),
    }


def parse_raw_snapshot(
    raw: dict[str, str],
    *,
    provenance: str,
    probe_errors: dict[str, str] | None = None,
) -> dict[str, Any]:
    uname_raw = raw.get("uname", "").strip()
    systemctl_failed = bool(probe_errors and "systemctl_failed" in probe_errors)
    return {
        "schema_version": SCHEMA_VERSION,
        "provenance": provenance,
        "status": "ok",
        "uname": uname_raw or None,
        "boot_timing": parse_systemd_analyze(raw.get("systemd_analyze", "")),
        "slowest_units": parse_systemd_blame(raw.get("systemd_blame", "")),
        "failed_services": parse_systemctl_failed(
            raw.get("systemctl_failed", ""),
            probe_failed=systemctl_failed,
        ),
        "meminfo_kb": parse_proc_meminfo(raw.get("proc_meminfo", "")),
        "vmstat": parse_proc_vmstat(raw.get("proc_vmstat", "")),
        "proc_stat": parse_proc_stat(raw.get("proc_stat", "")),
        "mounts": parse_proc_mounts(raw.get("proc_mounts", "")),
        "vfs_microbench": parse_vfs_microbench(raw.get("vfs_microbench", "")),
    }


def build_pending_report(*, provenance: str, status: str, reason: str | None = None) -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "provenance": provenance,
        "status": status,
        "reason": reason,
        "planned_commands": dict(PROBE_COMMANDS),
        "uname": None,
        "boot_timing": {"status": "PendingLive", "raw": None, "phases_ms": {}, "total_ms": None},
        "slowest_units": [],
        "failed_services": {"status": "PendingLive", "failed_count": None, "failed_units": []},
        "meminfo_kb": {},
        "vmstat": {},
        "proc_stat": {"cpu_jiffies": {}, "counters": {}},
        "mounts": {"mount_count": 0, "ext4_count": 0, "ext4_ro_count": 0, "mounts": []},
        "vfs_microbench": {"status": "PendingLive", "getpid_avg_ns": None, "stat_proc_avg_ns": None},
    }


def collect_live_profile(
    *,
    dev_env_bin: str,
    port: int | None,
    user: str | None,
    key_path: str | None,
    agent_sock: str | None,
    timeout: int,
    strict: bool,
    runner: RunnerFn = default_runner,
) -> tuple[dict[str, Any], int]:
    env = build_non_interactive_env(agent_sock)
    ping_argv = build_ssh_argv(
        f"echo {PING_MARKER}",
        dev_env_bin=dev_env_bin,
        port=port,
        user=user,
        key_path=key_path,
        agent_sock=agent_sock,
    )
    try:
        ping = runner(ping_argv, env, timeout)
    except (FileNotFoundError, OSError, subprocess.TimeoutExpired) as exc:
        report = build_pending_report(
            provenance="live_probe",
            status="unreachable",
            reason=f"L1 SSH probe failed: {exc}",
        )
        return report, (EXIT_ERROR if strict else EXIT_OK)

    ping_out = ping.stdout.decode("utf-8", errors="replace")
    if ping.returncode != 0 or PING_MARKER not in ping_out:
        err = ping.stderr.decode("utf-8", errors="replace").strip()[:240]
        report = build_pending_report(
            provenance="live_probe",
            status="unreachable",
            reason=f"L1 SSH unreachable (rc={ping.returncode}): {err or 'no ping marker'}",
        )
        return report, (EXIT_ERROR if strict else EXIT_OK)

    raw: dict[str, str] = {}
    errors: dict[str, str] = {}
    for key, cmd in PROBE_COMMANDS.items():
        argv = build_ssh_argv(
            cmd,
            dev_env_bin=dev_env_bin,
            port=port,
            user=user,
            key_path=key_path,
            agent_sock=agent_sock,
        )
        try:
            res = runner(argv, env, timeout)
        except (OSError, subprocess.TimeoutExpired) as exc:
            errors[key] = str(exc)
            raw[key] = ""
            continue
        if res.returncode == 0:
            raw[key] = res.stdout.decode("utf-8", errors="replace")
        else:
            errors[key] = f"rc={res.returncode}: {res.stderr.decode('utf-8', errors='replace').strip()[:160]}"
            raw[key] = ""

    report = parse_raw_snapshot(raw, provenance="live_probe", probe_errors=errors)
    if errors:
        report["probe_errors"] = errors
    return report, EXIT_OK


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# L1 Runtime Profile Report",
        "",
        f"- **Provenance**: `{report['provenance']}`",
        f"- **Status**: `{report['status']}`",
        f"- **Kernel**: `{report['uname'] or 'PendingLive'}`",
    ]
    if report.get("reason"):
        lines.append(f"- **Reason**: {report['reason']}")
    bt = report["boot_timing"]
    lines.extend(
        [
            "",
            "## Boot Timing (`systemd-analyze`)",
            "",
            f"- **Status**: `{bt['status']}`",
            f"- **Total (ms)**: `{bt['total_ms'] if bt['total_ms'] is not None else 'PendingLive'}`",
            "",
            "## Failed Services",
            "",
            f"- **Status**: `{report['failed_services']['status']}`",
            f"- **Failed count**: `{report['failed_services']['failed_count'] if report['failed_services']['failed_count'] is not None else 'PendingLive'}`",
            "",
            "## Mounts & ext4 Check",
            "",
            f"- **Tracked mounts**: `{report['mounts']['mount_count']}`",
            f"- **ext4 mounts**: `{report['mounts']['ext4_count']}` (`read_only={report['mounts']['ext4_ro_count']}`)",
            "",
            "## Syscall / VFS Micro-Latencies",
            "",
            f"- **Status**: `{report['vfs_microbench']['status']}`",
            f"- **getpid avg (ns)**: `{report['vfs_microbench']['getpid_avg_ns'] if report['vfs_microbench']['getpid_avg_ns'] is not None else 'PendingLive'}`",
            f"- **stat(/proc/self/stat) avg (ns)**: `{report['vfs_microbench']['stat_proc_avg_ns'] if report['vfs_microbench']['stat_proc_avg_ns'] is not None else 'PendingLive'}`",
        ]
    )
    return "\n".join(lines) + "\n"


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Zero-sudo L1 runtime profiler via elysian-dev-env ssh.")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true", help="Print planned read-only probes without SSH.")
    mode.add_argument("--offline-fixture", type=pathlib.Path, help="Parse a captured probe JSON fixture.")
    parser.add_argument("--dev-env-bin", default=DEFAULT_DEV_ENV_BIN)
    parser.add_argument("--port", type=int)
    parser.add_argument("--user")
    parser.add_argument("--key-path")
    parser.add_argument("--agent-sock")
    parser.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT_SECS)
    parser.add_argument("--strict", action="store_true", help="Exit 2 when L1 is unreachable.")
    parser.add_argument("--format", choices=("json", "markdown"), default="json")
    parser.add_argument("--output", type=pathlib.Path, help="Write report atomically (symlink-safe).")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None, *, runner: RunnerFn = default_runner) -> int:
    args = parse_args(argv)
    try:
        if args.dry_run:
            report = build_pending_report(provenance="dry_run", status="PendingLive")
            code = EXIT_OK
        elif args.offline_fixture is not None:
            raw_json = json.loads(_read_regular_text(args.offline_fixture))
            if not isinstance(raw_json, dict):
                raise ValueError("offline fixture must be a JSON object")
            report = parse_raw_snapshot({k: str(v) for k, v in raw_json.items()}, provenance="offline_fixture")
            code = EXIT_OK
        else:
            report, code = collect_live_profile(
                dev_env_bin=args.dev_env_bin,
                port=args.port,
                user=args.user,
                key_path=args.key_path,
                agent_sock=args.agent_sock,
                timeout=args.timeout,
                strict=args.strict,
                runner=runner,
            )

        rendered = (
            json.dumps(report, indent=2, sort_keys=False) + "\n"
            if args.format == "json"
            else render_markdown(report)
        )
        if args.output is not None:
            atomic_write_text(args.output, rendered)
        else:
            sys.stdout.write(rendered)
        return code
    except (SecurityError, ValueError, json.JSONDecodeError, OSError) as exc:
        sys.stderr.write(json.dumps({"status": "error", "error": str(exc)}) + "\n")
        return EXIT_ERROR


if __name__ == "__main__":
    raise SystemExit(main())

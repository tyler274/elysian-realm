#!/usr/bin/env python3
"""Self-contained in-guest KDE Plasma 6 Wayland desktop & crash audit probe (`DAB-698`).

Runs inside the booted installed guest VM (pure Python 3 stdlib, zero external
dependencies) and emits a strictly accounted JSON report verifying:
  1. `graphical_target`       - `graphical.target` active
  2. `sddm_service`           - `sddm.service` active
  3. `kde_session_processes`  - `kwin_wayland`, `plasmashell`, `pipewire`,
                                `wireplumber`, `xdg-desktop-portal-kde`, and
                                `NetworkManager` alive (non-zombie)
  4. `wayland_socket`         - `$XDG_RUNTIME_DIR/wayland-0` exists and is a Unix socket
  5. `launched_app_alive`     - optional `--app <name>` running and non-zombie
                                (reports `skipped` when `--app` is omitted)
  6. `failed_system_units`    - `systemctl --failed --no-legend` reports 0 failed units
  7. `failed_user_units`      - `systemctl --user -M <user>@ --failed --no-legend`
                                reports 0 failed units
  8. `coredumps`              - `coredumpctl list --no-legend` reports 0 coredumps
  9. `journal_errors`         - `journalctl -p err -b --no-pager` JSON dump + count
 10. `pipewire_audio_sink`    - `wpctl status` exposes at least one PipeWire audio sink

Strictly read-only with respect to host/guest state and block devices.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import pwd
import re
import stat
import subprocess
import sys
from typing import Any, Callable

SCHEMA = "elysian-kde-desktop-probe/v1"
VALID_STATUSES = frozenset({"pass", "fail", "skipped"})
REQUIRED_PROCESSES: tuple[str, ...] = (
    "kwin_wayland",
    "plasmashell",
    "pipewire",
    "wireplumber",
    "xdg-desktop-portal-kde",
    "NetworkManager",
)
EXPECTED_PROBES: tuple[str, ...] = (
    "graphical_target",
    "sddm_service",
    "kde_session_processes",
    "wayland_socket",
    "launched_app_alive",
    "failed_system_units",
    "failed_user_units",
    "coredumps",
    "journal_errors",
    "pipewire_audio_sink",
)

CmdRunner = Callable[[list[str], float, dict[str, str] | None], tuple[int, str, str]]
ProcessLister = Callable[[], list[dict[str, Any]]]
SocketChecker = Callable[[str], tuple[bool, str]]
UidResolver = Callable[[str], int | None]

_WPCTL_SINK_RE = re.compile(r"^[\s│├└─|*]*(\d+)\.\s+(.+?)(?:\s+\[.*\])?\s*$")


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _default_run_cmd(
    argv: list[str],
    timeout_sec: float = 15.0,
    extra_env: dict[str, str] | None = None,
) -> tuple[int, str, str]:
    env = None
    if extra_env:
        env = dict(os.environ)
        env.update(extra_env)
    try:
        proc = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=timeout_sec,
            check=False,
            env=env,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except FileNotFoundError:
        return 127, "", f"binary not found: {argv[0]}"
    except subprocess.TimeoutExpired:
        return 124, "", f"command timed out after {timeout_sec}s: {argv[0]}"
    except OSError as exc:
        return 126, "", str(exc)


def _default_list_processes() -> list[dict[str, Any]]:
    procs: list[dict[str, Any]] = []
    try:
        entries = sorted(os.listdir("/proc"))
    except OSError:
        return procs
    for entry in entries:
        if not entry.isdigit():
            continue
        pid = int(entry)
        base = Path("/proc") / entry
        try:
            comm = (base / "comm").read_text(encoding="utf-8", errors="replace").strip()
            stat_raw = (base / "stat").read_text(encoding="utf-8", errors="replace")
            close_idx = stat_raw.rfind(")")
            state = stat_raw[close_idx + 2 : close_idx + 3] if close_idx != -1 else "?"
            raw_cmd = (base / "cmdline").read_bytes()
            cmdline = [part.decode("utf-8", errors="replace") for part in raw_cmd.split(b"\x00") if part]
        except OSError:
            continue
        procs.append(
            {
                "pid": pid,
                "comm": comm,
                "state": state,
                "cmdline": cmdline,
            }
        )
    return procs


def _default_check_socket(path: str) -> tuple[bool, str]:
    try:
        st = os.stat(path)
    except FileNotFoundError:
        return False, f"socket missing: {path}"
    except OSError as exc:
        return False, f"stat failed for {path}: {exc}"
    if stat.S_ISSOCK(st.st_mode):
        return True, f"unix socket present: {path}"
    return False, f"path exists but is not a unix socket: {path}"


def _default_resolve_uid(username: str) -> int | None:
    try:
        return pwd.getpwnam(username).pw_uid
    except KeyError:
        return None


def _make_probe(
    name: str,
    status: str,
    detail: str,
    data: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "name": name,
        "status": status,
        "detail": detail,
        "data": data if data is not None else {},
    }


def _normalize_nixos_bin_name(raw_name: str) -> str:
    base = os.path.basename(raw_name)
    if base.startswith(".") and base.endswith("-wrapped"):
        return base[1 : -len("-wrapped")]
    return base


def _process_matches(proc: dict[str, Any], target: str) -> bool:
    """Match exact binary name or NixOS `.target-wrapped` (including 15-char comm truncation)."""
    target_lower = target.lower()
    comm = str(proc.get("comm", "")).strip()
    if comm:
        comm_lower = comm.lower()
        if comm_lower == target_lower:
            return True
        if len(target_lower) > 15 and comm_lower == target_lower[:15]:
            return True
        if comm_lower.startswith("."):
            stripped = comm_lower[1:]
            if stripped == f"{target_lower}-wrapped" or (
                len(f".{target_lower}-wrapped") > 15 and comm_lower == f".{target_lower}-wrapped"[:15]
            ):
                return True
    cmdline = proc.get("cmdline") or []
    for idx, arg in enumerate(cmdline[:2]):
        norm = _normalize_nixos_bin_name(str(arg)).lower()
        if norm == target_lower:
            return True
        # Handle interpreter/wrapper passing full target binary path as argv[1]
        if idx == 1 and f"/{target_lower}" in str(arg).lower():
            if os.path.basename(str(arg)).lower() in (target_lower, f".{target_lower}-wrapped"):
                return True
    return False


def _is_alive(proc: dict[str, Any]) -> bool:
    state = str(proc.get("state", "")).strip()
    return state not in {"Z", "X", "x"}


def _matching_live_pids(procs: list[dict[str, Any]], target: str) -> tuple[list[int], list[int]]:
    live: list[int] = []
    dead_or_zombie: list[int] = []
    for proc in procs:
        if not _process_matches(proc, target):
            continue
        pid = int(proc.get("pid", 0))
        if _is_alive(proc):
            live.append(pid)
        else:
            dead_or_zombie.append(pid)
    return sorted(live), sorted(dead_or_zombie)


def _probe_unit_active(run_cmd: CmdRunner, probe_name: str, unit: str) -> dict[str, Any]:
    rc, out, err = run_cmd(["systemctl", "is-active", unit], 15.0, None)
    if rc == 127:
        return _make_probe(probe_name, "skipped", "skipped:systemctl-binary-missing", {"unit": unit})
    state = (out or err).strip() or "unknown"
    if rc == 0 and state == "active":
        return _make_probe(probe_name, "pass", f"{unit} is active", {"unit": unit, "state": state})
    return _make_probe(
        probe_name,
        "fail",
        f"{unit} is not active (rc={rc}, state={state})",
        {"unit": unit, "state": state, "rc": rc},
    )


def _probe_kde_processes(list_procs: ProcessLister) -> dict[str, Any]:
    procs = list_procs()
    if not procs:
        return _make_probe(
            "kde_session_processes",
            "fail",
            "process list empty or /proc unreadable",
            {"required": list(REQUIRED_PROCESSES), "missing": list(REQUIRED_PROCESSES)},
        )
    found: dict[str, list[int]] = {}
    zombies: dict[str, list[int]] = {}
    missing: list[str] = []
    for name in REQUIRED_PROCESSES:
        live, dead = _matching_live_pids(procs, name)
        if live:
            found[name] = live
        else:
            missing.append(name)
        if dead:
            zombies[name] = dead
    data = {
        "required": list(REQUIRED_PROCESSES),
        "found": found,
        "missing": missing,
        "zombies": zombies,
    }
    if missing:
        return _make_probe(
            "kde_session_processes",
            "fail",
            f"missing live KDE/desktop process(es): {', '.join(missing)}",
            data,
        )
    if zombies:
        return _make_probe(
            "kde_session_processes",
            "fail",
            f"zombie/dead desktop process(es) detected: {', '.join(sorted(zombies))}",
            data,
        )
    return _make_probe(
        "kde_session_processes",
        "pass",
        f"all {len(REQUIRED_PROCESSES)} KDE/desktop processes running",
        data,
    )


def _probe_wayland_socket(
    username: str,
    runtime_dir: str | None,
    socket_name: str,
    check_socket: SocketChecker,
    resolve_uid: UidResolver,
) -> dict[str, Any]:
    if runtime_dir:
        base_dir = runtime_dir
    else:
        uid = resolve_uid(username)
        if uid is None:
            return _make_probe(
                "wayland_socket",
                "fail",
                f"user {username!r} not found while resolving XDG_RUNTIME_DIR",
                {"user": username},
            )
        base_dir = f"/run/user/{uid}"
    sock_path = os.path.join(base_dir, socket_name)
    ok, msg = check_socket(sock_path)
    return _make_probe(
        "wayland_socket",
        "pass" if ok else "fail",
        msg,
        {"user": username, "runtime_dir": base_dir, "socket_path": sock_path},
    )


def _probe_launched_app(list_procs: ProcessLister, app_name: str | None) -> dict[str, Any]:
    if not app_name:
        return _make_probe(
            "launched_app_alive",
            "skipped",
            "skipped:no-app-requested",
            {"app": None},
        )
    procs = list_procs()
    live, dead = _matching_live_pids(procs, app_name)
    data = {"app": app_name, "live_pids": live, "zombie_pids": dead}
    if live and not dead:
        return _make_probe(
            "launched_app_alive",
            "pass",
            f"launched app {app_name!r} alive (pids={live})",
            data,
        )
    if dead and not live:
        return _make_probe(
            "launched_app_alive",
            "fail",
            f"launched app {app_name!r} exited as zombie/dead (pids={dead})",
            data,
        )
    if live and dead:
        return _make_probe(
            "launched_app_alive",
            "fail",
            f"launched app {app_name!r} has zombie/dead instance(s) (live={live}, zombie={dead})",
            data,
        )
    return _make_probe(
        "launched_app_alive",
        "fail",
        f"launched app {app_name!r} is not running",
        data,
    )


def _parse_unit_lines(stdout: str) -> list[str]:
    units: list[str] = []
    for line in stdout.splitlines():
        cleaned = line.strip()
        if not cleaned:
            continue
        units.append(cleaned)
    return units


def _probe_failed_system_units(run_cmd: CmdRunner) -> dict[str, Any]:
    rc, out, err = run_cmd(["systemctl", "--failed", "--no-legend"], 15.0, None)
    if rc == 127:
        return _make_probe("failed_system_units", "skipped", "skipped:systemctl-binary-missing")
    if rc != 0:
        return _make_probe(
            "failed_system_units",
            "fail",
            f"systemctl --failed returned rc={rc}: {(err or out).strip()}",
            {"rc": rc},
        )
    failed = _parse_unit_lines(out)
    data = {"failed_count": len(failed), "failed_units": failed}
    if failed:
        return _make_probe(
            "failed_system_units",
            "fail",
            f"{len(failed)} failed system unit(s)",
            data,
        )
    return _make_probe("failed_system_units", "pass", "0 failed system units", data)


def _probe_failed_user_units(run_cmd: CmdRunner, username: str) -> dict[str, Any]:
    rc, out, err = run_cmd(
        ["systemctl", "--user", "-M", f"{username}@", "--failed", "--no-legend"],
        15.0,
        None,
    )
    if rc == 127:
        return _make_probe("failed_user_units", "skipped", "skipped:systemctl-binary-missing")
    if rc != 0:
        return _make_probe(
            "failed_user_units",
            "fail",
            f"systemctl --user -M {username}@ --failed returned rc={rc}: {(err or out).strip()}",
            {"user": username, "rc": rc},
        )
    failed = _parse_unit_lines(out)
    data = {"user": username, "failed_count": len(failed), "failed_units": failed}
    if failed:
        return _make_probe(
            "failed_user_units",
            "fail",
            f"{len(failed)} failed user unit(s) for {username}",
            data,
        )
    return _make_probe("failed_user_units", "pass", f"0 failed user units for {username}", data)


def _probe_coredumps(run_cmd: CmdRunner) -> dict[str, Any]:
    rc, out, err = run_cmd(["coredumpctl", "list", "--no-legend"], 15.0, None)
    if rc == 127:
        return _make_probe("coredumps", "skipped", "skipped:coredumpctl-binary-missing")
    combined_lower = f"{out}\n{err}".lower()
    if rc == 1 and "no coredumps found" in combined_lower:
        return _make_probe(
            "coredumps",
            "pass",
            "0 coredumps",
            {"coredump_count": 0, "coredumps": []},
        )
    if rc != 0:
        return _make_probe(
            "coredumps",
            "fail",
            f"coredumpctl list failed (rc={rc}): {(err or out).strip()}",
            {"rc": rc},
        )
    dumps = [line.strip() for line in out.splitlines() if line.strip() and "no coredumps found" not in line.lower()]
    data = {"coredump_count": len(dumps), "coredumps": dumps}
    if dumps:
        return _make_probe("coredumps", "fail", f"{len(dumps)} coredump(s) recorded", data)
    return _make_probe("coredumps", "pass", "0 coredumps", data)


_BENIGN_DBUS_DUP_RE = re.compile(
    r"dbus-broker-launch\[\d+\]: Ignoring duplicate name '[^']+' in service file '/nix/store/[^']+'"
)


def _probe_journal_errors(run_cmd: CmdRunner, max_lines: int = 200) -> dict[str, Any]:
    rc, out, err = run_cmd(["journalctl", "-p", "err", "-b", "--no-pager"], 20.0, None)
    if rc == 127:
        return _make_probe("journal_errors", "skipped", "skipped:journalctl-binary-missing")
    if rc != 0:
        return _make_probe(
            "journal_errors",
            "fail",
            f"journalctl -p err -b failed (rc={rc}): {(err or out).strip()}",
            {"rc": rc},
        )
    lines: list[str] = []
    real_lines: list[str] = []
    benign_dbus_dup = 0
    for raw in out.splitlines():
        stripped = raw.strip()
        if not stripped or stripped == "-- No entries --" or stripped.startswith("-- Journal begins"):
            continue
        lines.append(stripped)
        if _BENIGN_DBUS_DUP_RE.search(stripped):
            benign_dbus_dup += 1
        else:
            real_lines.append(stripped)
    truncated = len(lines) > max_lines
    data = {
        "error_count": len(lines),
        "real_error_count": len(real_lines),
        "benign_dbus_duplicate_count": benign_dbus_dup,
        "truncated": truncated,
        "errors": lines[:max_lines],
        "real_errors": real_lines[:max_lines],
    }
    if real_lines:
        return _make_probe(
            "journal_errors",
            "fail",
            f"{len(real_lines)} real journal error line(s) at priority err ({benign_dbus_dup} benign dbus-broker duplicate-name lines)",
            data,
        )
    if benign_dbus_dup:
        return _make_probe(
            "journal_errors",
            "pass",
            f"0 real journal errors ({benign_dbus_dup} benign dbus-broker duplicate-name lines)",
            data,
        )
    return _make_probe("journal_errors", "pass", "0 journal error lines at priority err", data)


def _parse_wpctl_sinks(stdout: str) -> list[dict[str, Any]]:
    sinks: list[dict[str, Any]] = []
    in_audio = False
    in_sinks = False
    for raw in stdout.splitlines():
        stripped = raw.strip()
        if stripped == "Audio":
            in_audio = True
            in_sinks = False
            continue
        if in_audio and stripped in {"Video", "Settings"}:
            in_audio = False
            in_sinks = False
            continue
        if not in_audio:
            continue
        if "Sinks:" in stripped:
            in_sinks = True
            continue
        if in_sinks and ("Sources:" in stripped or "Filters:" in stripped or "Streams:" in stripped):
            in_sinks = False
            continue
        if in_sinks:
            # Blank separator line ends the Sinks subsection
            if not re.sub(r"[\s│├└─|]", "", raw):
                in_sinks = False
                continue
            m = _WPCTL_SINK_RE.match(raw)
            if m:
                sinks.append(
                    {
                        "id": int(m.group(1)),
                        "name": m.group(2).strip(),
                        "default": "*" in raw,
                    }
                )
    return sinks


def _probe_pipewire_audio_sink(
    run_cmd: CmdRunner,
    username: str,
    runtime_dir: str | None,
    resolve_uid: UidResolver,
) -> dict[str, Any]:
    extra_env: dict[str, str] = {}
    if runtime_dir:
        extra_env["XDG_RUNTIME_DIR"] = runtime_dir
    else:
        uid = resolve_uid(username)
        if uid is not None:
            extra_env["XDG_RUNTIME_DIR"] = f"/run/user/{uid}"
    rc, out, err = run_cmd(["wpctl", "status"], 15.0, extra_env or None)
    if rc != 0 and os.geteuid() == 0 and username and "XDG_RUNTIME_DIR" in extra_env:
        # PipeWire socket belongs to the logged-in desktop user; query as that user.
        rc_u, out_u, err_u = run_cmd(
            [
                "runuser",
                "-u",
                username,
                "--",
                "env",
                f"XDG_RUNTIME_DIR={extra_env['XDG_RUNTIME_DIR']}",
                "wpctl",
                "status",
            ],
            15.0,
            None,
        )
        if rc_u != 127:
            rc, out, err = rc_u, out_u, err_u
    if rc == 127:
        return _make_probe("pipewire_audio_sink", "skipped", "skipped:wpctl-binary-missing")
    if rc != 0:
        return _make_probe(
            "pipewire_audio_sink",
            "fail",
            f"wpctl status failed (rc={rc}): {(err or out).strip()}",
            {"rc": rc},
        )
    sinks = _parse_wpctl_sinks(out)
    has_default = any(s["default"] for s in sinks)
    data = {
        "sink_count": len(sinks),
        "has_default_sink": has_default,
        "sinks": sinks,
    }
    if not sinks:
        return _make_probe(
            "pipewire_audio_sink",
            "fail",
            "no PipeWire audio sinks reported by wpctl status",
            data,
        )
    return _make_probe(
        "pipewire_audio_sink",
        "pass",
        f"{len(sinks)} PipeWire audio sink(s) present (default={has_default})",
        data,
    )


def _compute_counts_and_overall(
    checks: list[dict[str, Any]],
) -> tuple[dict[str, int], bool, dict[str, Any]]:
    counts = {"pass": 0, "fail": 0, "skip": 0, "total": len(checks)}
    seen: set[str] = set()
    invalid = 0
    for c in checks:
        name = c.get("name")
        status = c.get("status")
        if not isinstance(name, str) or name not in EXPECTED_PROBES or name in seen:
            invalid += 1
        else:
            seen.add(name)
        if status == "pass":
            counts["pass"] += 1
        elif status == "fail":
            counts["fail"] += 1
        elif status == "skipped":
            counts["skip"] += 1
        else:
            invalid += 1
    accounting_ok = (
        invalid == 0
        and len(checks) == len(EXPECTED_PROBES)
        and seen == set(EXPECTED_PROBES)
        and (counts["pass"] + counts["fail"] + counts["skip"]) == counts["total"]
    )
    if counts["fail"] > 0 or not accounting_ok:
        overall = {"verdict": "fail", "exit_code": 1}
    elif counts["skip"] > 0:
        overall = {"verdict": "incomplete", "exit_code": 2}
    else:
        overall = {"verdict": "pass", "exit_code": 0}
    return counts, accounting_ok, overall


def _probe_display_manager_service(run_cmd: CmdRunner) -> dict[str, Any]:
    """Accept `sddm.service` or NixOS's `display-manager.service` alias."""
    res = _probe_unit_active(run_cmd, "sddm_service", "sddm.service")
    if res["status"] == "pass" or res["status"] == "skipped":
        return res
    alt = _probe_unit_active(run_cmd, "sddm_service", "display-manager.service")
    if alt["status"] == "pass":
        return alt
    return res


def run_kde_probe(
    *,
    user: str = "elysian",
    runtime_dir: str | None = None,
    wayland_socket_name: str = "wayland-0",
    launched_app: str | None = None,
    run_cmd: CmdRunner = _default_run_cmd,
    list_procs: ProcessLister = _default_list_processes,
    check_socket: SocketChecker = _default_check_socket,
    resolve_uid: UidResolver = _default_resolve_uid,
) -> dict[str, Any]:
    """Run all 10 read-only KDE Plasma 6 desktop and crash-audit checks."""
    checks = [
        _probe_unit_active(run_cmd, "graphical_target", "graphical.target"),
        _probe_display_manager_service(run_cmd),
        _probe_kde_processes(list_procs),
        _probe_wayland_socket(user, runtime_dir, wayland_socket_name, check_socket, resolve_uid),
        _probe_launched_app(list_procs, launched_app),
        _probe_failed_system_units(run_cmd),
        _probe_failed_user_units(run_cmd, user),
        _probe_coredumps(run_cmd),
        _probe_journal_errors(run_cmd),
        _probe_pipewire_audio_sink(run_cmd, user, runtime_dir, resolve_uid),
    ]
    by_name = {c["name"]: c for c in checks}
    counts, accounting_ok, overall = _compute_counts_and_overall(checks)
    return {
        "schema": SCHEMA,
        "read_only": True,
        "user": user,
        "launched_app": launched_app,
        "failed_system_units": list(by_name["failed_system_units"]["data"].get("failed_units", [])),
        "failed_user_units": list(by_name["failed_user_units"]["data"].get("failed_units", [])),
        "coredumps": list(by_name["coredumps"]["data"].get("coredumps", [])),
        "journal_err_lines": list(by_name["journal_errors"]["data"].get("errors", [])),
        "audio_sinks": list(by_name["pipewire_audio_sink"]["data"].get("sinks", [])),
        "checks": checks,
        "counts": counts,
        "accounting_ok": accounting_ok,
        "overall": overall,
    }


def validate_kde_probe_report(report: Any) -> list[str]:
    """Validate a KDE desktop probe JSON report fail-closed."""
    errors: list[str] = []
    if not isinstance(report, dict):
        return ["report must be a JSON object"]
    if report.get("schema") != SCHEMA:
        errors.append(f"unexpected schema: {report.get('schema')!r}")
    if report.get("read_only") is not True:
        errors.append("read_only must be true")
    for list_key in (
        "failed_system_units",
        "failed_user_units",
        "coredumps",
        "journal_err_lines",
        "audio_sinks",
    ):
        if not isinstance(report.get(list_key), list):
            errors.append(f"{list_key} must be a list")
    checks = report.get("checks")
    if not isinstance(checks, list):
        return [*errors, "checks must be a list"]
    seen: set[str] = set()
    computed = {"pass": 0, "fail": 0, "skip": 0, "total": 0}
    for idx, c in enumerate(checks):
        if not isinstance(c, dict):
            errors.append(f"checks[{idx}] must be an object")
            continue
        name = c.get("name")
        status = c.get("status")
        if not isinstance(name, str) or name not in EXPECTED_PROBES:
            errors.append(f"checks[{idx}].name invalid: {name!r}")
        elif name in seen:
            errors.append(f"duplicate check name: {name}")
        else:
            seen.add(name)
        if status not in VALID_STATUSES:
            errors.append(f"checks[{idx}].status invalid: {status!r}")
        else:
            key = "skip" if status == "skipped" else status
            computed[key] += 1
        computed["total"] += 1
    if seen != set(EXPECTED_PROBES):
        missing = sorted(set(EXPECTED_PROBES) - seen)
        errors.append(f"missing checks: {missing}")

    expected_accounting_ok = len(errors) == 0 or (
        seen == set(EXPECTED_PROBES)
        and len(checks) == len(EXPECTED_PROBES)
        and (computed["pass"] + computed["fail"] + computed["skip"]) == computed["total"]
    )
    if report.get("accounting_ok") is not expected_accounting_ok:
        errors.append(
            f"accounting_ok mismatch: got {report.get('accounting_ok')!r}, expected {expected_accounting_ok!r}"
        )

    counts = report.get("counts")
    if not isinstance(counts, dict):
        errors.append("counts must be an object")
    else:
        for key in ("pass", "fail", "skip", "total"):
            val = counts.get(key)
            if not _is_strict_int(val):
                errors.append(f"counts.{key} must be a strict int (not bool)")
            elif val != computed[key]:
                errors.append(f"counts.{key} mismatch: got {val}, expected {computed[key]}")

    overall = report.get("overall")
    if not isinstance(overall, dict):
        errors.append("overall must be an object")
    else:
        if computed["fail"] > 0 or len(checks) != len(EXPECTED_PROBES):
            expected_overall = {"verdict": "fail", "exit_code": 1}
        elif computed["skip"] > 0:
            expected_overall = {"verdict": "incomplete", "exit_code": 2}
        else:
            expected_overall = {"verdict": "pass", "exit_code": 0}
        if not _is_strict_int(overall.get("exit_code")):
            errors.append("overall.exit_code must be a strict int (not bool)")
        if overall != expected_overall:
            errors.append(f"overall mismatch: got {overall!r}, expected {expected_overall!r}")
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Read-only in-guest KDE Plasma 6 Wayland desktop & crash audit probe"
    )
    parser.add_argument("--user", default="elysian", help="Desktop session user (default: elysian)")
    parser.add_argument("--runtime-dir", default=None, help="Override XDG_RUNTIME_DIR")
    parser.add_argument("--wayland-socket", default="wayland-0", help="Wayland socket name (default: wayland-0)")
    parser.add_argument(
        "--launch-app",
        "--app",
        dest="launch_app",
        default=None,
        help="Launched KDE Wayland app name to verify alive (e.g. konsole)",
    )
    parser.add_argument("--out", default=None, help="Optional JSON output file path")
    parser.add_argument("--quiet", action="store_true", help="Suppress stdout JSON")
    args = parser.parse_args(argv)

    report = run_kde_probe(
        user=args.user,
        runtime_dir=args.runtime_dir,
        wayland_socket_name=args.wayland_socket,
        launched_app=args.launch_app,
    )
    text = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(text, encoding="utf-8")
    if not args.quiet:
        sys.stdout.write(text)
    return int(report["overall"]["exit_code"])


if __name__ == "__main__":
    raise SystemExit(main())

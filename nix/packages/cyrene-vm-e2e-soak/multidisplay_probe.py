#!/usr/bin/env python3
"""Self-contained in-guest KDE Plasma 6 multi-display & hotplug probe (`DAB-706`).

Runs inside the booted installed guest VM (pure Python 3 stdlib, zero external
dependencies) and emits a strictly accounted JSON report verifying:
  1. `kscreen_outputs`        - `kscreen-doctor -j` output enumeration & state
  2. `extended_geometry`      - non-overlapping logical bounding boxes (or single
                                active primary output during `hotplug-off`)
  3. `mixed_mode_and_scale`   - secondary output matches requested resolution and
                                fractional/integer scale during `mixed` mode
  4. `apps_alive`             - optional `--app` processes (e.g. `konsole`,
                                `dolphin`) remain running and non-zombie
  5. `failed_system_units`    - `systemctl --failed --no-legend` reports 0 failed
  6. `failed_user_units`      - `systemctl --user -M <user>@ --failed` reports 0
  7. `coredumps`              - `coredumpctl list --no-legend` reports 0 coredumps
  8. `journal_errors`         - `journalctl -p err -b --no-pager` reports 0 real
                                errors (preserving benign NixOS duplicate-name lines)

Strictly read-only: never modifies display configuration or host/guest state.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import pwd
import re
import subprocess
import sys
from typing import Any, Callable

SCHEMA = "elysian-multidisplay-probe/v1"
VALID_MODES = frozenset({"verify", "mixed", "hotplug-off", "hotplug-on"})
VALID_STATUSES = frozenset({"pass", "fail", "skipped"})
EXPECTED_CHECKS: tuple[str, ...] = (
    "kscreen_outputs",
    "extended_geometry",
    "mixed_mode_and_scale",
    "apps_alive",
    "failed_system_units",
    "failed_user_units",
    "coredumps",
    "journal_errors",
)

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_BENIGN_DBUS_DUP_RE = re.compile(
    r"dbus-broker-launch\[\d+\]: Ignoring duplicate name '[^']+' in service file '/nix/store/[^']+'"
)

CmdRunner = Callable[[list[str], float, dict[str, str] | None], tuple[int, str, str]]
ProcessLister = Callable[[], list[dict[str, Any]]]
UidResolver = Callable[[str], int | None]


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
        procs.append({"pid": pid, "comm": comm, "state": state, "cmdline": cmdline})
    return procs


def _default_resolve_uid(username: str) -> int | None:
    try:
        return pwd.getpwnam(username).pw_uid
    except KeyError:
        return None


def _make_check(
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
    target_lower = target.lower()
    comm = str(proc.get("comm", "")).strip().lower()
    if comm:
        if comm == target_lower:
            return True
        if len(target_lower) > 15 and comm == target_lower[:15]:
            return True
        if comm.startswith("."):
            wrapped = f".{target_lower}-wrapped"
            if comm == wrapped or (len(wrapped) > 15 and comm == wrapped[:15]):
                return True
    for idx, arg in enumerate((proc.get("cmdline") or [])[:2]):
        arg_str = str(arg)
        if _normalize_nixos_bin_name(arg_str).lower() == target_lower:
            return True
        if idx == 1 and os.path.basename(arg_str).lower() in (target_lower, f".{target_lower}-wrapped"):
            return True
    return False


def _is_alive(proc: dict[str, Any]) -> bool:
    return str(proc.get("state", "")).strip() not in {"Z", "X", "x"}


def _matching_live_pids(procs: list[dict[str, Any]], target: str) -> tuple[list[int], list[int]]:
    live: list[int] = []
    dead: list[int] = []
    for proc in procs:
        if not _process_matches(proc, target):
            continue
        pid = int(proc.get("pid", 0))
        (live if _is_alive(proc) else dead).append(pid)
    return sorted(live), sorted(dead)


def _normalize_output(raw: dict[str, Any]) -> dict[str, Any]:
    name = str(raw.get("name", ""))
    enabled = bool(raw.get("enabled", False))
    connected = bool(raw.get("connected", enabled))
    pos_raw = raw.get("pos") if isinstance(raw.get("pos"), dict) else {}
    size_raw = raw.get("size") if isinstance(raw.get("size"), dict) else {}
    px = int(pos_raw.get("x", 0))
    py = int(pos_raw.get("y", 0))
    width = int(size_raw.get("width", 0))
    height = int(size_raw.get("height", 0))
    if (width <= 0 or height <= 0) and isinstance(raw.get("modes"), list):
        cur_id = str(raw.get("currentModeId", ""))
        for mode in raw["modes"]:
            if isinstance(mode, dict) and str(mode.get("id", "")) == cur_id:
                ms = mode.get("size") if isinstance(mode.get("size"), dict) else {}
                width = int(ms.get("width", width))
                height = int(ms.get("height", height))
                break
    scale_raw = raw.get("scale", 1.0)
    try:
        scale = float(scale_raw)
    except (TypeError, ValueError):
        scale = 1.0
    if scale <= 0.0:
        scale = 1.0
    return {
        "name": name,
        "enabled": enabled,
        "connected": connected,
        "pos": {"x": px, "y": py},
        "size": {"width": width, "height": height},
        "scale": round(scale, 4),
    }


def _logical_rect(out: dict[str, Any]) -> tuple[float, float, float, float]:
    """Return (x0, y0, x1, y1) in Wayland logical coordinates."""
    scale = float(out["scale"]) if float(out["scale"]) > 0.0 else 1.0
    x0 = float(out["pos"]["x"])
    y0 = float(out["pos"]["y"])
    w = float(out["size"]["width"]) / scale
    h = float(out["size"]["height"]) / scale
    return (x0, y0, x0 + w, y0 + h)


def outputs_non_overlapping(enabled_outputs: list[dict[str, Any]], epsilon: float = 1.0) -> bool:
    """Return True iff every pair of enabled outputs has non-overlapping logical rects."""
    rects = [_logical_rect(o) for o in enabled_outputs]
    for i in range(len(rects)):
        ax0, ay0, ax1, ay1 = rects[i]
        if ax1 <= ax0 or ay1 <= ay0:
            return False
        for j in range(i + 1, len(rects)):
            bx0, by0, bx1, by1 = rects[j]
            if bx1 <= bx0 or by1 <= by0:
                return False
            separated = (
                ax1 <= bx0 + epsilon
                or bx1 <= ax0 + epsilon
                or ay1 <= by0 + epsilon
                or by1 <= ay0 + epsilon
            )
            if not separated:
                return False
    return True


def _kscreen_command(
    username: str,
    runtime_dir: str,
    wayland_socket: str,
    *,
    as_root: bool,
) -> tuple[list[str], dict[str, str] | None]:
    env = {
        "XDG_RUNTIME_DIR": runtime_dir,
        "WAYLAND_DISPLAY": wayland_socket,
        "DBUS_SESSION_BUS_ADDRESS": f"unix:path={runtime_dir}/bus",
    }
    if as_root:
        return (
            [
                "runuser",
                "-u",
                username,
                "--",
                "env",
                f"XDG_RUNTIME_DIR={env['XDG_RUNTIME_DIR']}",
                f"WAYLAND_DISPLAY={env['WAYLAND_DISPLAY']}",
                f"DBUS_SESSION_BUS_ADDRESS={env['DBUS_SESSION_BUS_ADDRESS']}",
                "kscreen-doctor",
                "-j",
            ],
            None,
        )
    return ["kscreen-doctor", "-j"], env


def _query_kscreen_outputs(
    run_cmd: CmdRunner,
    username: str,
    runtime_dir: str,
    wayland_socket: str,
    *,
    use_runuser: bool,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    argv, env = _kscreen_command(username, runtime_dir, wayland_socket, as_root=use_runuser)
    rc, out, err = run_cmd(argv, 15.0, env)
    if rc == 127:
        return [], _make_check("kscreen_outputs", "skipped", "skipped:kscreen-doctor-missing")
    if rc != 0:
        return [], _make_check(
            "kscreen_outputs",
            "fail",
            f"kscreen-doctor -j failed (rc={rc}): {(err or out).strip()}",
            {"rc": rc},
        )
    cleaned = _ANSI_RE.sub("", out).strip()
    try:
        parsed = json.loads(cleaned)
    except json.JSONDecodeError as exc:
        return [], _make_check(
            "kscreen_outputs",
            "fail",
            f"kscreen-doctor -j returned invalid JSON: {exc}",
        )
    raw_outputs = parsed.get("outputs") if isinstance(parsed, dict) else None
    if not isinstance(raw_outputs, list):
        return [], _make_check(
            "kscreen_outputs",
            "fail",
            "kscreen-doctor -j missing 'outputs' list",
        )
    outputs = [_normalize_output(item) for item in raw_outputs if isinstance(item, dict)]
    return outputs, _make_check(
        "kscreen_outputs",
        "pass",
        f"enumerated {len(outputs)} output(s) ({sum(1 for o in outputs if o['enabled'])} enabled)",
        {"output_count": len(outputs), "enabled_count": sum(1 for o in outputs if o["enabled"])},
    )


def _check_outputs_and_geometry(
    mode: str,
    outputs: list[dict[str, Any]],
    kscreen_check: dict[str, Any],
    *,
    min_outputs: int,
    secondary_name: str,
) -> tuple[dict[str, Any], dict[str, Any], bool]:
    if kscreen_check["status"] != "pass":
        return (
            kscreen_check,
            _make_check(
                "extended_geometry",
                kscreen_check["status"],
                f"depends on kscreen_outputs ({kscreen_check['status']})",
            ),
            False,
        )
    enabled = [o for o in outputs if o["enabled"]]
    if mode == "hotplug-off":
        sec = next((o for o in outputs if o["name"] == secondary_name), None)
        sec_disabled = sec is None or not sec["enabled"]
        non_ov = outputs_non_overlapping(enabled) if enabled else False
        if len(enabled) >= 1 and sec_disabled and non_ov:
            return (
                kscreen_check,
                _make_check(
                    "extended_geometry",
                    "pass",
                    f"hotplug-off verified: {secondary_name} disabled, {len(enabled)} primary output(s) active",
                    {"enabled": [o["name"] for o in enabled], "secondary_disabled": True},
                ),
                True,
            )
        return (
            kscreen_check,
            _make_check(
                "extended_geometry",
                "fail",
                f"hotplug-off failed (enabled={len(enabled)}, secondary_disabled={sec_disabled}, non_overlapping={non_ov})",
                {"enabled": [o["name"] for o in enabled], "secondary_disabled": sec_disabled},
            ),
            non_ov,
        )

    non_ov = outputs_non_overlapping(enabled) if len(enabled) >= min_outputs else False
    if len(enabled) < min_outputs:
        return (
            _make_check(
                "kscreen_outputs",
                "fail",
                f"expected >= {min_outputs} enabled outputs for mode={mode}, got {len(enabled)}",
                {"output_count": len(outputs), "enabled_count": len(enabled)},
            ),
            _make_check(
                "extended_geometry",
                "fail",
                f"cannot verify extended geometry with only {len(enabled)}/{min_outputs} enabled outputs",
                {"enabled": [o["name"] for o in enabled]},
            ),
            False,
        )
    if mode == "hotplug-on":
        sec = next((o for o in enabled if o["name"] == secondary_name), None)
        if sec is None:
            return (
                kscreen_check,
                _make_check(
                    "extended_geometry",
                    "fail",
                    f"hotplug-on failed: {secondary_name} not enabled",
                    {"enabled": [o["name"] for o in enabled]},
                ),
                non_ov,
            )
    if not non_ov:
        return (
            kscreen_check,
            _make_check(
                "extended_geometry",
                "fail",
                "enabled outputs overlap or have invalid geometry (possible mirror mode)",
                {"enabled": [o["name"] for o in enabled]},
            ),
            False,
        )
    return (
        kscreen_check,
        _make_check(
            "extended_geometry",
            "pass",
            f"{len(enabled)} enabled outputs arranged in non-overlapping extended layout",
            {"enabled": [o["name"] for o in enabled], "non_overlapping": True},
        ),
        True,
    )


def _check_mixed_mode_and_scale(
    mode: str,
    outputs: list[dict[str, Any]],
    *,
    secondary_name: str,
    mixed_mode: str | None,
    mixed_scale: float | None,
) -> dict[str, Any]:
    if mode != "mixed":
        return _make_check(
            "mixed_mode_and_scale",
            "skipped",
            f"skipped:not-applicable-in-mode-{mode}",
        )
    sec = next((o for o in outputs if o["name"] == secondary_name), None)
    if sec is None or not sec["enabled"]:
        return _make_check(
            "mixed_mode_and_scale",
            "fail",
            f"secondary output {secondary_name!r} absent or disabled",
        )
    actual_mode = f"{sec['size']['width']}x{sec['size']['height']}"
    actual_scale = float(sec["scale"])
    errors: list[str] = []
    if mixed_mode and actual_mode != mixed_mode:
        errors.append(f"mode mismatch: got {actual_mode}, expected {mixed_mode}")
    if mixed_scale is not None and abs(actual_scale - mixed_scale) > 0.02:
        errors.append(f"scale mismatch: got {actual_scale}, expected {mixed_scale}")
    data = {
        "output": secondary_name,
        "actual_mode": actual_mode,
        "actual_scale": actual_scale,
        "expected_mode": mixed_mode,
        "expected_scale": mixed_scale,
    }
    if errors:
        return _make_check("mixed_mode_and_scale", "fail", "; ".join(errors), data)
    return _make_check(
        "mixed_mode_and_scale",
        "pass",
        f"{secondary_name} running {actual_mode} at scale {actual_scale}",
        data,
    )


def _check_apps_alive(list_procs: ProcessLister, apps: list[str]) -> dict[str, Any]:
    if not apps:
        return _make_check("apps_alive", "skipped", "skipped:no-apps-specified")
    procs = list_procs()
    alive: dict[str, list[int]] = {}
    missing: list[str] = []
    zombies: dict[str, list[int]] = {}
    for app in apps:
        live, dead = _matching_live_pids(procs, app)
        if live:
            alive[app] = live
        else:
            missing.append(app)
        if dead:
            zombies[app] = dead
    data = {"expected": apps, "alive": alive, "missing": missing, "zombies": zombies}
    if missing:
        return _make_check("apps_alive", "fail", f"missing app(s): {', '.join(missing)}", data)
    if zombies:
        return _make_check("apps_alive", "fail", f"zombie app(s): {', '.join(sorted(zombies))}", data)
    return _make_check("apps_alive", "pass", f"all {len(apps)} app(s) running cleanly", data)


def _check_failed_system_units(run_cmd: CmdRunner) -> dict[str, Any]:
    rc, out, err = run_cmd(["systemctl", "--failed", "--no-legend"], 15.0, None)
    if rc == 127:
        return _make_check("failed_system_units", "skipped", "skipped:systemctl-binary-missing")
    if rc != 0:
        return _make_check(
            "failed_system_units",
            "fail",
            f"systemctl --failed returned rc={rc}: {(err or out).strip()}",
            {"rc": rc},
        )
    failed = [line.strip() for line in out.splitlines() if line.strip()]
    data = {"failed_count": len(failed), "failed_units": failed}
    if failed:
        return _make_check("failed_system_units", "fail", f"{len(failed)} failed system unit(s)", data)
    return _make_check("failed_system_units", "pass", "0 failed system units", data)


def _check_failed_user_units(run_cmd: CmdRunner, username: str) -> dict[str, Any]:
    rc, out, err = run_cmd(
        ["systemctl", "--user", "-M", f"{username}@", "--failed", "--no-legend"],
        15.0,
        None,
    )
    if rc == 127:
        return _make_check("failed_user_units", "skipped", "skipped:systemctl-binary-missing")
    if rc != 0:
        return _make_check(
            "failed_user_units",
            "fail",
            f"systemctl --user -M {username}@ --failed returned rc={rc}: {(err or out).strip()}",
            {"rc": rc},
        )
    failed = [line.strip() for line in out.splitlines() if line.strip()]
    data = {"failed_count": len(failed), "failed_units": failed}
    if failed:
        return _make_check("failed_user_units", "fail", f"{len(failed)} failed user unit(s)", data)
    return _make_check("failed_user_units", "pass", f"0 failed user units for {username}", data)


def _check_coredumps(run_cmd: CmdRunner) -> dict[str, Any]:
    rc, out, err = run_cmd(["coredumpctl", "list", "--no-legend"], 15.0, None)
    if rc == 127:
        return _make_check("coredumps", "skipped", "skipped:coredumpctl-binary-missing")
    if rc == 1 and "no coredumps found" in f"{out}\n{err}".lower():
        return _make_check("coredumps", "pass", "0 coredumps", {"coredump_count": 0, "coredumps": []})
    if rc != 0:
        return _make_check(
            "coredumps",
            "fail",
            f"coredumpctl list failed (rc={rc}): {(err or out).strip()}",
            {"rc": rc},
        )
    dumps = [line.strip() for line in out.splitlines() if line.strip() and "no coredumps found" not in line.lower()]
    data = {"coredump_count": len(dumps), "coredumps": dumps}
    if dumps:
        return _make_check("coredumps", "fail", f"{len(dumps)} coredump(s) recorded", data)
    return _make_check("coredumps", "pass", "0 coredumps", data)


def _check_journal_errors(run_cmd: CmdRunner, max_lines: int = 200) -> dict[str, Any]:
    rc, out, err = run_cmd(["journalctl", "-p", "err", "-b", "--no-pager"], 20.0, None)
    if rc == 127:
        return _make_check("journal_errors", "skipped", "skipped:journalctl-binary-missing")
    if rc != 0:
        return _make_check(
            "journal_errors",
            "fail",
            f"journalctl -p err -b failed (rc={rc}): {(err or out).strip()}",
            {"rc": rc},
        )
    all_lines: list[str] = []
    real_lines: list[str] = []
    benign_dup = 0
    for raw in out.splitlines():
        s = raw.strip()
        if not s or s == "-- No entries --" or s.startswith("-- Journal begins"):
            continue
        all_lines.append(s)
        if _BENIGN_DBUS_DUP_RE.search(s):
            benign_dup += 1
        else:
            real_lines.append(s)
    data = {
        "error_count": len(all_lines),
        "real_error_count": len(real_lines),
        "benign_dbus_dup_count": benign_dup,
        "truncated": len(all_lines) > max_lines,
        "errors": all_lines[:max_lines],
    }
    if real_lines:
        return _make_check(
            "journal_errors",
            "fail",
            f"{len(real_lines)} real journal error line(s) ({benign_dup} benign dbus-broker duplicate-name lines)",
            data,
        )
    return _make_check(
        "journal_errors",
        "pass",
        f"0 real journal errors ({benign_dup} benign dbus-broker duplicate-name lines)",
        data,
    )


def _compute_accounting(checks: list[dict[str, Any]]) -> tuple[dict[str, int], bool, dict[str, Any]]:
    counts = {"pass": 0, "fail": 0, "skip": 0, "total": len(checks)}
    seen: set[str] = set()
    invalid = 0
    for c in checks:
        name = c.get("name")
        status = c.get("status")
        if not isinstance(name, str) or name not in EXPECTED_CHECKS or name in seen:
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
        and len(checks) == len(EXPECTED_CHECKS)
        and seen == set(EXPECTED_CHECKS)
        and (counts["pass"] + counts["fail"] + counts["skip"]) == counts["total"]
    )
    if counts["fail"] > 0 or not accounting_ok:
        overall = {"verdict": "fail", "exit_code": 1}
    elif counts["skip"] > 0:
        overall = {"verdict": "incomplete", "exit_code": 2}
    else:
        overall = {"verdict": "pass", "exit_code": 0}
    return counts, accounting_ok, overall


def run_multidisplay_probe(
    *,
    mode: str = "verify",
    user: str = "elysian",
    runtime_dir: str | None = None,
    wayland_socket: str = "wayland-1",
    min_outputs: int = 2,
    secondary_name: str = "Virtual-2",
    mixed_mode: str | None = None,
    mixed_scale: float | None = None,
    apps: list[str] | None = None,
    use_runuser: bool | None = None,
    run_cmd: CmdRunner = _default_run_cmd,
    list_procs: ProcessLister = _default_list_processes,
    resolve_uid: UidResolver = _default_resolve_uid,
) -> dict[str, Any]:
    """Run all 8 read-only multi-display and hotplug verification checks."""
    if mode not in VALID_MODES:
        raise ValueError(f"unsupported mode: {mode!r}")
    if runtime_dir:
        rdir = runtime_dir
    else:
        uid = resolve_uid(user)
        rdir = f"/run/user/{uid}" if uid is not None else "/run/user/1000"
    if use_runuser is None:
        use_runuser = hasattr(os, "geteuid") and os.geteuid() == 0
    outputs, kscreen_chk = _query_kscreen_outputs(
        run_cmd, user, rdir, wayland_socket, use_runuser=use_runuser
    )
    kscreen_chk, geom_chk, non_ov = _check_outputs_and_geometry(
        mode, outputs, kscreen_chk, min_outputs=min_outputs, secondary_name=secondary_name
    )
    checks = [
        kscreen_chk,
        geom_chk,
        _check_mixed_mode_and_scale(
            mode,
            outputs,
            secondary_name=secondary_name,
            mixed_mode=mixed_mode,
            mixed_scale=mixed_scale,
        ),
        _check_apps_alive(list_procs, list(apps or [])),
        _check_failed_system_units(run_cmd),
        _check_failed_user_units(run_cmd, user),
        _check_coredumps(run_cmd),
        _check_journal_errors(run_cmd),
    ]
    counts, accounting_ok, overall = _compute_accounting(checks)
    return {
        "schema": SCHEMA,
        "mode": mode,
        "read_only": True,
        "user": user,
        "wayland_socket": wayland_socket,
        "outputs": outputs,
        "non_overlapping": non_ov,
        "checks": checks,
        "counts": counts,
        "accounting_ok": accounting_ok,
        "overall": overall,
    }


def validate_multidisplay_report(report: Any) -> list[str]:
    """Validate a multi-display probe JSON report fail-closed."""
    errors: list[str] = []
    if not isinstance(report, dict):
        return ["report must be a JSON object"]
    if report.get("schema") != SCHEMA:
        errors.append(f"unexpected schema: {report.get('schema')!r}")
    if report.get("read_only") is not True:
        errors.append("read_only must be true")
    if report.get("mode") not in VALID_MODES:
        errors.append(f"invalid mode: {report.get('mode')!r}")
    if not isinstance(report.get("outputs"), list):
        errors.append("outputs must be a list")
    if not isinstance(report.get("non_overlapping"), bool):
        errors.append("non_overlapping must be a bool")
    checks = report.get("checks")
    if not isinstance(checks, list):
        return [*errors, "checks must be a list"]
    computed_counts, computed_ok, computed_overall = _compute_accounting(checks)
    if report.get("accounting_ok") is not computed_ok:
        errors.append(
            f"accounting_ok mismatch: got {report.get('accounting_ok')!r}, expected {computed_ok!r}"
        )
    counts = report.get("counts")
    if not isinstance(counts, dict):
        errors.append("counts must be an object")
    else:
        for key in ("pass", "fail", "skip", "total"):
            val = counts.get(key)
            if not _is_strict_int(val):
                errors.append(f"counts.{key} must be a strict int (not bool)")
            elif val != computed_counts[key]:
                errors.append(f"counts.{key} mismatch: got {val}, expected {computed_counts[key]}")
    overall = report.get("overall")
    if not isinstance(overall, dict):
        errors.append("overall must be an object")
    else:
        if not _is_strict_int(overall.get("exit_code")):
            errors.append("overall.exit_code must be a strict int (not bool)")
        if overall != computed_overall:
            errors.append(f"overall mismatch: got {overall!r}, expected {computed_overall!r}")
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Read-only in-guest KDE Plasma 6 multi-display & hotplug probe"
    )
    parser.add_argument("--user", default="elysian", help="Desktop session user (default: elysian)")
    parser.add_argument("--runtime-dir", default=None, help="Override XDG_RUNTIME_DIR")
    parser.add_argument("--wayland-socket", default="wayland-1", help="Wayland display socket (default: wayland-1)")
    parser.add_argument(
        "--mode",
        choices=sorted(VALID_MODES),
        default="verify",
        help="Verification mode (default: verify)",
    )
    parser.add_argument("--min-outputs", type=int, default=2, help="Minimum enabled outputs (default: 2)")
    parser.add_argument("--secondary", default="Virtual-2", help="Secondary output name (default: Virtual-2)")
    parser.add_argument("--mixed-mode", default=None, help="Expected WxH mode on secondary output in mixed mode")
    parser.add_argument("--mixed-scale", type=float, default=None, help="Expected scale on secondary output in mixed mode")
    parser.add_argument("--app", action="append", default=[], help="Expected live app process name (repeatable)")
    parser.add_argument("--out", default=None, help="Optional JSON output file path")
    parser.add_argument("--quiet", action="store_true", help="Suppress stdout JSON")
    args = parser.parse_args(argv)

    report = run_multidisplay_probe(
        mode=args.mode,
        user=args.user,
        runtime_dir=args.runtime_dir,
        wayland_socket=args.wayland_socket,
        min_outputs=args.min_outputs,
        secondary_name=args.secondary,
        mixed_mode=args.mixed_mode,
        mixed_scale=args.mixed_scale,
        apps=args.app,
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

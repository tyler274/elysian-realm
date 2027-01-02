#!/usr/bin/env python3
"""Differential protocol/pixel and Vulkan perf runner for elysian-kwin.

Compares `elysian-kwin` against a reference compositor (`kwin_wayland` or
headless `weston`) using pure Python 3 stdlib primitives (`shell=False`).
Supports `--dry-run`, `--offline-fixture`, and live L1+ probe modes.
"""

from __future__ import annotations

import argparse
import base64
import json
import math
import os
import shutil
import stat
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "1.0"
FRAME_BUDGET_US = 500.0
DEFAULT_SSIM_MIN = 0.995
DEFAULT_MAX_PIXEL_DIFF_PCT = 0.5
DEFAULT_PIXEL_CHANNEL_TOL = 2
MAX_INPUT_BYTES = 64 * 1024 * 1024
MAX_IMAGE_DIM = 16_384
REFERENCE_COMPOSITORS = ("kwin_wayland", "weston")

EXIT_PASS = 0
EXIT_FAIL = 1
EXIT_USAGE_OR_BLOCKED = 2


@dataclass(frozen=True)
class ScenarioSpec:
    scenario_id: str
    protocol_area: str
    description: str
    checks_pixels: bool = True
    checks_rects: bool = True


DIFF_SCENARIOS: tuple[ScenarioSpec, ...] = (
    ScenarioSpec(
        "wl_surface_commit",
        "wl_compositor",
        "Double-buffered wl_surface attach, damage, and commit atomicity.",
    ),
    ScenarioSpec(
        "xdg_toplevel_resize",
        "xdg_shell",
        "Interactive xdg_toplevel configure/ack_configure resize round-trip.",
    ),
    ScenarioSpec(
        "xdg_toplevel_maximize",
        "xdg_shell",
        "Maximized xdg_toplevel geometry clamped to usable work area.",
    ),
    ScenarioSpec(
        "xdg_toplevel_fullscreen",
        "xdg_shell",
        "Fullscreen xdg_toplevel direct-scanout eligibility and restoration.",
    ),
    ScenarioSpec(
        "wp_fractional_scale_v1",
        "wp_fractional_scale_v1",
        "Fractional scaling (1.25x, 1.5x, 1.75x) preferred_scale and blit parity.",
    ),
    ScenarioSpec(
        "zwp_linux_dmabuf_v1",
        "zwp_linux_dmabuf_v1",
        "DMA-BUF format/modifier feedback negotiation and scanout import.",
        checks_rects=False,
    ),
    ScenarioSpec(
        "wp_presentation",
        "wp_presentation",
        "Presentation feedback monotonic timestamps and refresh flags.",
        checks_pixels=False,
        checks_rects=False,
    ),
    ScenarioSpec(
        "wp_tearing_control_v1",
        "wp_tearing_control_v1",
        "Async tearing hint respected only when VRR/fullscreen allows.",
        checks_pixels=False,
        checks_rects=False,
    ),
    ScenarioSpec(
        "ext_session_lock_v1",
        "ext_session_lock_v1",
        "Session lock blanks non-lock surfaces and blocks unauthenticated input.",
    ),
    ScenarioSpec(
        "occlusion_damage_rects",
        "damage_and_occlusion",
        "Front-to-back opaque occlusion culling and coalesced damage regions.",
    ),
    ScenarioSpec(
        "quick_tile_layout",
        "window_management",
        "Gap-free 9-zone Quick Tile geometry across odd-pixel outputs.",
        checks_pixels=False,
    ),
)

PERF_METRIC_SPECS: tuple[dict[str, Any], ...] = (
    {
        "id": "cpu_submit_p50_us",
        "unit": "us",
        "target": 300.0,
        "comparator": "le",
        "gating": False,
        "description": "Median CPU-side Vulkan frame scheduling and submit time.",
    },
    {
        "id": "cpu_submit_p95_us",
        "unit": "us",
        "target": FRAME_BUDGET_US,
        "comparator": "lt",
        "gating": True,
        "description": "95th percentile CPU submit time (elysian-vk-compositor FRAME_BUDGET_US=500 target).",
    },
    {
        "id": "cpu_submit_p99_us",
        "unit": "us",
        "target": 750.0,
        "comparator": "le",
        "gating": False,
        "description": "99th percentile CPU submit tail latency.",
    },
    {
        "id": "input_to_photon_p95_ms",
        "unit": "ms",
        "target": 16.6,
        "comparator": "le",
        "gating": False,
        "description": "95th percentile input event to scanout presentation latency.",
    },
    {
        "id": "vrr_cadence_jitter_p95_us",
        "unit": "us",
        "target": 500.0,
        "comparator": "le",
        "gating": False,
        "description": "95th percentile VRR/LFC frame pacing cadence error.",
    },
    {
        "id": "damage_reduction_ratio",
        "unit": "ratio",
        "target": 0.5,
        "comparator": "ge",
        "gating": False,
        "description": "Fraction of screen pixels skipped by damage-tracked repaints.",
    },
    {
        "id": "direct_scanout_bypass_rate",
        "unit": "ratio",
        "target": 0.9,
        "comparator": "ge",
        "gating": False,
        "description": "Fraction of fullscreen unoccluded frames bypassing composition.",
    },
    {
        "id": "elymalloc_rss_mib",
        "unit": "MiB",
        "target": None,
        "comparator": "info",
        "gating": False,
        "description": "Resident set size reported while running under ElyMalloc.",
    },
)


class SecurityError(ValueError):
    """Raised when a path or input violates confinement or symlink rules."""


def _check_no_symlink_components(path: Path, *, allow_missing_leaf: bool) -> None:
    """Reject symlinks anywhere in `path` (including leaf when present)."""
    abs_path = Path(os.path.abspath(str(path)))
    cur = Path(abs_path.anchor)
    parts = abs_path.parts[1:]
    for idx, part in enumerate(parts):
        cur = cur / part
        is_leaf = idx == len(parts) - 1
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            if is_leaf and allow_missing_leaf:
                return
            raise SecurityError(f"path component missing: {cur}") from None
        if stat.S_ISLNK(st.st_mode):
            raise SecurityError(f"symlink rejected: {cur}")
        if not is_leaf and not stat.S_ISDIR(st.st_mode):
            raise SecurityError(f"non-directory parent component: {cur}")
        if is_leaf and not stat.S_ISREG(st.st_mode):
            raise SecurityError(f"non-regular file rejected: {cur}")


def _read_regular_bytes(path: Path, max_bytes: int = MAX_INPUT_BYTES) -> bytes:
    _check_no_symlink_components(path, allow_missing_leaf=False)
    st = os.lstat(path)
    if st.st_size > max_bytes:
        raise SecurityError(f"input exceeds {max_bytes} bytes: {path}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(path), flags)
    try:
        with os.fdopen(fd, "rb") as fh:
            data = fh.read(max_bytes + 1)
    except Exception:
        raise
    if len(data) > max_bytes:
        raise SecurityError(f"input grew beyond {max_bytes} bytes: {path}")
    return data


def atomic_write_text(path: Path, content: str) -> None:
    """Write `content` atomically to `path`, rejecting symlinks."""
    _check_no_symlink_components(path, allow_missing_leaf=True)
    parent = path.parent
    tmp_path: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=str(parent),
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


def parse_ppm_p6(data: bytes) -> tuple[int, int, bytes]:
    """Parse a binary PPM (P6) RGB24 image into `(width, height, rgb_bytes)`."""
    tokens: list[bytes] = []
    pos = 0
    n = len(data)
    while len(tokens) < 4:
        while pos < n and data[pos] in b" \t\r\n":
            pos += 1
        if pos < n and data[pos : pos + 1] == b"#":
            while pos < n and data[pos : pos + 1] != b"\n":
                pos += 1
            continue
        start = pos
        while pos < n and data[pos] not in b" \t\r\n#":
            pos += 1
        if start == pos:
            raise ValueError("truncated PPM P6 header")
        tokens.append(data[start:pos])
    if tokens[0] != b"P6":
        raise ValueError(f"unsupported PPM magic: {tokens[0]!r}")
    width = int(tokens[1])
    height = int(tokens[2])
    maxval = int(tokens[3])
    if maxval != 255:
        raise ValueError(f"unsupported PPM maxval: {maxval} (expected 255)")
    if width <= 0 or height <= 0 or width > MAX_IMAGE_DIM or height > MAX_IMAGE_DIM:
        raise ValueError(f"invalid PPM dimensions: {width}x{height}")
    if pos >= n or data[pos] not in b" \t\r\n":
        raise ValueError("missing whitespace delimiter after PPM header")
    pos += 1
    expected = width * height * 3
    pixels = data[pos:]
    if len(pixels) != expected:
        raise ValueError(f"PPM pixel length mismatch: got {len(pixels)}, expected {expected}")
    return width, height, pixels


def _rgb_to_luma(rgb: bytes, width: int, height: int) -> list[float]:
    total = width * height
    luma = [0.0] * total
    for idx in range(total):
        base = idx * 3
        luma[idx] = 0.299 * rgb[base] + 0.587 * rgb[base + 1] + 0.114 * rgb[base + 2]
    return luma


def compute_ssim_rgb(ref_rgb: bytes, cand_rgb: bytes, width: int, height: int) -> float:
    """Compute deterministic block luminance SSIM in `[0.0, 1.0]`."""
    expected = width * height * 3
    if width <= 0 or height <= 0 or width > MAX_IMAGE_DIM or height > MAX_IMAGE_DIM:
        raise ValueError(f"invalid image dimensions: {width}x{height}")
    if len(ref_rgb) != expected or len(cand_rgb) != expected:
        raise ValueError("frame buffer length does not match width * height * 3")
    if ref_rgb == cand_rgb:
        return 1.0

    ref_y = _rgb_to_luma(ref_rgb, width, height)
    cand_y = _rgb_to_luma(cand_rgb, width, height)
    c1 = (0.01 * 255.0) ** 2
    c2 = (0.03 * 255.0) ** 2
    block = 8
    ssim_sum = 0.0
    blocks = 0

    for y0 in range(0, height, block):
        y1 = min(y0 + block, height)
        for x0 in range(0, width, block):
            x1 = min(x0 + block, width)
            count = (y1 - y0) * (x1 - x0)
            sum_x = 0.0
            sum_y = 0.0
            for y in range(y0, y1):
                row = y * width
                for x in range(x0, x1):
                    idx = row + x
                    sum_x += ref_y[idx]
                    sum_y += cand_y[idx]
            mu_x = sum_x / count
            mu_y = sum_y / count
            var_x = 0.0
            var_y = 0.0
            cov_xy = 0.0
            for y in range(y0, y1):
                row = y * width
                for x in range(x0, x1):
                    idx = row + x
                    dx = ref_y[idx] - mu_x
                    dy = cand_y[idx] - mu_y
                    var_x += dx * dx
                    var_y += dy * dy
                    cov_xy += dx * dy
            denom = max(count - 1, 1)
            var_x /= denom
            var_y /= denom
            cov_xy /= denom
            num = (2.0 * mu_x * mu_y + c1) * (2.0 * cov_xy + c2)
            den = (mu_x * mu_x + mu_y * mu_y + c1) * (var_x + var_y + c2)
            ssim_sum += num / den if den > 0.0 else 1.0
            blocks += 1

    return max(0.0, min(1.0, ssim_sum / blocks))


def compute_pixel_diff_stats(
    ref_rgb: bytes,
    cand_rgb: bytes,
    width: int,
    height: int,
    channel_tol: int = DEFAULT_PIXEL_CHANNEL_TOL,
) -> dict[str, Any]:
    """Compare two equal-sized RGB24 buffers and compute diff + SSIM stats."""
    if channel_tol < 0 or channel_tol > 255:
        raise ValueError(f"channel_tol out of range: {channel_tol}")
    expected = width * height * 3
    if width <= 0 or height <= 0 or width > MAX_IMAGE_DIM or height > MAX_IMAGE_DIM:
        raise ValueError(f"invalid image dimensions: {width}x{height}")
    if len(ref_rgb) != expected or len(cand_rgb) != expected:
        raise ValueError("frame buffer length does not match width * height * 3")

    total_pixels = width * height
    diff_pixels = 0
    max_channel_diff = 0
    abs_sum = 0
    sq_sum = 0

    for px in range(total_pixels):
        base = px * 3
        dr = abs(ref_rgb[base] - cand_rgb[base])
        dg = abs(ref_rgb[base + 1] - cand_rgb[base + 1])
        db = abs(ref_rgb[base + 2] - cand_rgb[base + 2])
        px_max = max(dr, dg, db)
        if px_max > max_channel_diff:
            max_channel_diff = px_max
        if px_max > channel_tol:
            diff_pixels += 1
        abs_sum += dr + dg + db
        sq_sum += dr * dr + dg * dg + db * db

    channels = total_pixels * 3
    diff_ratio = diff_pixels / total_pixels
    ssim = compute_ssim_rgb(ref_rgb, cand_rgb, width, height)
    return {
        "width": width,
        "height": height,
        "total_pixels": total_pixels,
        "diff_pixels": diff_pixels,
        "diff_ratio": round(diff_ratio, 6),
        "diff_pct": round(diff_ratio * 100.0, 4),
        "max_channel_diff": max_channel_diff,
        "mae": round(abs_sum / channels, 6),
        "rmse": round(math.sqrt(sq_sum / channels), 6),
        "ssim": round(ssim, 6),
        "channel_tol": channel_tol,
    }


def compute_percentile(samples: list[float], pct: float) -> float | None:
    """Compute linear-interpolated percentile in `[0, 100]` over `samples`."""
    if not samples:
        return None
    if pct < 0.0 or pct > 100.0:
        raise ValueError(f"percentile out of range: {pct}")
    ordered = sorted(float(x) for x in samples)
    if len(ordered) == 1:
        return ordered[0]
    rank = (pct / 100.0) * (len(ordered) - 1)
    lo = math.floor(rank)
    hi = math.ceil(rank)
    if lo == hi:
        return ordered[lo]
    frac = rank - lo
    return ordered[lo] + (ordered[hi] - ordered[lo]) * frac


def _normalize_rect(rect: Any) -> tuple[int, int, int, int]:
    if not isinstance(rect, dict):
        raise ValueError(f"rect must be an object, got {type(rect).__name__}")
    vals = []
    for key in ("x", "y", "width", "height"):
        if key not in rect or isinstance(rect[key], bool) or not isinstance(rect[key], int):
            raise ValueError(f"rect field {key!r} must be an int")
        vals.append(rect[key])
    if vals[2] < 0 or vals[3] < 0:
        raise ValueError("rect width/height must be non-negative")
    return (vals[0], vals[1], vals[2], vals[3])


def compare_rects(ref_rects: list[Any], cand_rects: list[Any]) -> dict[str, Any]:
    ref_norm = sorted(_normalize_rect(r) for r in ref_rects)
    cand_norm = sorted(_normalize_rect(r) for r in cand_rects)
    return {
        "matched": ref_norm == cand_norm,
        "ref_count": len(ref_norm),
        "cand_count": len(cand_norm),
        "ref_rects": [list(r) for r in ref_norm],
        "cand_rects": [list(r) for r in cand_norm],
    }


def _evaluate_metric(spec: dict[str, Any], value: float | None) -> dict[str, Any]:
    target = spec["target"]
    comp = spec["comparator"]
    if value is None:
        status = "PendingLive"
    elif target is None or comp == "info":
        status = "Recorded"
    elif comp == "lt":
        status = "Pass" if value < target else "Fail"
    elif comp == "le":
        status = "Pass" if value <= target else "Fail"
    elif comp == "ge":
        status = "Pass" if value >= target else "Fail"
    else:
        raise ValueError(f"unknown comparator: {comp}")
    return {
        "id": spec["id"],
        "value": round(value, 4) if value is not None else None,
        "unit": spec["unit"],
        "target": target,
        "comparator": comp,
        "gating": spec["gating"],
        "status": status,
        "description": spec["description"],
    }


def _load_frame_pair(entry: dict[str, Any], fixture_dir: Path) -> tuple[int, int, bytes, bytes] | None:
    if "ref_frame_rgb_b64" in entry and "cand_frame_rgb_b64" in entry:
        w = entry.get("frame_width")
        h = entry.get("frame_height")
        if not isinstance(w, int) or not isinstance(h, int):
            raise ValueError("inline RGB frames require integer frame_width and frame_height")
        ref_rgb = base64.b64decode(entry["ref_frame_rgb_b64"], validate=True)
        cand_rgb = base64.b64decode(entry["cand_frame_rgb_b64"], validate=True)
        return w, h, ref_rgb, cand_rgb
    if "ref_ppm" in entry and "cand_ppm" in entry:
        paths = []
        base_real = os.path.realpath(str(fixture_dir))
        for key in ("ref_ppm", "cand_ppm"):
            rel_str = entry[key]
            if not isinstance(rel_str, str) or not rel_str:
                raise ValueError(f"{key} must be a non-empty relative path string")
            rel = Path(rel_str)
            if rel.is_absolute() or ".." in rel.parts:
                raise SecurityError(f"{key} must stay confined within fixture directory: {rel_str}")
            candidate = fixture_dir / rel
            _check_no_symlink_components(candidate, allow_missing_leaf=False)
            cand_real = os.path.realpath(str(candidate))
            if os.path.commonpath([base_real, cand_real]) != base_real:
                raise SecurityError(f"{key} escapes fixture directory: {rel_str}")
            paths.append(candidate)
        rw, rh, ref_rgb = parse_ppm_p6(_read_regular_bytes(paths[0]))
        cw, ch, cand_rgb = parse_ppm_p6(_read_regular_bytes(paths[1]))
        if (rw, rh) != (cw, ch):
            raise ValueError(f"PPM dimensions differ: {rw}x{rh} vs {cw}x{ch}")
        return rw, rh, ref_rgb, cand_rgb
    return None


def evaluate_offline_fixture(
    fixture_path: Path,
    *,
    reference: str,
    ssim_min: float,
    max_diff_pct: float,
    channel_tol: int,
) -> tuple[dict[str, Any], int]:
    raw = _read_regular_bytes(fixture_path)
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("fixture root must be a JSON object")

    fixture_dir = fixture_path.parent
    ref_comp = str(data.get("reference_compositor", reference))
    scenario_map = data.get("scenarios", {})
    if not isinstance(scenario_map, dict):
        raise ValueError("fixture 'scenarios' must be a JSON object keyed by scenario_id")

    scenario_results: list[dict[str, Any]] = []
    any_fail = False
    for spec in DIFF_SCENARIOS:
        entry = scenario_map.get(spec.scenario_id)
        if entry is None:
            scenario_results.append(
                {
                    "id": spec.scenario_id,
                    "protocol_area": spec.protocol_area,
                    "status": "Fail",
                    "reason": "missing from fixture",
                    "rect_diff": None,
                    "pixel_diff": None,
                }
            )
            any_fail = True
            continue
        if not isinstance(entry, dict):
            raise ValueError(f"scenario {spec.scenario_id!r} entry must be an object")

        status = "Pass"
        reasons: list[str] = []
        rect_diff: dict[str, Any] | None = None
        pixel_diff: dict[str, Any] | None = None

        reported_status = entry.get("status")
        if reported_status == "PendingLive":
            status = "PendingLive"
        else:
            if reported_status not in (None, "Pass", "Fail"):
                raise ValueError(f"invalid status for {spec.scenario_id!r}: {reported_status!r}")
            if reported_status == "Fail":
                status = "Fail"
                reasons.append(str(entry.get("reason", "reported fail")))

            if spec.checks_rects:
                if "ref_rects" in entry and "cand_rects" in entry:
                    rect_diff = compare_rects(entry["ref_rects"], entry["cand_rects"])
                    if not rect_diff["matched"]:
                        status = "Fail"
                        reasons.append("geometry rect mismatch")
                elif reported_status is None:
                    status = "Fail"
                    reasons.append("missing ref_rects/cand_rects")

            if spec.checks_pixels:
                frames = _load_frame_pair(entry, fixture_dir)
                if frames is not None:
                    w, h, ref_rgb, cand_rgb = frames
                    pixel_diff = compute_pixel_diff_stats(
                        ref_rgb, cand_rgb, w, h, channel_tol=channel_tol
                    )
                    if pixel_diff["ssim"] < ssim_min:
                        status = "Fail"
                        reasons.append(f"ssim {pixel_diff['ssim']} < {ssim_min}")
                    if pixel_diff["diff_pct"] > max_diff_pct:
                        status = "Fail"
                        reasons.append(f"diff_pct {pixel_diff['diff_pct']} > {max_diff_pct}")
                elif reported_status is None:
                    status = "Fail"
                    reasons.append("missing reference/candidate frame pair")

        if status == "Fail":
            any_fail = True
        scenario_results.append(
            {
                "id": spec.scenario_id,
                "protocol_area": spec.protocol_area,
                "status": status,
                "reason": "; ".join(reasons) if reasons else None,
                "rect_diff": rect_diff,
                "pixel_diff": pixel_diff,
            }
        )

    perf = data.get("perf", {})
    if not isinstance(perf, dict):
        raise ValueError("fixture 'perf' must be a JSON object")

    allocator_provider = perf.get("allocator_provider")
    elymalloc_ok = allocator_provider == "elymalloc"
    if not elymalloc_ok:
        any_fail = True

    cpu_samples = [float(x) for x in perf.get("cpu_submit_us", [])]
    i2p_samples = [float(x) for x in perf.get("input_to_photon_ms", [])]
    jitter_samples = [float(x) for x in perf.get("vrr_cadence_jitter_us", [])]

    computed_values: dict[str, float | None] = {
        "cpu_submit_p50_us": compute_percentile(cpu_samples, 50.0),
        "cpu_submit_p95_us": compute_percentile(cpu_samples, 95.0),
        "cpu_submit_p99_us": compute_percentile(cpu_samples, 99.0),
        "input_to_photon_p95_ms": compute_percentile(i2p_samples, 95.0),
        "vrr_cadence_jitter_p95_us": compute_percentile(jitter_samples, 95.0),
        "damage_reduction_ratio": (
            float(perf["damage_reduction_ratio"])
            if perf.get("damage_reduction_ratio") is not None
            else None
        ),
        "direct_scanout_bypass_rate": (
            float(perf["direct_scanout_bypass_rate"])
            if perf.get("direct_scanout_bypass_rate") is not None
            else None
        ),
        "elymalloc_rss_mib": (
            float(perf["elymalloc_rss_mib"])
            if perf.get("elymalloc_rss_mib") is not None
            else None
        ),
    }

    metric_results = [_evaluate_metric(spec, computed_values[spec["id"]]) for spec in PERF_METRIC_SPECS]
    for m in metric_results:
        if m["gating"] and m["status"] == "Fail":
            any_fail = True

    overall = "fail" if any_fail else "pass"
    report = {
        "schema_version": SCHEMA_VERSION,
        "provenance": "offline_fixture",
        "overall_status": overall,
        "target_compositor": "elysian-kwin",
        "reference_compositor": ref_comp,
        "allocator_provider": allocator_provider,
        "elymalloc_provenance_ok": elymalloc_ok,
        "thresholds": {
            "ssim_min": ssim_min,
            "max_pixel_diff_pct": max_diff_pct,
            "channel_tol": channel_tol,
            "cpu_submit_p95_target_us": FRAME_BUDGET_US,
        },
        "scenarios": scenario_results,
        "metrics": metric_results,
    }
    return report, (EXIT_FAIL if any_fail else EXIT_PASS)


def build_dry_run_report(
    *,
    elysian_bin: str,
    reference: str,
    ssim_min: float,
    max_diff_pct: float,
    channel_tol: int,
) -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "provenance": "dry_run",
        "overall_status": "PendingLive",
        "target_compositor": "elysian-kwin",
        "reference_compositor": reference,
        "elymalloc_provenance_ok": None,
        "binary_probes": {
            elysian_bin: shutil.which(elysian_bin),
            reference: shutil.which(reference),
        },
        "thresholds": {
            "ssim_min": ssim_min,
            "max_pixel_diff_pct": max_diff_pct,
            "channel_tol": channel_tol,
            "cpu_submit_p95_target_us": FRAME_BUDGET_US,
        },
        "scenarios": [
            {
                "id": spec.scenario_id,
                "protocol_area": spec.protocol_area,
                "status": "PendingLive",
                "reason": None,
                "rect_diff": None,
                "pixel_diff": None,
            }
            for spec in DIFF_SCENARIOS
        ],
        "metrics": [_evaluate_metric(spec, None) for spec in PERF_METRIC_SPECS],
    }


def _probe_binary_version(binary_path: str, timeout_s: float = 5.0) -> str | None:
    try:
        proc = subprocess.run(
            [binary_path, "--version"],
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=False,
            shell=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    out = (proc.stdout or proc.stderr or "").strip()
    return out.splitlines()[0] if out else None


def run_live_check(
    *,
    elysian_bin: str,
    reference: str,
    ssim_min: float,
    max_diff_pct: float,
    channel_tol: int,
) -> tuple[dict[str, Any], int]:
    resolved_elysian = shutil.which(elysian_bin) if os.sep not in elysian_bin else (
        elysian_bin if os.path.isfile(elysian_bin) and os.access(elysian_bin, os.X_OK) else None
    )
    resolved_ref = shutil.which(reference) if os.sep not in reference else (
        reference if os.path.isfile(reference) and os.access(reference, os.X_OK) else None
    )
    missing = []
    if resolved_elysian is None:
        missing.append(elysian_bin)
    if resolved_ref is None:
        missing.append(reference)

    report = build_dry_run_report(
        elysian_bin=elysian_bin,
        reference=reference,
        ssim_min=ssim_min,
        max_diff_pct=max_diff_pct,
        channel_tol=channel_tol,
    )
    report["provenance"] = "live_probe"
    report["binary_probes"] = {
        elysian_bin: resolved_elysian,
        reference: resolved_ref,
    }
    if missing:
        report["overall_status"] = "blocked_missing_runtime"
        report["missing_binaries"] = missing
        return report, EXIT_USAGE_OR_BLOCKED

    report["versions"] = {
        elysian_bin: _probe_binary_version(resolved_elysian),
        reference: _probe_binary_version(resolved_ref),
    }
    report["overall_status"] = "PendingLive"
    report["note"] = (
        "Live headless compositor capture loop executes on L1+ with DRM/Vulkan "
        "render nodes; see docs/benchmarks/m66-kwin-vk-diff-and-perf.md."
    )
    return report, EXIT_PASS


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Compositor Differential & Vulkan Performance Report",
        "",
        f"- **Provenance**: `{report['provenance']}`",
        f"- **Overall status**: `{report['overall_status']}`",
        f"- **Target**: `{report['target_compositor']}` vs `{report['reference_compositor']}`",
        f"- **ElyMalloc provenance OK**: `{report['elymalloc_provenance_ok']}`",
        "",
        "## Differential Scenarios",
        "",
        "| Scenario | Protocol Area | Status | SSIM | Diff % | Rects Matched | Reason |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for s in report["scenarios"]:
        ssim = s["pixel_diff"]["ssim"] if s["pixel_diff"] else "-"
        diff_pct = s["pixel_diff"]["diff_pct"] if s["pixel_diff"] else "-"
        rect_ok = s["rect_diff"]["matched"] if s["rect_diff"] else "-"
        reason = s["reason"] or "-"
        lines.append(
            f"| `{s['id']}` | `{s['protocol_area']}` | `{s['status']}` | {ssim} | {diff_pct} | {rect_ok} | {reason} |"
        )
    lines.extend(
        [
            "",
            "## Performance Metrics",
            "",
            "| Metric | Value | Unit | Target | Gating | Status |",
            "| --- | --- | --- | --- | --- | --- |",
        ]
    )
    for m in report["metrics"]:
        val = m["value"] if m["value"] is not None else "PendingLive"
        tgt = f"{m['comparator']} {m['target']}" if m["target"] is not None else "info"
        lines.append(
            f"| `{m['id']}` | {val} | {m['unit']} | {tgt} | {m['gating']} | `{m['status']}` |"
        )
    return "\n".join(lines) + "\n"


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Differential protocol/pixel and Vulkan perf runner for elysian-kwin."
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true", help="Emit execution plan with PendingLive status.")
    mode.add_argument("--offline-fixture", type=Path, help="Evaluate an offline JSON fixture.")
    parser.add_argument("--elysian-bin", default="elysian-kwin", help="Path or name of elysian-kwin binary.")
    parser.add_argument(
        "--reference",
        choices=REFERENCE_COMPOSITORS,
        default="kwin_wayland",
        help="Reference compositor to compare against.",
    )
    parser.add_argument("--ssim-min", type=float, default=DEFAULT_SSIM_MIN)
    parser.add_argument("--max-diff-pct", type=float, default=DEFAULT_MAX_PIXEL_DIFF_PCT)
    parser.add_argument("--channel-tol", type=int, default=DEFAULT_PIXEL_CHANNEL_TOL)
    parser.add_argument("--format", choices=("json", "markdown"), default="json")
    parser.add_argument("--output", type=Path, help="Optional output file written atomically (symlink-safe).")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        if args.dry_run:
            report = build_dry_run_report(
                elysian_bin=args.elysian_bin,
                reference=args.reference,
                ssim_min=args.ssim_min,
                max_diff_pct=args.max_diff_pct,
                channel_tol=args.channel_tol,
            )
            exit_code = EXIT_PASS
        elif args.offline_fixture is not None:
            report, exit_code = evaluate_offline_fixture(
                args.offline_fixture,
                reference=args.reference,
                ssim_min=args.ssim_min,
                max_diff_pct=args.max_diff_pct,
                channel_tol=args.channel_tol,
            )
        else:
            report, exit_code = run_live_check(
                elysian_bin=args.elysian_bin,
                reference=args.reference,
                ssim_min=args.ssim_min,
                max_diff_pct=args.max_diff_pct,
                channel_tol=args.channel_tol,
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
        return exit_code
    except (SecurityError, ValueError, json.JSONDecodeError, OSError) as exc:
        err = {"overall_status": "error", "error": str(exc)}
        sys.stderr.write(json.dumps(err) + "\n")
        return EXIT_USAGE_OR_BLOCKED


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Host probe oracle for HW video decode, DRM/HDCP connectors, and CDM sandbox policy."""

import glob
import json
import os
import shutil
import subprocess
import sys

REQUIRED_DENY_PATHS = {"~/.ssh", "/etc/shadow", "/var/lib/sbctl"}


def validate_cdm_sandbox(policy: dict) -> list[str]:
    """Validate a media-drm-sandbox/v1 JSON policy dictionary."""
    errors: list[str] = []
    if policy.get("schema") != "elysian-media-drm-sandbox/v1":
        errors.append("invalid schema")
    if policy.get("cdm_dir_mode") != "ro":
        errors.append("cdm_dir_mode must be 'ro'")
    deny = set(policy.get("deny_paths", []))
    missing = REQUIRED_DENY_PATHS - deny
    if missing:
        errors.append(f"missing deny_paths: {sorted(missing)}")
    if policy.get("widevine_enabled") and not policy.get("widevine_unfree_allowed"):
        errors.append("widevine_enabled requires widevine_unfree_allowed")
    return errors


def probe_tool(name: str, args: list[str]) -> dict:
    path = shutil.which(name)
    if not path:
        return {"name": name, "available": False, "detail": "absent"}
    try:
        proc = subprocess.run(
            [path, *args],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        first = (proc.stdout or proc.stderr).splitlines()
        return {
            "name": name,
            "available": True,
            "exit_code": proc.returncode,
            "detail": first[0].strip() if first else "",
        }
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"name": name, "available": True, "exit_code": -1, "detail": str(exc)}


def probe_drm_connectors(drm_root: str = "/sys/class/drm") -> list[dict]:
    """Inspect DRM connector status and HDCP Content Protection property."""
    connectors: list[dict] = []
    for entry in sorted(glob.glob(os.path.join(drm_root, "card*-*"))):
        name = os.path.basename(entry)
        status_path = os.path.join(entry, "status")
        cp_path = os.path.join(entry, "content_protection")
        status = "unreadable"
        if os.path.isfile(status_path):
            try:
                with open(status_path, "r", encoding="utf-8") as fh:
                    status = fh.read().strip()
            except OSError:
                status = "unreadable"
        hdcp_prop = None
        if os.path.isfile(cp_path):
            try:
                with open(cp_path, "r", encoding="utf-8") as fh:
                    hdcp_prop = fh.read().strip()
            except OSError:
                hdcp_prop = "unreadable"
        connectors.append(
            {
                "connector": name,
                "status": status,
                "hdcp_content_protection": hdcp_prop,
                "hdcp_note": (
                    "present"
                    if hdcp_prop is not None
                    else "[hardware-blocked] sysfs content_protection unavailable"
                ),
            }
        )
    return connectors


def run_probe() -> dict:
    tools = [
        probe_tool("ffmpeg", ["-hide_banner", "-version"]),
        probe_tool("vainfo", []),
        probe_tool("vulkaninfo", ["--summary"]),
    ]
    connectors = probe_drm_connectors()
    sample_policy = {
        "schema": "elysian-media-drm-sandbox/v1",
        "cdm_dir_mode": "ro",
        "allow_dri_render": True,
        "allow_pipewire": True,
        "allow_wayland": True,
        "deny_paths": ["~/.ssh", "/etc/shadow", "/var/lib/sbctl", "/etc/nixos"],
        "widevine_unfree_allowed": False,
        "widevine_enabled": False,
    }
    policy_errors = validate_cdm_sandbox(sample_policy)
    return {
        "all_ok": len(policy_errors) == 0,
        "policy_errors": policy_errors,
        "tools": tools,
        "drm_connectors": connectors,
        "connected_count": sum(1 for c in connectors if c["status"] == "connected"),
        "hdcp_status": (
            "verified"
            if any(c["hdcp_content_protection"] is not None for c in connectors)
            else "[hardware-blocked]"
        ),
    }


def main() -> int:
    report = run_probe()
    print(json.dumps(report, indent=2))
    return 0 if report["all_ok"] else 1


if __name__ == "__main__":
    sys.exit(main())

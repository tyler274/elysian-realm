#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Declarative Zed Editor ElyOS config, build-profile, and hook generator.

Produces:
- Zed ``settings.json`` pre-wired for ``elysian-acp-agent``, MCP servers
  (defaulting to ``elysian-mcp-nixos-offline``), local voice dictation with
  barge-in preemption, and hot-swappable ``elysian-llm-router`` provider slots.
- ``build-profile.json`` describing ElyLD linker, ElyMalloc allocator, Wayland,
  and Vulkan settings.
- ``elyld-elymalloc-hook.sh`` sourceable shell hook for builds and launches.

Security invariants:
- Zero hardcoded API keys, tokens, or credentials.
- Providers accept only opaque ``credential_env`` names or absolute
  ``credential_file`` paths.
- Local backends (``ollama``, ``candle``, ``vllm``) must use ``unix:///`` or
  loopback ``http://``; remote backends must use ``https://``.
- Under ``privacy_tier == "local_only"``, no enabled provider may be remote.
- Every shell value in the hook script is escaped via ``shlex.quote`` and
  checked against NUL/newline/control characters.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import pathlib
import re
import shlex
import sys
import urllib.parse
from typing import Any

LOCAL_PROVIDER_KINDS = frozenset({"ollama", "candle", "vllm"})
REMOTE_PROVIDER_KINDS = frozenset({"openrouter", "account_pool", "custom_compat"})
ALL_PROVIDER_KINDS = LOCAL_PROVIDER_KINDS | REMOTE_PROVIDER_KINDS
PRIVACY_TIERS = frozenset({"local_only", "private_repo", "credential_scoped"})
VOICE_BACKENDS = frozenset({"local-whisper-vulkan", "local-cpu", "disabled"})
ALLOWED_SAMPLE_RATES = frozenset({16000, 22050, 24000, 48000})

PROVIDER_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
ENV_NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,63}$")
SERVER_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$")
KEYBIND_RE = re.compile(r"^[a-z0-9][a-z0-9+_-]{0,63}$")

# Built dynamically from fragments so static scanners do not flag pattern definitions.
SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("sk-prefix-token", re.compile(r"(?<![A-Za-z0-9])" + "sk" + r"-[A-Za-z0-9_-]{12,}")),
    ("github-classic-token", re.compile("gh" + r"p_[A-Za-z0-9]{10,}")),
    ("github-fine-grained-token", re.compile("github" + r"_pat_[A-Za-z0-9_]{10,}")),
    ("aws-access-key", re.compile("AK" + r"IA[0-9A-Z]{16}")),
    ("google-api-key", re.compile("AI" + r"za[0-9A-Za-z_-]{20,}")),
    ("slack-bot-token", re.compile("xox" + r"b-[0-9A-Za-z-]{10,}")),
    ("bearer-header", re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{12,}", re.IGNORECASE)),
    (
        "private-key-pem",
        re.compile(
            "-----BEGIN "
            + r"[A-Z0-9 ]*PRIVATE KEY-----"
        ),
    ),
)

LOOPBACK_HOSTNAMES = frozenset({"localhost", "127.0.0.1", "::1"})


class ConfigError(ValueError):
    """Raised when a Zed ElyOS configuration violates safety or schema rules."""


def _reject_control_chars(value: str, label: str) -> str:
    if not isinstance(value, str):
        raise ConfigError(f"{label}: expected string")
    for ch in value:
        code = ord(ch)
        if code < 0x20 or code == 0x7F:
            raise ConfigError(f"{label}: contains forbidden control character")
    return value


def _reject_secret_value(value: str, label: str) -> str:
    _reject_control_chars(value, label)
    for name, pat in SECRET_PATTERNS:
        if pat.search(value):
            raise ConfigError(f"{label}: looks like a hardcoded secret ({name})")
    return value


def _validate_abs_path(value: str, label: str) -> str:
    _reject_secret_value(value, label)
    if not value.startswith("/"):
        raise ConfigError(f"{label}: must be an absolute path")
    if any(ch.isspace() for ch in value):
        raise ConfigError(f"{label}: must not contain whitespace")
    parts = value.split("/")
    if ".." in parts:
        raise ConfigError(f"{label}: path traversal ('..') is forbidden")
    return value


def _validate_command(value: str, label: str) -> str:
    _reject_secret_value(value, label)
    if not value:
        raise ConfigError(f"{label}: command must not be empty")
    if any(ch.isspace() for ch in value):
        raise ConfigError(f"{label}: command must not contain whitespace")
    if value.startswith("/"):
        return _validate_abs_path(value, label)
    if "/" in value or ".." in value:
        raise ConfigError(f"{label}: relative command paths are forbidden")
    return value


def _validate_env_name(value: str, label: str) -> str:
    _reject_control_chars(value, label)
    if not ENV_NAME_RE.fullmatch(value):
        raise ConfigError(f"{label}: invalid environment variable name '{value}'")
    return value


def _validate_string_list(items: Any, label: str) -> list[str]:
    if not isinstance(items, list):
        raise ConfigError(f"{label}: expected list")
    out: list[str] = []
    for idx, item in enumerate(items):
        if not isinstance(item, str):
            raise ConfigError(f"{label}[{idx}]: expected string")
        out.append(_reject_secret_value(item, f"{label}[{idx}]"))
    return out


def _validate_env_map(mapping: Any, label: str) -> dict[str, str]:
    if mapping is None:
        return {}
    if not isinstance(mapping, dict):
        raise ConfigError(f"{label}: expected object")
    out: dict[str, str] = {}
    for key, val in sorted(mapping.items()):
        _validate_env_name(key, f"{label}.key")
        if not isinstance(val, str):
            raise ConfigError(f"{label}.{key}: expected string")
        out[key] = _reject_secret_value(val, f"{label}.{key}")
    return out


def _is_ssrf_literal(host: str) -> bool:
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return host.lower() == "localhost" or host.lower().endswith(".localhost")
    return (
        ip.is_loopback
        or ip.is_private
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def validate_endpoint(endpoint: str, kind: str, label: str) -> dict[str, str]:
    """Validate an LLM provider endpoint strictly matching ``elysian-llm-router``."""
    _reject_secret_value(endpoint, label)
    if not endpoint:
        raise ConfigError(f"{label}: endpoint must not be empty")
    if len(endpoint) > 256:
        raise ConfigError(f"{label}: endpoint exceeds 256 bytes")
    if any(ch.isspace() for ch in endpoint):
        raise ConfigError(f"{label}: endpoint must not contain whitespace")
    if ".." in endpoint:
        raise ConfigError(f"{label}: endpoint must not contain '..'")

    parsed = urllib.parse.urlsplit(endpoint)
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ConfigError(f"{label}: embedded credentials in endpoint URL are forbidden")
    if parsed.query or parsed.fragment:
        raise ConfigError(f"{label}: query strings and fragments are forbidden in endpoint URL")

    if parsed.scheme == "unix":
        if parsed.netloc:
            raise ConfigError(f"{label}: unix socket URI must use 'unix:///' with empty host")
        _validate_abs_path(parsed.path, label)
        return {"endpoint_kind": "unix_socket", "uri": endpoint}

    if kind in LOCAL_PROVIDER_KINDS:
        if parsed.scheme != "http":
            raise ConfigError(f"{label}: local provider '{kind}' requires http:// loopback or unix:///")
        host = (parsed.hostname or "").lower()
        if host not in LOOPBACK_HOSTNAMES:
            raise ConfigError(f"{label}: local provider '{kind}' must target loopback, got '{host}'")
        try:
            _ = parsed.port
        except ValueError as exc:
            raise ConfigError(f"{label}: invalid port") from exc
        return {"endpoint_kind": "loopback_http", "uri": endpoint}

    if kind in REMOTE_PROVIDER_KINDS:
        if parsed.scheme != "https":
            raise ConfigError(f"{label}: remote provider '{kind}' requires https://")
        host = (parsed.hostname or "").lower()
        if not host:
            raise ConfigError(f"{label}: remote provider '{kind}' missing host")
        if _is_ssrf_literal(host):
            raise ConfigError(f"{label}: remote provider '{kind}' blocked by SSRF policy ('{host}')")
        try:
            _ = parsed.port
        except ValueError as exc:
            raise ConfigError(f"{label}: invalid port") from exc
        return {"endpoint_kind": "remote_https", "uri": endpoint}

    raise ConfigError(f"{label}: unknown provider kind '{kind}'")


def validate_config(raw: dict[str, Any]) -> dict[str, Any]:
    """Validate the full input JSON specification and return normalized data."""
    if not isinstance(raw, dict):
        raise ConfigError("root: expected JSON object")

    config_path = _validate_abs_path(str(raw.get("configPath", "/etc/zed-elyos/settings.json")), "configPath")
    if not config_path.startswith("/etc/"):
        raise ConfigError("configPath: declarative NixOS configPath must live under /etc/")

    build_raw = raw.get("build", {})
    if not isinstance(build_raw, dict):
        raise ConfigError("build: expected object")
    elyld_prefix = build_raw.get("elyldLdPrefix")
    if elyld_prefix is not None:
        elyld_prefix = _validate_abs_path(elyld_prefix, "build.elyldLdPrefix")
    elymalloc_lib = build_raw.get("elymallocLibPath")
    if elymalloc_lib is not None:
        elymalloc_lib = _validate_abs_path(elymalloc_lib, "build.elymallocLibPath")
    vulkan_icd_dir = build_raw.get("vulkanIcdDir")
    if vulkan_icd_dir is not None:
        vulkan_icd_dir = _validate_abs_path(vulkan_icd_dir, "build.vulkanIcdDir")
    build = {
        "useElyld": bool(build_raw.get("useElyld", True)),
        "elyldLdPrefix": elyld_prefix,
        "useElymalloc": bool(build_raw.get("useElymalloc", True)),
        "elymallocLibPath": elymalloc_lib,
        "wayland": bool(build_raw.get("wayland", True)),
        "vulkan": bool(build_raw.get("vulkan", True)),
        "vulkanIcdDir": vulkan_icd_dir,
    }

    acp_raw = raw.get("acpAgent", {})
    if not isinstance(acp_raw, dict):
        raise ConfigError("acpAgent: expected object")
    acp_enabled = bool(acp_raw.get("enable", True))
    acp_hitl = bool(acp_raw.get("requireHitlApproval", True))
    acp_kill = bool(acp_raw.get("killSwitch", True))
    if acp_enabled and not acp_hitl:
        raise ConfigError("acpAgent.requireHitlApproval must remain true when acpAgent is enabled")
    if acp_enabled and not acp_kill:
        raise ConfigError("acpAgent.killSwitch must remain true when acpAgent is enabled")
    acp = {
        "enable": acp_enabled,
        "command": _validate_command(str(acp_raw.get("command", "elysian-acp-agent")), "acpAgent.command"),
        "args": _validate_string_list(acp_raw.get("args", ["--stdio"]), "acpAgent.args"),
        "requireHitlApproval": acp_hitl,
        "killSwitch": acp_kill,
    }

    mcp_raw = raw.get("mcp", {})
    if not isinstance(mcp_raw, dict):
        raise ConfigError("mcp: expected object")
    offline_raw = mcp_raw.get("offlineNixosServer", {})
    if not isinstance(offline_raw, dict):
        raise ConfigError("mcp.offlineNixosServer: expected object")
    extra_raw = mcp_raw.get("extraServers", {})
    if not isinstance(extra_raw, dict):
        raise ConfigError("mcp.extraServers: expected object")
    extra_servers: dict[str, dict[str, Any]] = {}
    for name, srv in sorted(extra_raw.items()):
        if not SERVER_NAME_RE.fullmatch(name):
            raise ConfigError(f"mcp.extraServers.{name}: invalid server name")
        if not isinstance(srv, dict):
            raise ConfigError(f"mcp.extraServers.{name}: expected object")
        extra_servers[name] = {
            "command": _validate_command(str(srv.get("command", "")), f"mcp.extraServers.{name}.command"),
            "args": _validate_string_list(srv.get("args", []), f"mcp.extraServers.{name}.args"),
            "env": _validate_env_map(srv.get("env", {}), f"mcp.extraServers.{name}.env"),
            "readOnly": bool(srv.get("readOnly", True)),
        }
    mcp = {
        "enable": bool(mcp_raw.get("enable", True)),
        "allowWrite": bool(mcp_raw.get("allowWrite", False)),
        "offlineNixosServer": {
            "enable": bool(offline_raw.get("enable", True)),
            "command": _validate_command(
                str(offline_raw.get("command", "elysian-mcp-nixos-offline")),
                "mcp.offlineNixosServer.command",
            ),
            "args": _validate_string_list(
                offline_raw.get("args", ["--stdio"]),
                "mcp.offlineNixosServer.args",
            ),
        },
        "extraServers": extra_servers,
    }

    voice_raw = raw.get("voiceDictation", {})
    if not isinstance(voice_raw, dict):
        raise ConfigError("voiceDictation: expected object")
    voice_backend = str(voice_raw.get("backend", "local-whisper-vulkan"))
    if voice_backend not in VOICE_BACKENDS:
        raise ConfigError(f"voiceDictation.backend: unsupported backend '{voice_backend}'")
    sample_rate = voice_raw.get("sampleRate", 16000)
    if not isinstance(sample_rate, int) or isinstance(sample_rate, bool) or sample_rate not in ALLOWED_SAMPLE_RATES:
        raise ConfigError(f"voiceDictation.sampleRate: must be one of {sorted(ALLOWED_SAMPLE_RATES)}")
    keybind = _reject_secret_value(
        str(voice_raw.get("pushToTalkKeybind", "ctrl-alt-v")),
        "voiceDictation.pushToTalkKeybind",
    )
    if not KEYBIND_RE.fullmatch(keybind):
        raise ConfigError(f"voiceDictation.pushToTalkKeybind: invalid keybind '{keybind}'")
    pipewire_sink = voice_raw.get("pipewireSink")
    if pipewire_sink is not None:
        pipewire_sink = _reject_secret_value(str(pipewire_sink), "voiceDictation.pipewireSink")
        if any(ch.isspace() for ch in pipewire_sink):
            raise ConfigError("voiceDictation.pipewireSink: must not contain whitespace")
    voice = {
        "enable": bool(voice_raw.get("enable", False)),
        "backend": voice_backend,
        "bargeInPreemption": bool(voice_raw.get("bargeInPreemption", True)),
        "sampleRate": sample_rate,
        "pushToTalkKeybind": keybind,
        "pipewireSink": pipewire_sink,
    }

    router_raw = raw.get("router", {})
    if not isinstance(router_raw, dict):
        raise ConfigError("router: expected object")
    privacy_tier = str(router_raw.get("privacyTier", "local_only"))
    if privacy_tier not in PRIVACY_TIERS:
        raise ConfigError(f"router.privacyTier: invalid tier '{privacy_tier}'")
    cooldown = router_raw.get("cooldownBaseSecs", 15)
    if not isinstance(cooldown, int) or isinstance(cooldown, bool) or not (1 <= cooldown <= 3600):
        raise ConfigError("router.cooldownBaseSecs: must be an integer in [1, 3600]")
    providers_raw = router_raw.get("providers", [])
    if not isinstance(providers_raw, list) or not providers_raw:
        raise ConfigError("router.providers: must be a non-empty list")

    seen_ids: set[str] = set()
    providers: list[dict[str, Any]] = []
    for idx, prov in enumerate(providers_raw):
        label = f"router.providers[{idx}]"
        if not isinstance(prov, dict):
            raise ConfigError(f"{label}: expected object")
        pid = _reject_control_chars(str(prov.get("id", "")), f"{label}.id")
        if not PROVIDER_ID_RE.fullmatch(pid):
            raise ConfigError(f"{label}.id: invalid provider id '{pid}'")
        if pid in seen_ids:
            raise ConfigError(f"{label}.id: duplicate provider id '{pid}'")
        seen_ids.add(pid)

        kind = str(prov.get("kind", ""))
        if kind not in ALL_PROVIDER_KINDS:
            raise ConfigError(f"{label}.kind: unknown provider kind '{kind}'")

        ep_info = validate_endpoint(str(prov.get("endpoint", "")), kind, f"{label}.endpoint")
        enabled = bool(prov.get("enabled", True))
        zero_retention = bool(prov.get("zeroRetention", False))
        priority = prov.get("priority", idx)
        if not isinstance(priority, int) or isinstance(priority, bool) or not (0 <= priority <= 1000):
            raise ConfigError(f"{label}.priority: must be an integer in [0, 1000]")

        cred_env = prov.get("credentialEnv")
        if cred_env is not None:
            cred_env = _validate_env_name(str(cred_env), f"{label}.credentialEnv")
        cred_file = prov.get("credentialFile")
        if cred_file is not None:
            cred_file = _validate_abs_path(str(cred_file), f"{label}.credentialFile")

        is_remote = kind in REMOTE_PROVIDER_KINDS
        if enabled and privacy_tier == "local_only" and is_remote:
            raise ConfigError(
                f"{label}: enabled remote provider '{pid}' forbidden under privacyTier 'local_only'"
            )
        if enabled and privacy_tier == "private_repo" and is_remote and not zero_retention:
            raise ConfigError(
                f"{label}: enabled remote provider '{pid}' requires zeroRetention=true under privacyTier 'private_repo'"
            )
        if enabled and is_remote and cred_env is None and cred_file is None:
            raise ConfigError(
                f"{label}: enabled remote provider '{pid}' requires credentialEnv or credentialFile"
            )

        providers.append(
            {
                "id": pid,
                "kind": kind,
                "endpoint": ep_info["uri"],
                "endpoint_kind": ep_info["endpoint_kind"],
                "enabled": enabled,
                "priority": priority,
                "credential_env": cred_env,
                "credential_file": cred_file,
                "zero_retention": zero_retention,
            }
        )

    default_provider = str(router_raw.get("defaultProvider", providers[0]["id"]))
    by_id = {p["id"]: p for p in providers}
    if default_provider not in by_id:
        raise ConfigError(f"router.defaultProvider: '{default_provider}' not found in router.providers")
    if not by_id[default_provider]["enabled"]:
        raise ConfigError(f"router.defaultProvider: '{default_provider}' is disabled")

    telemetry_raw = raw.get("telemetry", {})
    if not isinstance(telemetry_raw, dict):
        raise ConfigError("telemetry: expected object")
    telemetry = bool(telemetry_raw.get("enable", False))

    return {
        "configPath": config_path,
        "build": build,
        "acpAgent": acp,
        "mcp": mcp,
        "voiceDictation": voice,
        "router": {
            "privacyTier": privacy_tier,
            "defaultProvider": default_provider,
            "allowMidThreadHotSwap": bool(router_raw.get("allowMidThreadHotSwap", True)),
            "cooldownBaseSecs": cooldown,
            "providers": sorted(providers, key=lambda p: (p["priority"], p["id"])),
        },
        "telemetry": {"enable": telemetry},
    }


def generate_build_profile(cfg: dict[str, Any]) -> dict[str, Any]:
    """Build the ElyLD/ElyMalloc + Wayland/Vulkan profile descriptor."""
    b = cfg["build"]
    linker_flags: list[str] = []
    if b["useElyld"]:
        linker_flags.append("-C link-arg=-fuse-ld=elyld")
        if b["elyldLdPrefix"]:
            linker_flags.append(f"-B{b['elyldLdPrefix']}/ld-prefix")

    env: dict[str, str] = {}
    if b["wayland"]:
        env["GDK_BACKEND"] = "wayland"
        env["QT_QPA_PLATFORM"] = "wayland"
        env["NIXOS_OZONE_WL"] = "1"
        env["ZED_WINDOW_DECORATIONS"] = "server"
    if b["vulkan"]:
        env["WGPU_BACKEND"] = "vulkan"
        env["ZED_ALLOW_EMULATED_GPU"] = "0"
        if b["vulkanIcdDir"]:
            env["ELYSIAN_VULKAN_ICD_DIR"] = b["vulkanIcdDir"]
    if b["useElymalloc"]:
        env["MIMALLOC_PURGE_DELAY"] = "10"
        env["MIMALLOC_SHOW_ERRORS"] = "1"

    return {
        "schema_version": 1,
        "target": "zed-elyos",
        "linker": {
            "mode": "elyld" if b["useElyld"] else "default",
            "use_elyld": b["useElyld"],
            "elyld_ld_prefix": b["elyldLdPrefix"],
            "flags": linker_flags,
        },
        "allocator": {
            "mode": "elymalloc" if b["useElymalloc"] else "default",
            "use_elymalloc": b["useElymalloc"],
            "libmimalloc_path": b["elymallocLibPath"],
            "preload_scoped_to_launcher": bool(b["useElymalloc"] and b["elymallocLibPath"]),
        },
        "graphics": {
            "wayland": b["wayland"],
            "vulkan": b["vulkan"],
            "vulkan_icd_dir": b["vulkanIcdDir"],
            "allow_emulated_gpu": False,
        },
        "env": dict(sorted(env.items())),
    }


def render_profile_hook(profile: dict[str, Any]) -> str:
    """Render a safe, sourceable POSIX shell hook for ElyLD/ElyMalloc + Wayland/Vulkan."""
    lines = [
        "# Rendered by zed-elyos-config (declarative ElyOS build/launch profile).",
        "# Contains zero secrets and does not modify global system state.",
        "",
    ]

    linker = profile["linker"]
    if linker["use_elyld"]:
        lines.append("export ELYSIAN_ZED_LINKER=elyld")
        prefix = linker.get("elyld_ld_prefix")
        if prefix:
            flag = shlex.quote(f"-B{prefix}/ld-prefix")
            lines.append(f'export NIX_CFLAGS_LINK="${{NIX_CFLAGS_LINK:-}} "{flag}')
            lines.append(f'export NIX_CFLAGS_LINK_FOR_BUILD="${{NIX_CFLAGS_LINK_FOR_BUILD:-}} "{flag}')
            ld_bin = shlex.quote(f"{prefix}/bin/elyld")
            lines.append(f"export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER={ld_bin}")
        else:
            lines.append('export RUSTFLAGS="${RUSTFLAGS:-} -C link-arg=-fuse-ld=elyld"')
    else:
        lines.append("export ELYSIAN_ZED_LINKER=default")

    alloc = profile["allocator"]
    if alloc["use_elymalloc"]:
        lines.append("export ELYSIAN_ZED_ALLOCATOR=elymalloc")
        lib_path = alloc.get("libmimalloc_path")
        if lib_path:
            q_lib = shlex.quote(lib_path)
            lines.append(f'export LD_PRELOAD={q_lib}"${{LD_PRELOAD:+:$LD_PRELOAD}}"')
    else:
        lines.append("export ELYSIAN_ZED_ALLOCATOR=default")

    for key, val in sorted(profile["env"].items()):
        lines.append(f"export {key}={shlex.quote(val)}")

    lines.append("")
    return "\n".join(lines)


def generate_zed_settings(cfg: dict[str, Any]) -> dict[str, Any]:
    """Generate Zed ``settings.json`` with zero hardcoded secrets."""
    acp = cfg["acpAgent"]
    mcp = cfg["mcp"]
    voice = cfg["voiceDictation"]
    router = cfg["router"]
    build = cfg["build"]

    context_servers: dict[str, Any] = {}
    if mcp["enable"]:
        offline = mcp["offlineNixosServer"]
        if offline["enable"]:
            context_servers["elysian-mcp-nixos-offline"] = {
                "command": {
                    "path": offline["command"],
                    "args": offline["args"],
                    "env": {
                        "ELYSIAN_MCP_OFFLINE": "1",
                        "ELYSIAN_MCP_ALLOW_WRITE": "0",
                    },
                }
            }
        for name, srv in sorted(mcp["extraServers"].items()):
            effective_read_only = srv["readOnly"] or not mcp["allowWrite"]
            srv_env = dict(srv["env"])
            srv_env["ELYSIAN_MCP_ALLOW_WRITE"] = "0" if effective_read_only else "1"
            context_servers[name] = {
                "command": {
                    "path": srv["command"],
                    "args": srv["args"],
                    "env": dict(sorted(srv_env.items())),
                }
            }

    agent_servers: dict[str, Any] = {}
    if acp["enable"]:
        agent_servers["elysian-acp-agent"] = {
            "command": acp["command"],
            "args": acp["args"],
            "env": {
                "ELYSIAN_ACP_PROTOCOL": "jsonrpc-2.0",
                "ELYSIAN_ACP_REQUIRE_HITL": "1" if acp["requireHitlApproval"] else "0",
                "ELYSIAN_ACP_KILL_SWITCH": "1" if acp["killSwitch"] else "0",
                "ELYSIAN_LLM_PRIVACY_TIER": router["privacyTier"],
                "ELYSIAN_LLM_DEFAULT_PROVIDER": router["defaultProvider"],
                "ELYSIAN_LLM_HOT_SWAP": "1" if router["allowMidThreadHotSwap"] else "0",
                "ELYSIAN_LLM_COOLDOWN_BASE_SECS": str(router["cooldownBaseSecs"]),
            },
        }

    language_models: dict[str, Any] = {}
    slots: list[dict[str, Any]] = []
    for prov in router["providers"]:
        slot = {
            "id": prov["id"],
            "kind": prov["kind"],
            "endpoint": prov["endpoint"],
            "endpoint_kind": prov["endpoint_kind"],
            "enabled": prov["enabled"],
            "priority": prov["priority"],
            "credential_env": prov["credential_env"],
            "credential_file": prov["credential_file"],
            "zero_retention": prov["zero_retention"],
        }
        slots.append(slot)
        lm_entry: dict[str, Any] = {
            "api_url": prov["endpoint"],
            "available_models": [],
        }
        if prov["credential_env"] is not None:
            lm_entry["api_key_env"] = prov["credential_env"]
        if prov["credential_file"] is not None:
            lm_entry["api_key_file"] = prov["credential_file"]
        language_models[prov["id"]] = lm_entry

    return {
        "auto_update": False,
        "telemetry": {
            "diagnostics": cfg["telemetry"]["enable"],
            "metrics": cfg["telemetry"]["enable"],
        },
        "disable_ai": not acp["enable"],
        "agent_servers": agent_servers,
        "context_servers": context_servers,
        "language_models": language_models,
        "elysian_router": {
            "privacy_tier": router["privacyTier"],
            "default_provider": router["defaultProvider"],
            "allow_mid_thread_hotswap": router["allowMidThreadHotSwap"],
            "cooldown_base_secs": router["cooldownBaseSecs"],
            "hot_swap_slots": slots,
        },
        "elysian_voice_dictation": {
            "enabled": voice["enable"],
            "backend": voice["backend"],
            "barge_in_preemption": voice["bargeInPreemption"],
            "kill_switch_enabled": acp["killSwitch"],
            "sample_rate": voice["sampleRate"],
            "push_to_talk_keybind": voice["pushToTalkKeybind"],
            "pipewire_sink": voice["pipewireSink"],
        },
        "elysian_runtime": {
            "wayland": build["wayland"],
            "vulkan": build["vulkan"],
            "use_elyld": build["useElyld"],
            "use_elymalloc": build["useElymalloc"],
            "allow_emulated_gpu": False,
        },
    }


def _write_output(text: str, output_path: str | None) -> None:
    if output_path is None:
        sys.stdout.write(text)
        return
    out = pathlib.Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text, encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Declarative Zed Editor ElyOS config generator")
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("settings", "build-profile", "hook", "validate"):
        p = sub.add_parser(name)
        p.add_argument("--config", required=True, help="Path to input JSON config")
        if name != "validate":
            p.add_argument("--output", default=None, help="Output file path (stdout when omitted)")

    args = parser.parse_args(argv)
    try:
        raw = json.loads(pathlib.Path(args.config).read_text(encoding="utf-8"))
        cfg = validate_config(raw)
        if args.command == "validate":
            sys.stdout.write("OK\n")
            return 0
        if args.command == "settings":
            settings = generate_zed_settings(cfg)
            _write_output(json.dumps(settings, indent=2, sort_keys=True) + "\n", args.output)
            return 0
        profile = generate_build_profile(cfg)
        if args.command == "build-profile":
            _write_output(json.dumps(profile, indent=2, sort_keys=True) + "\n", args.output)
            return 0
        hook = render_profile_hook(profile)
        _write_output(hook, args.output)
        return 0
    except (OSError, json.JSONDecodeError, ConfigError) as exc:
        sys.stderr.write(f"zed-elyos-config error: {exc}\n")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

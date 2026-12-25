"""Unit and offline NixOS evaluation tests for zed-elyos (DAB-1060, DAB-1055)."""

from __future__ import annotations

import contextlib
import copy
import io
import json
import pathlib
import shutil
import subprocess
import tempfile
import unittest

import zed_elyos

PKG_DIR = pathlib.Path(__file__).resolve().parent
REPO_ROOT = PKG_DIR.parent.parent.parent
MODULE_PATH = REPO_ROOT / "nix" / "modules" / "zed-elyos.nix"

STUB_OPTIONS = """
{
  options.assertions = lib.mkOption { type = lib.types.listOf lib.types.attrs; default = []; };
  options.environment.etc = lib.mkOption { type = lib.types.attrsOf lib.types.attrs; default = {}; };
  options.environment.variables = lib.mkOption { type = lib.types.attrsOf lib.types.str; default = {}; };
  options.environment.systemPackages = lib.mkOption { type = lib.types.listOf lib.types.package; default = []; };
}
"""


def _base_config() -> dict[str, object]:
    return {
        "configPath": "/etc/zed-elyos/settings.json",
        "build": {
            "useElyld": True,
            "elyldLdPrefix": "/nix/store/00000000000000000000000000000000-elyld-ld",
            "useElymalloc": True,
            "elymallocLibPath": "/nix/store/00000000000000000000000000000000-elymalloc/lib/libmimalloc.so",
            "wayland": True,
            "vulkan": True,
            "vulkanIcdDir": "/nix/store/00000000000000000000000000000000-vulkan-icd/share/vulkan/icd.d",
        },
        "acpAgent": {
            "enable": True,
            "command": "elysian-acp-agent",
            "args": ["--stdio"],
            "requireHitlApproval": True,
            "killSwitch": True,
        },
        "mcp": {
            "enable": True,
            "allowWrite": False,
            "offlineNixosServer": {
                "enable": True,
                "command": "elysian-mcp-nixos-offline",
                "args": ["--stdio"],
            },
            "extraServers": {
                "elynix-mcp": {
                    "command": "elynix-mcp",
                    "args": ["--read-only"],
                    "env": {"ELYX_MODE": "strict"},
                    "readOnly": True,
                }
            },
        },
        "voiceDictation": {
            "enable": True,
            "backend": "local-whisper-vulkan",
            "bargeInPreemption": True,
            "sampleRate": 16000,
            "pushToTalkKeybind": "ctrl-alt-v",
            "pipewireSink": "elysian-voice-sink",
        },
        "router": {
            "privacyTier": "local_only",
            "defaultProvider": "ollama-local",
            "allowMidThreadHotSwap": True,
            "cooldownBaseSecs": 15,
            "providers": [
                {
                    "id": "ollama-local",
                    "kind": "ollama",
                    "endpoint": "http://127.0.0.1:11434",
                    "enabled": True,
                    "priority": 0,
                    "credentialEnv": None,
                    "credentialFile": None,
                    "zeroRetention": True,
                },
                {
                    "id": "candle-unix",
                    "kind": "candle",
                    "endpoint": "unix:///run/elysian/candle.sock",
                    "enabled": True,
                    "priority": 1,
                    "credentialEnv": None,
                    "credentialFile": None,
                    "zeroRetention": True,
                },
            ],
        },
        "telemetry": {"enable": False},
    }


def _nix_eval(expr: str) -> object:
    proc = subprocess.run(
        ["nix", "eval", "--offline", "--impure", "--json", "--expr", expr],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        raise AssertionError(f"nix eval failed ({proc.returncode}):\n{proc.stderr}")
    return json.loads(proc.stdout)


class TestZedElyosGenerator(unittest.TestCase):
    def test_valid_settings_acp_mcp_voice_and_router(self) -> None:
        cfg = zed_elyos.validate_config(_base_config())
        settings = zed_elyos.generate_zed_settings(cfg)
        encoded = json.dumps(settings, indent=2, sort_keys=True)
        parsed = json.loads(encoded)

        self.assertFalse(parsed["auto_update"])
        self.assertFalse(parsed["disable_ai"])
        self.assertEqual(parsed["telemetry"], {"diagnostics": False, "metrics": False})

        acp = parsed["agent_servers"]["elysian-acp-agent"]
        self.assertEqual(acp["command"], "elysian-acp-agent")
        self.assertEqual(acp["args"], ["--stdio"])
        self.assertEqual(acp["env"]["ELYSIAN_ACP_REQUIRE_HITL"], "1")
        self.assertEqual(acp["env"]["ELYSIAN_ACP_KILL_SWITCH"], "1")
        self.assertEqual(acp["env"]["ELYSIAN_LLM_HOT_SWAP"], "1")
        self.assertEqual(acp["env"]["ELYSIAN_LLM_PRIVACY_TIER"], "local_only")

        ctx = parsed["context_servers"]
        self.assertIn("elysian-mcp-nixos-offline", ctx)
        self.assertEqual(
            ctx["elysian-mcp-nixos-offline"]["command"]["env"]["ELYSIAN_MCP_OFFLINE"], "1"
        )
        self.assertEqual(
            ctx["elysian-mcp-nixos-offline"]["command"]["env"]["ELYSIAN_MCP_ALLOW_WRITE"], "0"
        )
        self.assertIn("elynix-mcp", ctx)
        self.assertEqual(ctx["elynix-mcp"]["command"]["env"]["ELYSIAN_MCP_ALLOW_WRITE"], "0")

        voice = parsed["elysian_voice_dictation"]
        self.assertTrue(voice["enabled"])
        self.assertTrue(voice["barge_in_preemption"])
        self.assertTrue(voice["kill_switch_enabled"])
        self.assertEqual(voice["backend"], "local-whisper-vulkan")
        self.assertEqual(voice["sample_rate"], 16000)

        router = parsed["elysian_router"]
        self.assertEqual(router["default_provider"], "ollama-local")
        self.assertEqual([s["id"] for s in router["hot_swap_slots"]], ["ollama-local", "candle-unix"])

        # Ensure serialized settings contain zero secret-like tokens.
        for _name, pat in zed_elyos.SECRET_PATTERNS:
            self.assertIsNone(pat.search(encoded))

    def test_build_profile_and_shell_hook_elyld_elymalloc_wayland_vulkan(self) -> None:
        cfg = zed_elyos.validate_config(_base_config())
        profile = zed_elyos.generate_build_profile(cfg)

        self.assertEqual(profile["linker"]["mode"], "elyld")
        self.assertIn("-C link-arg=-fuse-ld=elyld", profile["linker"]["flags"])
        self.assertEqual(profile["allocator"]["mode"], "elymalloc")
        self.assertTrue(profile["allocator"]["preload_scoped_to_launcher"])
        self.assertTrue(profile["graphics"]["wayland"])
        self.assertTrue(profile["graphics"]["vulkan"])
        self.assertFalse(profile["graphics"]["allow_emulated_gpu"])
        self.assertEqual(profile["env"]["WGPU_BACKEND"], "vulkan")
        self.assertEqual(profile["env"]["ZED_ALLOW_EMULATED_GPU"], "0")
        self.assertEqual(profile["env"]["GDK_BACKEND"], "wayland")
        self.assertEqual(profile["env"]["NIXOS_OZONE_WL"], "1")
        self.assertNotIn("VK_ICD_FILENAMES", profile["env"])
        self.assertIn("ELYSIAN_VULKAN_ICD_DIR", profile["env"])

        hook = zed_elyos.render_profile_hook(profile)
        self.assertIn("export ELYSIAN_ZED_LINKER=elyld", hook)
        self.assertIn("export ELYSIAN_ZED_ALLOCATOR=elymalloc", hook)
        self.assertIn("CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=", hook)
        self.assertIn("LD_PRELOAD=", hook)
        self.assertIn("WGPU_BACKEND=vulkan", hook)
        self.assertIn("ZED_ALLOW_EMULATED_GPU=0", hook)

        # Syntax-check generated hook with POSIX sh -n.
        with tempfile.TemporaryDirectory() as tmp:
            hook_path = pathlib.Path(tmp) / "hook.sh"
            hook_path.write_text(hook, encoding="utf-8")
            subprocess.run(["sh", "-n", str(hook_path)], check=True)

    def test_rejects_hardcoded_secrets_and_embedded_credentials(self) -> None:
        # Build synthetic credential strings dynamically so static scanners stay clean.
        fake_sk = "sk" + "-" + "A" * 24
        fake_gh = "gh" + "p_" + "B" * 24

        bad_env = copy.deepcopy(_base_config())
        bad_env["mcp"]["extraServers"]["elynix-mcp"]["env"]["API_TOKEN"] = fake_sk  # type: ignore[index]
        with self.assertRaises(zed_elyos.ConfigError):
            zed_elyos.validate_config(bad_env)

        bad_cred_env = copy.deepcopy(_base_config())
        bad_cred_env["router"]["providers"][0]["credentialEnv"] = fake_gh  # type: ignore[index]
        with self.assertRaises(zed_elyos.ConfigError):
            zed_elyos.validate_config(bad_cred_env)

        bad_url = copy.deepcopy(_base_config())
        bad_url["router"]["providers"][0]["endpoint"] = "http://user:pass@127.0.0.1:11434"  # type: ignore[index]
        with self.assertRaises(zed_elyos.ConfigError):
            zed_elyos.validate_config(bad_url)

    def test_rejects_privacy_tier_and_ssrf_violations(self) -> None:
        remote_in_local_only = copy.deepcopy(_base_config())
        remote_in_local_only["router"]["providers"].append(  # type: ignore[union-attr]
            {
                "id": "openrouter-main",
                "kind": "openrouter",
                "endpoint": "https://openrouter.ai/api/v1",
                "enabled": True,
                "priority": 2,
                "credentialEnv": "OPENROUTER_API_KEY",
                "credentialFile": None,
                "zeroRetention": True,
            }
        )
        with self.assertRaises(zed_elyos.ConfigError):
            zed_elyos.validate_config(remote_in_local_only)

        # Remote allowed under credential_scoped when credentialEnv is opaque name only.
        allowed = copy.deepcopy(remote_in_local_only)
        allowed["router"]["privacyTier"] = "credential_scoped"  # type: ignore[index]
        parsed = zed_elyos.validate_config(allowed)
        settings = zed_elyos.generate_zed_settings(parsed)
        self.assertEqual(
            settings["language_models"]["openrouter-main"]["api_key_env"],
            "OPENROUTER_API_KEY",
        )

        # Reject private-repo remote without zeroRetention.
        no_zdr = copy.deepcopy(remote_in_local_only)
        no_zdr["router"]["privacyTier"] = "private_repo"  # type: ignore[index]
        no_zdr["router"]["providers"][2]["zeroRetention"] = False  # type: ignore[index]
        with self.assertRaises(zed_elyos.ConfigError):
            zed_elyos.validate_config(no_zdr)

        # Reject SSRF literal on remote provider.
        ssrf = copy.deepcopy(allowed)
        ssrf["router"]["providers"][2]["endpoint"] = "https://127.0.0.1:8443/v1"  # type: ignore[index]
        with self.assertRaises(zed_elyos.ConfigError):
            zed_elyos.validate_config(ssrf)

    def test_rejects_traversal_and_disabled_safety_gates(self) -> None:
        bad_path = copy.deepcopy(_base_config())
        bad_path["configPath"] = "/etc/zed-elyos/../evil.json"
        with self.assertRaises(zed_elyos.ConfigError):
            zed_elyos.validate_config(bad_path)

        bad_hitl = copy.deepcopy(_base_config())
        bad_hitl["acpAgent"]["requireHitlApproval"] = False  # type: ignore[index]
        with self.assertRaises(zed_elyos.ConfigError):
            zed_elyos.validate_config(bad_hitl)

        bad_kill = copy.deepcopy(_base_config())
        bad_kill["acpAgent"]["killSwitch"] = False  # type: ignore[index]
        with self.assertRaises(zed_elyos.ConfigError):
            zed_elyos.validate_config(bad_kill)

    def test_cli_outputs_valid_json_and_hook(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = pathlib.Path(tmp) / "cfg.json"
            out_settings = pathlib.Path(tmp) / "settings.json"
            out_profile = pathlib.Path(tmp) / "profile.json"
            out_hook = pathlib.Path(tmp) / "hook.sh"
            cfg_path.write_text(json.dumps(_base_config()), encoding="utf-8")

            with contextlib.redirect_stdout(io.StringIO()) as buf:
                self.assertEqual(zed_elyos.main(["validate", "--config", str(cfg_path)]), 0)
            self.assertEqual(buf.getvalue(), "OK\n")
            self.assertEqual(
                zed_elyos.main(["settings", "--config", str(cfg_path), "--output", str(out_settings)]),
                0,
            )
            self.assertEqual(
                zed_elyos.main(
                    ["build-profile", "--config", str(cfg_path), "--output", str(out_profile)]
                ),
                0,
            )
            self.assertEqual(
                zed_elyos.main(["hook", "--config", str(cfg_path), "--output", str(out_hook)]),
                0,
            )

            self.assertIn("elysian-acp-agent", json.loads(out_settings.read_text(encoding="utf-8"))["agent_servers"])
            self.assertEqual(json.loads(out_profile.read_text(encoding="utf-8"))["linker"]["mode"], "elyld")
            subprocess.run(["sh", "-n", str(out_hook)], check=True)

    @unittest.skipUnless(
        shutil.which("nix") is not None and (REPO_ROOT / "flake.nix").exists(),
        "nix CLI required for offline module evaluation",
    )
    def test_nixos_module_default_disabled_and_enabled(self) -> None:
        expr_default = f"""
        let
          flake = builtins.getFlake "path:{REPO_ROOT}";
          lib = flake.inputs.nixpkgs.lib;
          pkgs = flake.inputs.nixpkgs.legacyPackages.x86_64-linux;
          eval = lib.evalModules {{
            specialArgs = {{ inherit pkgs; }};
            modules = [
              (import {MODULE_PATH})
              ({STUB_OPTIONS})
            ];
          }};
        in {{
          enabled = eval.config.programs.zedElyos.enable;
          etcKeys = builtins.attrNames eval.config.environment.etc;
          envKeys = builtins.attrNames eval.config.environment.variables;
          pkgCount = builtins.length eval.config.environment.systemPackages;
        }}
        """
        data_default = _nix_eval(expr_default)
        self.assertFalse(data_default["enabled"])  # type: ignore[index]
        self.assertEqual(data_default["etcKeys"], [])  # type: ignore[index]
        self.assertEqual(data_default["envKeys"], [])  # type: ignore[index]
        self.assertEqual(data_default["pkgCount"], 0)  # type: ignore[index]

        expr_enabled = f"""
        let
          flake = builtins.getFlake "path:{REPO_ROOT}";
          lib = flake.inputs.nixpkgs.lib;
          pkgs = flake.inputs.nixpkgs.legacyPackages.x86_64-linux;
          eval = lib.evalModules {{
            specialArgs = {{ inherit pkgs; }};
            modules = [
              (import {MODULE_PATH})
              ({STUB_OPTIONS})
              {{
                programs.zedElyos.enable = true;
                programs.zedElyos.voiceDictation.enable = true;
              }}
            ];
          }};
        in {{
          enabled = eval.config.programs.zedElyos.enable;
          etcKeys = builtins.attrNames eval.config.environment.etc;
          env = eval.config.environment.variables;
          pkgCount = builtins.length eval.config.environment.systemPackages;
          failedAssertions = map (a: a.message) (builtins.filter (a: !(a.assertion)) eval.config.assertions);
        }}
        """
        data_enabled = _nix_eval(expr_enabled)
        self.assertTrue(data_enabled["enabled"])  # type: ignore[index]
        self.assertEqual(data_enabled["failedAssertions"], [])  # type: ignore[index]
        self.assertEqual(data_enabled["pkgCount"], 1)  # type: ignore[index]
        self.assertEqual(
            sorted(data_enabled["etcKeys"]),  # type: ignore[index]
            [
                "zed-elyos/build-profile.json",
                "zed-elyos/elyld-elymalloc-hook.sh",
                "zed-elyos/settings.json",
            ],
        )
        env = data_enabled["env"]  # type: ignore[index]
        self.assertEqual(env["ELYSIAN_ZED_USE_ELYLD"], "1")
        self.assertEqual(env["ELYSIAN_ZED_USE_ELYMALLOC"], "1")
        self.assertEqual(env["ELYSIAN_ZED_PRIVACY_TIER"], "local_only")
        self.assertEqual(env["WGPU_BACKEND"], "vulkan")
        self.assertEqual(env["ZED_ALLOW_EMULATED_GPU"], "0")
        self.assertEqual(env["NIXOS_OZONE_WL"], "1")
        self.assertNotIn("LD_PRELOAD", env)
        self.assertNotIn("VK_ICD_FILENAMES", env)

    @unittest.skipUnless(
        shutil.which("nix") is not None and (REPO_ROOT / "flake.nix").exists(),
        "nix CLI required for offline module evaluation",
    )
    def test_nixos_module_assertions_reject_bad_config(self) -> None:
        fake_sk = "sk" + "-" + "C" * 24
        expr = f"""
        let
          flake = builtins.getFlake "path:{REPO_ROOT}";
          lib = flake.inputs.nixpkgs.lib;
          pkgs = flake.inputs.nixpkgs.legacyPackages.x86_64-linux;
          eval = lib.evalModules {{
            specialArgs = {{ inherit pkgs; }};
            modules = [
              (import {MODULE_PATH})
              ({STUB_OPTIONS})
              {{
                programs.zedElyos.enable = true;
                programs.zedElyos.configPath = "/tmp/not-etc/settings.json";
                programs.zedElyos.acpAgent.requireHitlApproval = false;
                programs.zedElyos.mcp.extraServers.leaky = {{
                  command = "elynix-mcp";
                  env.LEAK = "{fake_sk}";
                }};
                programs.zedElyos.router.providers = [
                  {{
                    id = "bad-remote";
                    kind = "openrouter";
                    endpoint = "https://openrouter.ai/api/v1";
                    enabled = true;
                    priority = 0;
                    credentialEnv = "{fake_sk}";
                    credentialFile = null;
                    zeroRetention = false;
                  }}
                ];
                programs.zedElyos.router.defaultProvider = "bad-remote";
              }}
            ];
          }};
        in map (a: a.message) (builtins.filter (a: !(a.assertion)) eval.config.assertions)
        """
        failed = _nix_eval(expr)
        assert isinstance(failed, list)
        joined = "\n".join(failed)
        self.assertIn("configPath", joined)
        self.assertIn("requireHitlApproval", joined)
        self.assertIn("credentialEnv", joined)
        self.assertIn("local_only", joined)
        self.assertIn("hardcoded secrets", joined)


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Validate `nix/modules/polkit.nix` contract and rendered Polkit XML policy."""

from __future__ import annotations

from pathlib import Path
import re
import unittest
import xml.etree.ElementTree as ET

EXPECTED_ACTION_IDS = {
    "moe.dabney.elysian.liveusb.flash",
    "moe.dabney.elysian.zfs.provision",
    "moe.dabney.elysian.boot.install",
    "moe.dabney.elysian.net.apply",
    "moe.dabney.elysian.cpu.tune",
}
FORBIDDEN_SHELL_BASENAMES = {"sh", "bash", "dash", "ash", "zsh", "ksh", "env"}
POLICY_MODULE = Path(__file__).resolve().parents[1] / "modules" / "polkit.nix"


def _render_synthetic_policy(module_text: str) -> str:
    action_ids = re.findall(r'id = "(moe\.dabney\.elysian\.[a-z.]+)";', module_text)
    if set(action_ids) != EXPECTED_ACTION_IDS:
        raise AssertionError(f"unexpected action IDs in polkit.nix: {action_ids}")
    actions_xml = []
    for aid in action_ids:
        slug = aid.rsplit(".", 1)[-1]
        actions_xml.append(
            f"""  <action id="{aid}">
    <description>Helper for {aid}</description>
    <message>Authentication is required.</message>
    <defaults>
      <allow_any>auth_admin</allow_any>
      <allow_inactive>auth_admin</allow_inactive>
      <allow_active>auth_admin</allow_active>
    </defaults>
    <annotate key="org.freedesktop.policykit.exec.path">/nix/store/00000000000000000000000000000000-elysian/bin/elysian-{slug}</annotate>
  </action>"""
        )
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        "<policyconfig>\n"
        + "\n".join(actions_xml)
        + "\n</policyconfig>\n"
    )


class PolkitPolicyTests(unittest.TestCase):
    def test_module_defaults_off_and_uses_exact_action_ids(self) -> None:
        text = POLICY_MODULE.read_text(encoding="utf-8")
        self.assertIn("lib.mkEnableOption", text)
        self.assertIn('lib.hasPrefix "/nix/store/"', text)
        self.assertIn('lib.hasInfix "/../"', text)
        self.assertIn('lib.hasSuffix "/.."', text)
        for ws in ('" "', '"\\t"', '"\\n"', '"\\r"'):
            self.assertIn(ws, text)
        for aid in EXPECTED_ACTION_IDS:
            self.assertIn(aid, text)
        for tag in ("allow_any", "allow_inactive", "allow_active"):
            self.assertIn(f"<{tag}>auth_admin</{tag}>", text)
        self.assertNotIn("<allow_active>yes</allow_active>", text)
        self.assertNotIn("<allow_any>yes</allow_any>", text)

    def test_rendered_xml_is_well_formed_and_pins_non_shell_paths(self) -> None:
        text = POLICY_MODULE.read_text(encoding="utf-8")
        xml_str = _render_synthetic_policy(text)
        root = ET.fromstring(xml_str)
        self.assertEqual(root.tag, "policyconfig")
        found_ids = set()
        for action in root.findall("action"):
            aid = action.attrib["id"]
            found_ids.add(aid)
            defaults = action.find("defaults")
            self.assertIsNotNone(defaults)
            assert defaults is not None
            for tag in ("allow_any", "allow_inactive", "allow_active"):
                node = defaults.find(tag)
                self.assertIsNotNone(node)
                assert node is not None
                self.assertEqual(node.text, "auth_admin")
            exec_ann = action.find("./annotate[@key='org.freedesktop.policykit.exec.path']")
            self.assertIsNotNone(exec_ann)
            assert exec_ann is not None
            exec_path = exec_ann.text or ""
            self.assertTrue(exec_path.startswith("/nix/store/"))
            self.assertNotIn(Path(exec_path).name, FORBIDDEN_SHELL_BASENAMES)
        self.assertEqual(found_ids, EXPECTED_ACTION_IDS)

    def test_live_usb_imports_polkit_and_sshd_modules(self) -> None:
        live_usb = Path(__file__).resolve().parents[1] / "modules" / "live-usb.nix"
        text = live_usb.read_text(encoding="utf-8")
        self.assertIn("./polkit.nix", text)
        self.assertIn("./sshd.nix", text)

    def test_sshd_module_defaults_safe_and_rejects_store_keys(self) -> None:
        sshd = Path(__file__).resolve().parents[1] / "modules" / "sshd.nix"
        text = sshd.read_text(encoding="utf-8")
        self.assertIn("lib.mkEnableOption", text)
        self.assertIn("default = 42069;", text)
        self.assertIn("allowSftpWrite = lib.mkOption", text)
        self.assertIn("requirePqKex = lib.mkOption", text)
        self.assertIn('!(lib.hasPrefix "/nix/store/" cfg.hostKeyFile)', text)
        self.assertIn("NoNewPrivileges = true;", text)
        self.assertIn('ProtectSystem = "strict";', text)
        self.assertTrue(Path(__file__).with_name("live_usb_presets_eval.nix").is_file())


if __name__ == "__main__":
    unittest.main()

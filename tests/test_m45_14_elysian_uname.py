"""Contract tests for M45.14 Track B (DAB-1961): pure-safe elysian-uname wiring."""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
UUTILS_MOD = REPO_ROOT / "nix" / "modules" / "uutils-coreutils.nix"
SUBHOST_L1 = REPO_ROOT / "nix" / "subhost-l1-system.nix"
DESKTOP_EX = REPO_ROOT / "nix" / "examples" / "example-full-stack-desktop.nix"
DEV_ENV_L0 = REPO_ROOT / "nix" / "modules" / "elysian-dev-env.nix"
FLAKE_NIX = REPO_ROOT / "flake.nix"
CRATE_DIR = REPO_ROOT / "crates" / "elysian-uname"


class M4514ElysianUnameTests(unittest.TestCase):
    """Static and live Nix eval invariants for elysian-uname across targets."""

    def test_required_files_and_forbid_unsafe(self) -> None:
        for rel in (
            "Cargo.toml",
            "README.md",
            "src/lib.rs",
            "src/main.rs",
            "src/kani_proofs.rs",
        ):
            self.assertTrue((CRATE_DIR / rel).is_file(), rel)
        self.assertTrue(
            (REPO_ROOT / "formal" / "verus" / "m45_14_elysian_uname.rs").is_file()
        )
        self.assertTrue((REPO_ROOT / "formal" / "lean" / "ElysianUname.lean").is_file())
        self.assertTrue(
            (
                REPO_ROOT / "formal" / "proof-manifest.d" / "m45-14-elysian-uname.toml"
            ).is_file()
        )
        for rs in ("src/lib.rs", "src/main.rs"):
            text = (CRATE_DIR / rs).read_text(encoding="utf-8")
            self.assertIn("#![forbid(unsafe_code)]", text, rs)
        kani_text = (CRATE_DIR / "src" / "kani_proofs.rs").read_text(encoding="utf-8")
        self.assertNotIn("kani::" + "assume", kani_text)

    def test_uutils_module_and_l0_isolation(self) -> None:
        uutils = UUTILS_MOD.read_text(encoding="utf-8")
        self.assertIn("useElysianUname = lib.mkOption", uutils)
        self.assertIn("elysianUnamePackage = lib.mkOption", uutils)
        self.assertIn('ln -sf ${lib.escapeShellArg "${cfg.elysianUnamePackage}/bin/elysian-uname"} "$out/bin/uname"', uutils)
        l0 = DEV_ENV_L0.read_text(encoding="utf-8")
        self.assertNotIn("uutilsCoreutils", l0)
        self.assertNotIn("elysianUname", l0)

    def test_live_nix_eval_targets(self) -> None:
        if shutil.which("nix") is None:
            self.skipTest("nix unavailable")
        expr = r"""
let
  f = builtins.getFlake (toString ./.);
  l1 = f.nixosConfigurations.subhost-l1.config.elysian.uutilsCoreutils;
  usb = f.nixosConfigurations.elysian-live-usb.config.elysian.uutilsCoreutils;
  desk = f.nixosConfigurations.example-full-stack-desktop.config.elysian.uutilsCoreutils;
in {
  l1 = { use = l1.useElysianUname; pkg = l1.elysianUnamePackage.name or null; };
  usb = { use = usb.useElysianUname; pkg = usb.elysianUnamePackage.name or null; };
  desk = { use = desk.useElysianUname; pkg = desk.elysianUnamePackage.name or null; };
  exported = f.packages.x86_64-linux ? elysian-uname;
}
"""
        proc = subprocess.run(
            ["nix", "eval", "--json", "--impure", "--expr", expr],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(proc.stdout)
        self.assertTrue(data["exported"])
        for target in ("l1", "usb", "desk"):
            self.assertTrue(data[target]["use"], target)
            self.assertTrue(
                (data[target]["pkg"] or "").startswith("elysian-uname-"),
                f"{target}: {data[target]}",
            )


if __name__ == "__main__":
    unittest.main()

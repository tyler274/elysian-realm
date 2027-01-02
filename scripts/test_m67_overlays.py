#!/usr/bin/env python3
"""Offline validation tests for M67.5 desktop/media Rust overlay module and docs.

Part of Wave 34 Track 34D (DAB-3674). Validates doc/registry coverage, hygiene,
Nix syntax (via nix-instantiate --parse when available), and pure offline NixOS
module evaluation assertions without performing any Nix or Rust builds.

License: MIT OR Apache-2.0
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import re
import shutil
import subprocess
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
NIX_MODULE = REPO_ROOT / "nix" / "modules" / "elysian-rust-media-parsers.nix"
ADOPTION_DOC = REPO_ROOT / "docs" / "architecture" / "m67-desktop-media-adoption.md"
CENSUS_SCRIPT = REPO_ROOT / "scripts" / "audit-c-closures.py"

EXPECTED_FAMILIES = (
    "fontations",
    "harfrust",
    "rav1d",
    "zune-jpeg",
    "png",
    "elysian-wayland-core",
    "xkbcommon",
)

EXPECTED_SONAMES = (
    "libfreetype.so.6",
    "libfontconfig.so.1",
    "libharfbuzz.so.0",
    "libdav1d.so.7",
    "libavif.so.16",
    "libjpeg.so.62",
    "libjpeg.so.8",
    "libpng16.so.16",
    "libwayland-client.so.0",
    "libwayland-server.so.0",
    "libxkbcommon.so.0",
)

DENIED_PREFIXES = (
    "/dev",
    "/etc",
    "/boot",
    "/proc",
    "/sys",
    "/tmp",
    "/var/tmp",
    "/home",
    "/root",
    "/nix/store",
    "/rpool",
    "/var/lib/sbctl",
)


def _load_census_registry() -> tuple[tuple[str, str, str, str], ...]:
    spec = importlib.util.spec_from_file_location("audit_c_closures", CENSUS_SCRIPT)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.RUST_PORT_REGISTRY


def _nix_eval_json(expr: str) -> object:
    proc = subprocess.run(
        ["nix", "eval", "--offline", "--impure", "--json", "--expr", expr],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    return json.loads(proc.stdout)


class TestM67DesktopMediaOverlay(unittest.TestCase):
    def test_files_exist_and_pass_hygiene(self) -> None:
        for path in (NIX_MODULE, ADOPTION_DOC):
            self.assertTrue(path.is_file(), f"missing {path}")
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("\u2014", text, f"em dash in {path}")
            self.assertNotIn("\u2013", text, f"en dash in {path}")
            self.assertNotIn("\t", text, f"tab in {path}")
            self.assertIsNone(
                re.search(r"\bcoda(-agent)?\b", text, re.IGNORECASE),
                f"stale agent marker in {path}",
            )
            self.assertIsNone(
                re.search(
                    r"\b(co-authored-by|generated with|claude|anthropic|gemini|openai)\b",
                    text,
                    re.IGNORECASE,
                ),
                f"AI attribution marker in {path}",
            )

    def test_doc_and_module_cover_all_families_and_sonames(self) -> None:
        nix_text = NIX_MODULE.read_text(encoding="utf-8")
        doc_text = ADOPTION_DOC.read_text(encoding="utf-8")
        self.assertIn("DAB-3674", doc_text)
        self.assertIn("M67.5", doc_text)
        self.assertIn("PendingLive", doc_text)
        self.assertIn("enable = false", doc_text)

        for family in EXPECTED_FAMILIES:
            self.assertIn(family, nix_text, f"family {family} missing from nix module")
            self.assertIn(family, doc_text, f"family {family} missing from adoption doc")

        for soname in EXPECTED_SONAMES:
            self.assertIn(soname, nix_text, f"soname {soname} missing from nix module")
            self.assertIn(soname, doc_text, f"soname {soname} missing from adoption doc")

    def test_registry_alignment_with_audit_c_closures(self) -> None:
        registry = _load_census_registry()
        nix_text = NIX_MODULE.read_text(encoding="utf-8")
        covered = 0
        for prefix, _strategy, milestone, _port in registry:
            if "DAB-3674" in milestone or prefix.startswith("libwayland-"):
                self.assertIn(
                    prefix,
                    nix_text,
                    f"audit-c-closures entry {prefix} ({milestone}) missing from overlay",
                )
                covered += 1
        self.assertGreaterEqual(covered, 10)

    def test_nix_parse_and_offline_eval_matrix(self) -> None:
        if shutil.which("nix-instantiate") is None or shutil.which("nix") is None:
            self.skipTest("nix tooling unavailable")

        parse = subprocess.run(
            ["nix-instantiate", "--parse", str(NIX_MODULE)],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(parse.returncode, 0, parse.stderr)

        mod_path = str(NIX_MODULE)
        denied_nix = " ".join(f'"{p}"' for p in DENIED_PREFIXES)
        expr = f"""
let
  mod = import {mod_path};
  fakeLib = {{
    mkEnableOption = description: {{ type = "bool"; default = false; inherit description; }};
    mkOption = args: args;
    mkIf = cond: attrs: if cond then attrs else {{}};
    toLower = s: builtins.replaceStrings
      [ "A" "B" "C" "D" "E" "F" "G" "H" "I" "J" "K" "L" "M"
        "N" "O" "P" "Q" "R" "S" "T" "U" "V" "W" "X" "Y" "Z" ]
      [ "a" "b" "c" "d" "e" "f" "g" "h" "i" "j" "k" "l" "m"
        "n" "o" "p" "q" "r" "s" "t" "u" "v" "w" "x" "y" "z" ] s;
    hasPrefix = pref: s:
      let lp = builtins.stringLength pref;
      in builtins.stringLength s >= lp && builtins.substring 0 lp s == pref;
    hasSuffix = suf: s:
      let
        ls = builtins.stringLength s;
        lsu = builtins.stringLength suf;
      in ls >= lsu && builtins.substring (ls - lsu) lsu s == suf;
    hasInfix = sub: s:
      let
        parts = builtins.split (builtins.replaceStrings ["."] ["\\\\."] sub) s;
      in builtins.length parts > 1;
    concatMap = builtins.concatMap;
    concatMapStringsSep = sep: f: xs: builtins.concatStringsSep sep (map f xs);
    optional = cond: x: if cond then [ x ] else [];
    optionalAttrs = cond: attrs: if cond then attrs else {{}};
    types = {{
      bool = "bool";
      str = "str";
      package = "package";
      nullOr = x: "nullOr:" + x;
    }};
  }};
  baseCfg = {{
    enable = false;
    overlayDir = "/run/elysian-media-overlay";
    exposeLdLibraryPath = false;
    enableFontations = false;
    fontationsPackage = null;
    enableHarfrust = false;
    harfrustPackage = null;
    enableRav1d = false;
    rav1dPackage = null;
    enableZuneJpeg = false;
    zuneJpegPackage = null;
    enablePng = false;
    pngPackage = null;
    enableWaylandCore = false;
    waylandCorePackage = null;
    enableXkbcommon = false;
    xkbcommonPackage = null;
  }};
  evalWith = overrides:
    mod {{
      config.elysian.rustMediaParsers = baseCfg // overrides;
      lib = fakeLib;
      pkgs = null;
    }};
  failed = overrides:
    map (a: a.message) (builtins.filter (a: !a.assertion) ((evalWith overrides).config.assertions or []));
  off = (evalWith {{}}).config;
  onDefault = (evalWith {{ enable = true; }}).config;
  allPkg = {{ outPath = "/nix/store/mock-media"; }};
  onAll = (evalWith {{
    enable = true;
    enableFontations = true; fontationsPackage = allPkg;
    enableHarfrust = true; harfrustPackage = allPkg;
    enableRav1d = true; rav1dPackage = allPkg;
    enableZuneJpeg = true; zuneJpegPackage = allPkg;
    enablePng = true; pngPackage = allPkg;
    enableWaylandCore = true; waylandCorePackage = allPkg;
    enableXkbcommon = true; xkbcommonPackage = allPkg;
  }}).config;
  onLd = (evalWith {{ enable = true; exposeLdLibraryPath = true; }}).config;
  denied = [ {denied_nix} ];
  deniedAllFail = builtins.all (p:
    (builtins.length (failed {{ enable = true; overlayDir = p; }}) > 0)
    && (builtins.length (failed {{ enable = true; overlayDir = p + "/sub"; }}) > 0)
    && (builtins.length (failed {{ enable = true; overlayDir = (builtins.replaceStrings ["t" "d" "r"] ["T" "D" "R"] p) + "/sub"; }}) > 0)
  ) denied;
  missingPkgFail = builtins.all (flag:
    builtins.length (failed ({{ enable = true; }} // {{ ${{flag}} = true; }})) > 0
  ) [
    "enableFontations"
    "enableHarfrust"
    "enableRav1d"
    "enableZuneJpeg"
    "enablePng"
    "enableWaylandCore"
    "enableXkbcommon"
  ];
in {{
  offSideEffectFree = off == {{}};
  onDefaultNoFails = (failed {{ enable = true; }}) == [];
  onDefaultNoLdPath = !(onDefault.environment.variables ? LD_LIBRARY_PATH);
  onDefaultTmpfiles = onDefault.systemd.tmpfiles.rules == [ "d /run/elysian-media-overlay 0755 root root -" ];
  onAllNoFails = (failed {{
    enable = true;
    enableFontations = true; fontationsPackage = allPkg;
    enableHarfrust = true; harfrustPackage = allPkg;
    enableRav1d = true; rav1dPackage = allPkg;
    enableZuneJpeg = true; zuneJpegPackage = allPkg;
    enablePng = true; pngPackage = allPkg;
    enableWaylandCore = true; waylandCorePackage = allPkg;
    enableXkbcommon = true; xkbcommonPackage = allPkg;
  }}) == [];
  onAllHasManifest = onAll.environment.etc ? "elysian/rust-media-parsers.json";
  onAllFlagsOne =
    onAll.environment.variables.ELYSIAN_MEDIA_FONTATIONS == "1"
    && onAll.environment.variables.ELYSIAN_MEDIA_HARFRUST == "1"
    && onAll.environment.variables.ELYSIAN_MEDIA_RAV1D == "1"
    && onAll.environment.variables.ELYSIAN_MEDIA_ZUNE_JPEG == "1"
    && onAll.environment.variables.ELYSIAN_MEDIA_PNG == "1"
    && onAll.environment.variables.ELYSIAN_MEDIA_WAYLAND_CORE == "1"
    && onAll.environment.variables.ELYSIAN_MEDIA_XKBCOMMON == "1";
  onAllManifest = builtins.fromJSON onAll.environment.etc."elysian/rust-media-parsers.json".text;
  onLdSetsPath = onLd.environment.variables.LD_LIBRARY_PATH == "/run/elysian-media-overlay/lib";
  inherit deniedAllFail missingPkgFail;
  rejectTraversal = builtins.length (failed {{ enable = true; overlayDir = "/run/../escape"; }}) > 0;
  rejectTrailingSlash = builtins.length (failed {{ enable = true; overlayDir = "/run/media/"; }}) > 0;
  allowSiblingPrefix = (failed {{ enable = true; overlayDir = "/run/tmp-overlay"; }}) == [];
}}
"""
        result = _nix_eval_json(expr)
        assert isinstance(result, dict)
        manifest = result.pop("onAllManifest")
        self.assertEqual(manifest["ticket"], "DAB-3674")
        self.assertEqual(manifest["milestone"], "M67.5")
        self.assertEqual(manifest["status"], "opt-in-spec")
        self.assertEqual(manifest["enabledFamilies"], list(EXPECTED_FAMILIES))
        self.assertEqual(manifest["sonames"], list(EXPECTED_SONAMES))
        for key, val in result.items():
            self.assertTrue(val, f"offline nix eval check failed: {key}={val!r}")


if __name__ == "__main__":
    unittest.main()

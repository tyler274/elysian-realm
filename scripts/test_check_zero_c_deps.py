#!/usr/bin/env python3
"""Unit tests for scripts/check-zero-c-deps.py."""

from __future__ import annotations

import importlib.util
import tempfile
import unittest
from pathlib import Path

_SCRIPT = Path(__file__).resolve().parent / "check-zero-c-deps.py"
_SPEC = importlib.util.spec_from_file_location("check_zero_c_deps", _SCRIPT)
assert _SPEC and _SPEC.loader
_MOD = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(_MOD)


class CheckZeroCDepsTest(unittest.TestCase):
    def _write_file(self, directory: str, rel: str, body: str) -> Path:
        path = Path(directory) / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body, encoding="utf-8")
        return path

    def test_clean_zero_c_closure_passes_even_if_unrelated_crate_uses_sys(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lock = self._write_file(
                tmp,
                "Cargo.lock",
                """
version = 4

[[package]]
name = "elygit-core"
version = "0.1.0"

[[package]]
name = "unrelated-tool"
version = "0.1.0"
dependencies = ["libgit2-sys"]

[[package]]
name = "libgit2-sys"
version = "0.17.0"
""",
            )
            errors, stats = _MOD.check_lockfile(lock, prefix="elygit")
            self.assertEqual(errors, [])
            self.assertEqual(stats["roots"], 1)
            self.assertEqual(stats["closure_packages"], 1)
            self.assertEqual(stats["violations"], 0)

    def test_direct_libgit2_sys_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lock = self._write_file(
                tmp,
                "Cargo.lock",
                """
version = 4

[[package]]
name = "elygit-cli"
version = "0.1.0"
dependencies = ["libgit2-sys 0.17.0"]

[[package]]
name = "libgit2-sys"
version = "0.17.0"
""",
            )
            errors, stats = _MOD.check_lockfile(lock, prefix="elygit")
            self.assertEqual(stats["violations"], 1)
            self.assertIn("libgit2-sys", errors[0])

    def test_transitive_cc_and_custom_sys_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lock = self._write_file(
                tmp,
                "Cargo.lock",
                """
version = 4

[[package]]
name = "elygit-pack"
version = "0.1.0"
dependencies = ["helper"]

[[package]]
name = "helper"
version = "0.1.0"
dependencies = ["cc", "foo-bar-sys"]

[[package]]
name = "cc"
version = "1.0.0"

[[package]]
name = "foo-bar-sys"
version = "0.1.0"
""",
            )
            errors, stats = _MOD.check_lockfile(lock, prefix="elygit")
            self.assertEqual(stats["violations"], 2)
            joined = "\n".join(errors)
            self.assertIn("cc", joined)
            self.assertIn("foo-bar-sys", joined)

    def test_missing_root_and_malformed_lock_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            empty = self._write_file(tmp, "Cargo.lock", "version = 4\n")
            errors, _ = _MOD.check_lockfile(empty, prefix="elygit")
            self.assertTrue(errors)

            bad = self._write_file(tmp, "Cargo.lock", "not valid [[[ toml")
            errors, _ = _MOD.check_lockfile(bad, prefix="elygit")
            self.assertTrue(errors)

    def test_workspace_allows_cfg_loom_dev_dep_but_rejects_runtime_and_plain_dev_c_deps(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            self._write_file(
                tmp,
                "Cargo.toml",
                '[workspace]\nmembers = [".", "crates/*"]\n',
            )
            self._write_file(
                tmp,
                "crates/elygit-core/Cargo.toml",
                """
[package]
name = "elygit-core"
version = "0.1.0"

[target.'cfg(loom)'.dev-dependencies]
loom = "0.7"
""",
            )
            self._write_file(
                tmp,
                "Cargo.lock",
                """
version = 4

[[package]]
name = "elygit-core"
version = "0.1.0"
dependencies = ["loom"]

[[package]]
name = "loom"
version = "0.7.3"
dependencies = ["cc"]

[[package]]
name = "cc"
version = "1.0.0"
""",
            )
            errors, stats = _MOD.check_workspace(Path(tmp), prefix="elygit")
            self.assertEqual(errors, [])
            self.assertEqual(stats["roots"], 1)
            self.assertEqual(stats["closure_packages"], 1)
            self.assertEqual(stats["violations"], 0)

            # Adding loom as a runtime dependency must fail closed.
            self._write_file(
                tmp,
                "crates/elygit-core/Cargo.toml",
                """
[package]
name = "elygit-core"
version = "0.1.0"

[dependencies]
loom = "0.7"
""",
            )
            errors, stats = _MOD.check_workspace(Path(tmp), prefix="elygit")
            self.assertEqual(stats["violations"], 1)
            self.assertIn("cc", errors[0])

            # Adding a *-sys crate directly inside cfg(loom) dev-deps must also fail.
            self._write_file(
                tmp,
                "crates/elygit-core/Cargo.toml",
                """
[package]
name = "elygit-core"
version = "0.1.0"

[target.'cfg(loom)'.dev-dependencies]
libgit2-sys = "0.17"
""",
            )
            errors, stats = _MOD.check_workspace(Path(tmp), prefix="elygit")
            self.assertEqual(stats["violations"], 1)
            self.assertIn("libgit2-sys", errors[0])

    def test_workspace_allows_transitive_cfg_loom_dev_dep_but_rejects_runtime_and_sys(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            self._write_file(
                tmp,
                "Cargo.toml",
                '[workspace]\nmembers = ["crates/*"]\n',
            )
            self._write_file(
                tmp,
                "crates/elysian-simpipe-oracle/Cargo.toml",
                """
[package]
name = "elysian-simpipe-oracle"
version = "0.1.0"

[dependencies]
elysian-riscv64-model = { path = "../elysian-riscv64-model" }
""",
            )
            self._write_file(
                tmp,
                "crates/elysian-riscv64-model/Cargo.toml",
                """
[package]
name = "elysian-riscv64-model"
version = "0.1.0"

[target.'cfg(loom)'.dev-dependencies]
loom = "0.7"
""",
            )
            self._write_file(
                tmp,
                "crates/unrelated/Cargo.toml",
                """
[package]
name = "unrelated-tool"
version = "0.1.0"

[target.'cfg(loom)'.dev-dependencies]
libgit2-sys = "0.17"
""",
            )
            self._write_file(
                tmp,
                "Cargo.lock",
                """
version = 4

[[package]]
name = "elysian-simpipe-oracle"
version = "0.1.0"
dependencies = ["elysian-riscv64-model"]

[[package]]
name = "elysian-riscv64-model"
version = "0.1.0"
dependencies = ["loom"]

[[package]]
name = "unrelated-tool"
version = "0.1.0"
dependencies = ["libgit2-sys"]

[[package]]
name = "loom"
version = "0.7.3"
dependencies = ["cc"]

[[package]]
name = "cc"
version = "1.0.0"

[[package]]
name = "libgit2-sys"
version = "0.17.0"
""",
            )
            errors, stats = _MOD.check_workspace(Path(tmp), prefix="elysian-simpipe-oracle")
            self.assertEqual(errors, [])
            self.assertEqual(stats["roots"], 1)
            self.assertEqual(stats["closure_packages"], 2)
            self.assertEqual(stats["violations"], 0)

            # A transitive member putting loom in [dependencies] must fail closed.
            self._write_file(
                tmp,
                "crates/elysian-riscv64-model/Cargo.toml",
                """
[package]
name = "elysian-riscv64-model"
version = "0.1.0"

[dependencies]
loom = "0.7"
""",
            )
            errors, stats = _MOD.check_workspace(Path(tmp), prefix="elysian-simpipe-oracle")
            self.assertEqual(stats["violations"], 1)
            self.assertIn("cc", errors[0])

            # A transitive member putting *-sys inside cfg(loom) dev-deps must also fail.
            self._write_file(
                tmp,
                "crates/elysian-riscv64-model/Cargo.toml",
                """
[package]
name = "elysian-riscv64-model"
version = "0.1.0"

[target.'cfg(loom)'.dev-dependencies]
libgit2-sys = "0.17"
""",
            )
            errors, stats = _MOD.check_workspace(Path(tmp), prefix="elysian-simpipe-oracle")
            self.assertEqual(stats["violations"], 1)
            self.assertIn("libgit2-sys", errors[0])


if __name__ == "__main__":
    unittest.main()

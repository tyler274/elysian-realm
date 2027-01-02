#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Mocked unit tests for scripts/elysian-l1-deploy-efi.py."""

from __future__ import annotations

import hashlib
import importlib.util
import pathlib
import subprocess
import tempfile
import unittest

_SPEC = importlib.util.spec_from_file_location(
    "elysian_l1_deploy_efi",
    pathlib.Path(__file__).resolve().parent / "elysian-l1-deploy-efi.py",
)
assert _SPEC and _SPEC.loader
mod = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(mod)


def make_fake_efi(directory: pathlib.Path, name: str = "elysia-x86_64.efi", magic: bytes = b"MZ") -> tuple[pathlib.Path, str]:
    payload = magic + (b"\x00" * (mod.MIN_EFI_BYTES + 128 - len(magic)))
    path = directory / name
    path.write_bytes(payload)
    return path, hashlib.sha256(payload).hexdigest()


class FakeRunner:
    def __init__(self, responses: list[tuple[int, str, str] | BaseException]) -> None:
        self.responses = list(responses)
        self.calls: list[tuple[list[str], pathlib.Path | None, dict[str, str] | None]] = []

    def __call__(
        self,
        argv: list[str],
        *,
        input_file: pathlib.Path | None = None,
        env: dict[str, str] | None = None,
        timeout: int = 120,
    ) -> subprocess.CompletedProcess[bytes]:
        del timeout
        self.calls.append((list(argv), input_file, env))
        if not self.responses:
            raise AssertionError(f"unexpected extra command: {argv}")
        item = self.responses.pop(0)
        if isinstance(item, BaseException):
            raise item
        rc, out, err = item
        return subprocess.CompletedProcess(
            args=argv,
            returncode=rc,
            stdout=out.encode("utf-8"),
            stderr=err.encode("utf-8"),
        )


class ElysianL1DeployEfiTests(unittest.TestCase):
    def test_validate_efi_accepts_valid_and_rejects_bad_inputs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            efi, sha = make_fake_efi(root)
            got_sha, got_size = mod.validate_efi_file(efi, expected_sha256=sha)
            self.assertEqual(got_sha, sha)
            self.assertEqual(got_size, mod.MIN_EFI_BYTES + 128)

            with self.assertRaises(ValueError):
                mod.validate_efi_file(efi, expected_sha256="0" * 64)

            with self.assertRaises(ValueError):
                mod.validate_efi_file(efi, expected_sha256=sha.upper())

            link = root / "link.efi"
            link.symlink_to(efi)
            with self.assertRaises(ValueError):
                mod.validate_efi_file(link)

            tiny = root / "tiny.efi"
            tiny.write_bytes(b"MZ" + b"\x00" * 16)
            with self.assertRaises(ValueError):
                mod.validate_efi_file(tiny)

            bad_magic, _ = make_fake_efi(root, name="bad.efi", magic=b"EL")
            with self.assertRaises(ValueError):
                mod.validate_efi_file(bad_magic)

    def test_validators_reject_injection_and_bounds(self) -> None:
        self.assertEqual(mod.validate_run_id("123456"), "123456")
        with self.assertRaises(ValueError):
            mod.validate_run_id("123;rm")
        with self.assertRaises(ValueError):
            mod.validate_repo("../evil")
        with self.assertRaises(ValueError):
            mod.validate_artifact_name("a/b")
        with self.assertRaises(ValueError):
            mod.validate_head_sha("not-hex")
        with self.assertRaises(ValueError):
            mod.validate_wait_secs(0)
        with self.assertRaises(ValueError):
            mod.validate_wait_secs(mod.MAX_WAIT_SECS + 1)
        with self.assertRaises(ValueError):
            mod.build_dev_env_ssh_argv("uname -v", port=22)
        with self.assertRaises(ValueError):
            mod.build_dev_env_ssh_argv("uname -v", user="root;id")
        with self.assertRaises(ValueError):
            mod.build_dev_env_ssh_argv("uname -v", agent_sock="/tmp/bad.sock")
        sock = "/run/user/1000/elysian-dev-ssh-agent.sock"
        argv = mod.build_dev_env_ssh_argv("uname -v", agent_sock=sock)
        self.assertIn("--agent-sock", argv)
        self.assertIn(sock, argv)
        env = mod.build_non_interactive_ssh_env(sock)
        self.assertEqual(env["SSH_AUTH_SOCK"], sock)
        self.assertEqual(env["SSH_ASKPASS_REQUIRE"], "never")
        self.assertNotIn("DISPLAY", env)
        self.assertNotIn("WAYLAND_DISPLAY", env)

    def test_parse_sidecar_and_remote_sha(self) -> None:
        digest = "a" * 64
        self.assertEqual(mod.parse_sha256_sidecar(f"{digest}  elysia-x86_64.efi\n", "elysia-x86_64.efi"), digest)
        self.assertEqual(mod.parse_sha256_sidecar(f"{digest} *elysia-x86_64.efi\n", "elysia-x86_64.efi"), digest)
        self.assertEqual(mod.parse_sha256_sidecar(f"{digest}\n", "elysia-x86_64.efi"), digest)
        with self.assertRaises(ValueError):
            mod.parse_sha256_sidecar("not-a-digest\n", "elysia-x86_64.efi")

        self.assertEqual(
            mod.parse_remote_sha256(f"{digest}  {mod.DEFAULT_REMOTE_STAGE}\n", mod.DEFAULT_REMOTE_STAGE),
            digest,
        )
        with self.assertRaises(ValueError):
            mod.parse_remote_sha256(f"{digest}  /tmp/other.efi\n", mod.DEFAULT_REMOTE_STAGE)

    def test_download_ci_efi_verifies_sidecar_and_caches(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            head_sha = "abcdef0123456789abcdef0123456789abcdef01"
            dest = root / f"ci-efi-{head_sha[:12]}"

            def fake_gh(
                argv: list[str],
                *,
                input_file: pathlib.Path | None = None,
                timeout: int = 120,
            ) -> subprocess.CompletedProcess[bytes]:
                del input_file, timeout
                if argv[:3] == ["gh", "run", "view"]:
                    return subprocess.CompletedProcess(argv, 0, f"{head_sha}\n".encode(), b"")
                if argv[:3] == ["gh", "run", "download"]:
                    self.assertIn(str(dest), argv)
                    efi, sha = make_fake_efi(dest)
                    (dest / f"{efi.name}.sha256").write_text(f"{sha}  {efi.name}\n", encoding="utf-8")
                    return subprocess.CompletedProcess(argv, 0, b"", b"")
                raise AssertionError(f"unexpected gh call: {argv}")

            efi_path, sha, size, got_head = mod.download_ci_efi(
                "424242",
                cache_root=root,
                runner=fake_gh,
            )
            self.assertEqual(got_head, head_sha)
            self.assertEqual(efi_path.name, "elysia-x86_64.efi")
            self.assertEqual(len(sha), 64)
            self.assertEqual(size, mod.MIN_EFI_BYTES + 128)

            def fake_gh_no_sidecar(
                argv: list[str],
                *,
                input_file: pathlib.Path | None = None,
                timeout: int = 120,
            ) -> subprocess.CompletedProcess[bytes]:
                del input_file, timeout
                if argv[:3] == ["gh", "run", "view"]:
                    return subprocess.CompletedProcess(argv, 0, f"{head_sha}\n".encode(), b"")
                dest2 = root / f"ci-efi-{head_sha[:12]}"
                dest2.mkdir(parents=True, exist_ok=True)
                for p in dest2.glob("*.sha256"):
                    p.unlink()
                make_fake_efi(dest2)
                return subprocess.CompletedProcess(argv, 0, b"", b"")

            with self.assertRaises(ValueError):
                mod.download_ci_efi("424242", cache_root=root, runner=fake_gh_no_sidecar)

    def test_deploy_efi_full_reboot_flow_zero_l0_sudo(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            efi, sha = make_fake_efi(pathlib.Path(td))
            runner = FakeRunner(
                [
                    (0, "#1 SMP PREEMPT old\n", ""),
                    (0, "", ""),
                    (0, f"{sha}  {mod.DEFAULT_REMOTE_STAGE}\n", ""),
                    (255, f"{mod.REMOTE_UPDATE_MARKER_PREFIX}{sha}\n", "Connection closed"),
                    (255, "", "refused"),
                    (0, "", ""),
                    (0, "#1 SMP PREEMPT new\n", ""),
                    (1, "", "Permission denied"),
                    (0, "ELYLD ok mi_version=1\n", ""),
                ]
            )
            clock = iter([0.0, 0.1, 1.0, 2.0, 3.0, 4.0])
            res = mod.deploy_efi(
                efi_path=efi,
                expected_sha256=sha,
                source="local",
                reboot=True,
                wait_secs=30,
                poll_interval_secs=0.0,
                initial_wait_secs=0.0,
                runner=runner,
                sleep_fn=lambda _s: None,
                monotonic_fn=lambda: next(clock),
            )
            self.assertEqual(res["status"], "ok")
            self.assertTrue(res["reboot_disconnect_observed"])
            self.assertTrue(res["uname_changed"])
            self.assertIsNone(res["boot_efi_sha256_matched"])
            self.assertTrue(res["elyld_probe_ok"])
            self.assertEqual(res["remote_stage_sha256"], sha)
            for argv, _, env in runner.calls:
                self.assertEqual(argv[0], mod.DEFAULT_DEV_ENV_BIN)
                self.assertNotEqual(argv[0], "sudo")
                assert env is not None
                self.assertEqual(env["SSH_ASKPASS_REQUIRE"], "never")
            self.assertEqual(runner.calls[1][1], efi)
            self.assertIn(f"sudo -n {mod.SELF_UPDATE_BIN}", runner.calls[3][0][-1])
            self.assertIn("--reboot", runner.calls[3][0][-1])

    def test_deploy_efi_rejects_remote_sha_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            efi, sha = make_fake_efi(pathlib.Path(td))
            runner = FakeRunner(
                [
                    (0, "#1 SMP old\n", ""),
                    (0, "", ""),
                    (0, f"{'b' * 64}  {mod.DEFAULT_REMOTE_STAGE}\n", ""),
                ]
            )
            with self.assertRaisesRegex(RuntimeError, "stage sha256 mismatch"):
                mod.deploy_efi(
                    efi_path=efi,
                    expected_sha256=sha,
                    runner=runner,
                    sleep_fn=lambda _s: None,
                )

    def test_deploy_efi_accepts_unchanged_uname_when_boot_efi_matches(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            efi, sha = make_fake_efi(pathlib.Path(td))
            runner = FakeRunner(
                [
                    (0, "#1 SMP same\n", ""),
                    (0, "", ""),
                    (0, f"{sha}  {mod.DEFAULT_REMOTE_STAGE}\n", ""),
                    (0, f"{mod.REMOTE_UPDATE_MARKER_PREFIX}{sha}\n", ""),
                    (0, "", ""),
                    (0, "#1 SMP same\n", ""),
                    (0, f"{sha}  {mod.DEFAULT_TARGET_EFI}\n", ""),
                    (0, "ELYLD ok\n", ""),
                ]
            )
            res = mod.deploy_efi(
                efi_path=efi,
                expected_sha256=sha,
                initial_wait_secs=0.0,
                runner=runner,
                sleep_fn=lambda _s: None,
            )
            self.assertFalse(res["uname_changed"])
            self.assertTrue(res["boot_efi_sha256_matched"])
            self.assertTrue(res["elyld_probe_ok"])

    def test_deploy_efi_dry_run_skips_ssh(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            efi, sha = make_fake_efi(pathlib.Path(td))
            runner = FakeRunner([])
            res = mod.deploy_efi(efi_path=efi, expected_sha256=sha, dry_run=True, runner=runner)
            self.assertTrue(res["dry_run"])
            self.assertEqual(runner.calls, [])
            self.assertEqual(len(res["planned_remote_commands"]), 4)

    def test_deploy_efi_reboot_255_without_marker_recovers_and_verifies(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            efi, sha = make_fake_efi(pathlib.Path(td))
            runner = FakeRunner(
                [
                    (0, "#1 SMP old\n", ""),
                    (0, "", ""),
                    (0, f"{sha}  {mod.DEFAULT_REMOTE_STAGE}\n", ""),
                    (255, "", "Connection to 127.0.0.1 closed by remote host."),
                    (255, "", "Connection refused"),
                    (0, "", ""),
                    (0, "#1 SMP new\n", ""),
                    (1, "", "Permission denied"),
                    (0, "ELYLD ok mi_version=1\n", ""),
                ]
            )
            clock = iter([0.0, 0.1, 1.0, 2.0, 3.0])
            res = mod.deploy_efi(
                efi_path=efi,
                expected_sha256=sha,
                reboot=True,
                wait_secs=30,
                poll_interval_secs=0.0,
                initial_wait_secs=0.0,
                runner=runner,
                sleep_fn=lambda _s: None,
                monotonic_fn=lambda: next(clock),
            )
            self.assertEqual(res["status"], "ok")
            self.assertTrue(res["reboot_disconnect_observed"])
            self.assertIsNone(res["update_marker_sha256"])
            self.assertTrue(res["uname_changed"])
            self.assertTrue(res["elyld_probe_ok"])

    def test_deploy_efi_reboot_255_fails_on_poll_timeout(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            efi, sha = make_fake_efi(pathlib.Path(td))
            runner = FakeRunner(
                [
                    (0, "#1 SMP old\n", ""),
                    (0, "", ""),
                    (0, f"{sha}  {mod.DEFAULT_REMOTE_STAGE}\n", ""),
                    (255, "", "Connection closed"),
                    (255, "", "Connection refused"),
                ]
            )
            clock = iter([0.0, 0.1, 35.0])
            with self.assertRaisesRegex(RuntimeError, "did not become ready"):
                mod.deploy_efi(
                    efi_path=efi,
                    expected_sha256=sha,
                    reboot=True,
                    wait_secs=30,
                    poll_interval_secs=0.0,
                    initial_wait_secs=0.0,
                    runner=runner,
                    sleep_fn=lambda _s: None,
                    monotonic_fn=lambda: next(clock),
                )

    def test_deploy_efi_reboot_255_fails_when_uname_unchanged_and_boot_unmatched(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            efi, sha = make_fake_efi(pathlib.Path(td))
            runner = FakeRunner(
                [
                    (0, "#1 SMP same\n", ""),
                    (0, "", ""),
                    (0, f"{sha}  {mod.DEFAULT_REMOTE_STAGE}\n", ""),
                    (255, "", "Connection closed"),
                    (0, "", ""),
                    (0, "#1 SMP same\n", ""),
                    (1, "", "Permission denied"),
                ]
            )
            with self.assertRaisesRegex(RuntimeError, "post-reboot verification failed"):
                mod.deploy_efi(
                    efi_path=efi,
                    expected_sha256=sha,
                    reboot=True,
                    wait_secs=30,
                    poll_interval_secs=0.0,
                    initial_wait_secs=0.0,
                    runner=runner,
                    sleep_fn=lambda _s: None,
                )

    def test_deploy_efi_reboot_nonzero_non_255_fails_immediately(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            efi, sha = make_fake_efi(pathlib.Path(td))
            runner = FakeRunner(
                [
                    (0, "#1 SMP old\n", ""),
                    (0, "", ""),
                    (0, f"{sha}  {mod.DEFAULT_REMOTE_STAGE}\n", ""),
                    (1, "", "boot is not mounted"),
                ]
            )
            with self.assertRaisesRegex(RuntimeError, r"rc=1"):
                mod.deploy_efi(
                    efi_path=efi,
                    expected_sha256=sha,
                    reboot=True,
                    runner=runner,
                    sleep_fn=lambda _s: None,
                )
            self.assertEqual(len(runner.calls), 4)

    def test_deploy_efi_no_reboot_255_fails_immediately(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            efi, sha = make_fake_efi(pathlib.Path(td))
            runner = FakeRunner(
                [
                    (0, "#1 SMP old\n", ""),
                    (0, "", ""),
                    (0, f"{sha}  {mod.DEFAULT_REMOTE_STAGE}\n", ""),
                    (255, "", "Connection dropped"),
                ]
            )
            with self.assertRaisesRegex(RuntimeError, r"rc=255"):
                mod.deploy_efi(
                    efi_path=efi,
                    expected_sha256=sha,
                    reboot=False,
                    runner=runner,
                    sleep_fn=lambda _s: None,
                )
            self.assertEqual(len(runner.calls), 4)

    def test_deploy_efi_reboot_255_wrong_marker_fails_immediately(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            efi, sha = make_fake_efi(pathlib.Path(td))
            wrong = "c" * 64
            runner = FakeRunner(
                [
                    (0, "#1 SMP old\n", ""),
                    (0, "", ""),
                    (0, f"{sha}  {mod.DEFAULT_REMOTE_STAGE}\n", ""),
                    (255, f"{mod.REMOTE_UPDATE_MARKER_PREFIX}{wrong}\n", "Connection closed"),
                ]
            )
            with self.assertRaisesRegex(RuntimeError, "unexpected sha256"):
                mod.deploy_efi(
                    efi_path=efi,
                    expected_sha256=sha,
                    reboot=True,
                    runner=runner,
                    sleep_fn=lambda _s: None,
                )
            self.assertEqual(len(runner.calls), 4)

    def test_default_wait_secs_covers_slow_user_manager_stop(self) -> None:
        self.assertEqual(mod.DEFAULT_WAIT_SECS, 240)

    def test_deploy_efi_reboot_wrapped_rc255_recovers_and_verifies(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            efi, sha = make_fake_efi(pathlib.Path(td))
            runner = FakeRunner(
                [
                    (0, "#1 SMP old\n", ""),
                    (0, "", ""),
                    (0, f"{sha}  {mod.DEFAULT_REMOTE_STAGE}\n", ""),
                    (
                        1,
                        "",
                        "Connection to 127.0.0.1 closed by remote host.\n"
                        "elysian-dev-env: 'ssh' exited with status exit status: 255\n",
                    ),
                    (1, "", "elysian-dev-env: 'ssh' exited with status exit status: 255\n"),
                    (0, "", ""),
                    (0, "#1 SMP new\n", ""),
                    (1, "", "Permission denied"),
                    (0, "ELYLD ok mi_version=1\n", ""),
                ]
            )
            clock = iter([0.0, 0.1, 1.0, 2.0, 3.0])
            res = mod.deploy_efi(
                efi_path=efi,
                expected_sha256=sha,
                reboot=True,
                wait_secs=30,
                poll_interval_secs=0.0,
                initial_wait_secs=0.0,
                runner=runner,
                sleep_fn=lambda _s: None,
                monotonic_fn=lambda: next(clock),
            )
            self.assertEqual(res["status"], "ok")
            self.assertTrue(res["reboot_disconnect_observed"])
            self.assertIsNone(res["update_marker_sha256"])
            self.assertTrue(res["uname_changed"])
            self.assertTrue(res["elyld_probe_ok"])

    def test_deploy_efi_reboot_wrapped_rc255_wrong_marker_fails_immediately(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            efi, sha = make_fake_efi(pathlib.Path(td))
            wrong = "c" * 64
            runner = FakeRunner(
                [
                    (0, "#1 SMP old\n", ""),
                    (0, "", ""),
                    (0, f"{sha}  {mod.DEFAULT_REMOTE_STAGE}\n", ""),
                    (
                        1,
                        f"{mod.REMOTE_UPDATE_MARKER_PREFIX}{wrong}\n",
                        "elysian-dev-env: 'ssh' exited with status exit status: 255\n",
                    ),
                ]
            )
            with self.assertRaisesRegex(RuntimeError, "unexpected sha256"):
                mod.deploy_efi(
                    efi_path=efi,
                    expected_sha256=sha,
                    reboot=True,
                    runner=runner,
                    sleep_fn=lambda _s: None,
                )
            self.assertEqual(len(runner.calls), 4)

    def test_deploy_efi_no_reboot_wrapped_rc255_fails_immediately(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            efi, sha = make_fake_efi(pathlib.Path(td))
            runner = FakeRunner(
                [
                    (0, "#1 SMP old\n", ""),
                    (0, "", ""),
                    (0, f"{sha}  {mod.DEFAULT_REMOTE_STAGE}\n", ""),
                    (1, "", "elysian-dev-env: 'ssh' exited with status exit status: 255\n"),
                ]
            )
            with self.assertRaisesRegex(RuntimeError, r"rc=1"):
                mod.deploy_efi(
                    efi_path=efi,
                    expected_sha256=sha,
                    reboot=False,
                    runner=runner,
                    sleep_fn=lambda _s: None,
                )
            self.assertEqual(len(runner.calls), 4)

    def test_deploy_efi_reboot_wrapped_non_255_and_bad_prefix_fail_immediately(self) -> None:
        for stderr in (
            "elysian-dev-env: 'ssh' exited with status exit status: 1\n",
            "elysian-dev-env: 'ssh' exited with status exit status: 2550\n",
            "elysian-dev-env: 'scp' exited with status exit status: 255\n",
            "remote tool exited with status exit status: 255\n",
        ):
            with self.subTest(stderr=stderr), tempfile.TemporaryDirectory() as td:
                efi, sha = make_fake_efi(pathlib.Path(td))
                runner = FakeRunner(
                    [
                        (0, "#1 SMP old\n", ""),
                        (0, "", ""),
                        (0, f"{sha}  {mod.DEFAULT_REMOTE_STAGE}\n", ""),
                        (1, "", stderr),
                    ]
                )
                with self.assertRaisesRegex(RuntimeError, r"rc=1"):
                    mod.deploy_efi(
                        efi_path=efi,
                        expected_sha256=sha,
                        reboot=True,
                        runner=runner,
                        sleep_fn=lambda _s: None,
                    )
                self.assertEqual(len(runner.calls), 4)

    def test_deploy_efi_reboot_poll_retries_on_timeout_expired(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            efi, sha = make_fake_efi(pathlib.Path(td))
            runner = FakeRunner(
                [
                    (0, "#1 SMP old\n", ""),
                    (0, "", ""),
                    (0, f"{sha}  {mod.DEFAULT_REMOTE_STAGE}\n", ""),
                    (255, "", "Connection closed"),
                    subprocess.TimeoutExpired(cmd=["ssh", "true"], timeout=10),
                    (0, "", ""),
                    (0, "#1 SMP new\n", ""),
                    (1, "", "Permission denied"),
                    (0, "ELYLD ok mi_version=1\n", ""),
                ]
            )
            clock = iter([0.0, 0.1, 10.0, 12.0])
            res = mod.deploy_efi(
                efi_path=efi,
                expected_sha256=sha,
                reboot=True,
                wait_secs=30,
                poll_interval_secs=0.0,
                initial_wait_secs=0.0,
                runner=runner,
                sleep_fn=lambda _s: None,
                monotonic_fn=lambda: next(clock),
            )
            self.assertEqual(res["status"], "ok")
            self.assertTrue(res["reboot_disconnect_observed"])
            self.assertTrue(res["uname_changed"])
            self.assertTrue(res["elyld_probe_ok"])
            self.assertEqual(len(runner.calls), 9)

    def test_deploy_efi_reboot_poll_timeout_expired_fails_closed_at_deadline(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            efi, sha = make_fake_efi(pathlib.Path(td))
            runner = FakeRunner(
                [
                    (0, "#1 SMP old\n", ""),
                    (0, "", ""),
                    (0, f"{sha}  {mod.DEFAULT_REMOTE_STAGE}\n", ""),
                    (255, "", "Connection closed"),
                    subprocess.TimeoutExpired(cmd=["ssh", "true"], timeout=10),
                ]
            )
            clock = iter([0.0, 0.1, 35.0])
            with self.assertRaisesRegex(RuntimeError, r"did not become ready within 30s"):
                mod.deploy_efi(
                    efi_path=efi,
                    expected_sha256=sha,
                    reboot=True,
                    wait_secs=30,
                    poll_interval_secs=0.0,
                    initial_wait_secs=0.0,
                    runner=runner,
                    sleep_fn=lambda _s: None,
                    monotonic_fn=lambda: next(clock),
                )
            self.assertEqual(len(runner.calls), 5)


if __name__ == "__main__":
    unittest.main()

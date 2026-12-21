import json
import os
import tempfile
import unittest

import elysian_cuda_p2p_oracle as oracle


class TestCudaP2pOracle(unittest.TestCase):
    def test_synthetic_wav_roundtrip_and_healthy_cue(self) -> None:
        raw = oracle.make_synthetic_wav(24000, 256, 12000)
        info = oracle.parse_and_validate_wav(raw)
        self.assertTrue(info["ok"])
        self.assertTrue(info["healthy_cue"])
        self.assertEqual(info["sample_rate_hz"], 24000)
        self.assertEqual(info["byte_rate"], 48000)
        self.assertEqual(info["clipped_samples"], 0)

    def test_wav_rejects_corruption_and_silence(self) -> None:
        raw = bytearray(oracle.make_synthetic_wav(24000, 128, 12000))
        with self.assertRaisesRegex(ValueError, "truncated-header"):
            oracle.parse_and_validate_wav(bytes(raw[:20]))

        bad_magic = bytearray(raw)
        bad_magic[0] = ord("X")
        with self.assertRaisesRegex(ValueError, "bad-magic"):
            oracle.parse_and_validate_wav(bytes(bad_magic))

        bad_rate = bytearray(raw)
        bad_rate[28] = (bad_rate[28] + 1) & 0xFF
        with self.assertRaisesRegex(ValueError, "header-mismatch"):
            oracle.parse_and_validate_wav(bytes(bad_rate))

        with self.assertRaisesRegex(ValueError, "payload-size-mismatch"):
            oracle.parse_and_validate_wav(bytes(raw[:-2]))

        silent = bytearray(raw)
        for i in range(oracle.WAV_HEADER_BYTES, len(silent)):
            silent[i] = 0
        self.assertFalse(oracle.parse_and_validate_wav(bytes(silent))["healthy_cue"])

        clipped = bytearray(raw)
        clipped[oracle.WAV_HEADER_BYTES] = 0xFF
        clipped[oracle.WAV_HEADER_BYTES + 1] = 0x7F
        info = oracle.parse_and_validate_wav(bytes(clipped))
        self.assertGreater(info["clipped_samples"], 0)
        self.assertFalse(info["healthy_cue"])

    def test_self_test_honest_headless_and_report_validation(self) -> None:
        headless = oracle.probe_host_readonly(
            which=lambda _name: None,
            exists=lambda p: p == "/dev",
            listdir=lambda _p: ["null", "zero"],
        )
        self.assertFalse(headless["ready_for_hw_p2p"])
        report = oracle.run_self_test(host_probe=headless)
        ok, errs = oracle.validate_report(report)
        self.assertTrue(ok, errs)
        self.assertEqual(report["overall"]["verdict"], "incomplete")
        self.assertEqual(report["overall"]["exit_code"], 2)
        self.assertEqual(report["ioring_rsrc_update_extended"], 2)
        self.assertEqual(report["io_regbuf_type_dmabuf"], 2)
        self.assertEqual(report["io_uring_regbuf_desc_size"], 80)
        self.assertEqual(report["counts"], {"pass": 4, "fail": 0, "skipped": 1})
        self.assertEqual(report["stages"][-1]["status"], "skipped:no-gpu-hw")

        # Tampering with stage names or verdict fails closed.
        bad_names = json.loads(json.dumps(report))
        bad_names["stages"][0]["name"] = "spoofed_stage"
        ok, errs = oracle.validate_report(bad_names)
        self.assertFalse(ok)
        self.assertIn("stage-names-mismatch", errs)

        bad_verdict = json.loads(json.dumps(report))
        bad_verdict["overall"]["verdict"] = "pass"
        ok, errs = oracle.validate_report(bad_verdict)
        self.assertFalse(ok)
        self.assertIn("overall-verdict-mismatch", errs)

        ok, errs = oracle.validate_report(["not-a-dict"])
        self.assertFalse(ok)
        self.assertIn("report-must-be-object", errs)

    def test_self_test_gpu_without_sdk_skips_honestly(self) -> None:
        probe = oracle.probe_host_readonly(
            which=lambda _name: None,
            exists=lambda p: p == "/dev",
            listdir=lambda _p: ["nvidia0", "nvme0n1"],
        )
        report = oracle.run_self_test(host_probe=probe)
        self.assertEqual(report["stages"][-1]["status"], "skipped:no-cuda-sdk")
        ok, errs = oracle.validate_report(report)
        self.assertTrue(ok, errs)

    def test_forbidden_paths_and_symlink_bypass_refused(self) -> None:
        with self.assertRaisesRegex(ValueError, "forbidden-write-path"):
            oracle.assert_safe_write_path("/dev/nvidia0")
        with self.assertRaisesRegex(ValueError, "forbidden-write-path"):
            oracle.assert_safe_write_path("/dev/nvme0n1")
        with self.assertRaisesRegex(ValueError, "forbidden-secret-path"):
            oracle.assert_safe_read_path("/var/lib/sbctl/keys/db/db.key")

        with tempfile.TemporaryDirectory() as tmp:
            link = os.path.join(tmp, "sneaky")
            os.symlink("/var/lib/sbctl", link)
            with self.assertRaisesRegex(ValueError, "forbidden-secret-path"):
                oracle.assert_safe_read_path(os.path.join(link, "keys/db/db.key"))


if __name__ == "__main__":
    unittest.main()

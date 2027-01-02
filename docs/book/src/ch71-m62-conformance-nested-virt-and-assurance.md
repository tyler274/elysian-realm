# Chapter 71. M62 Conformance, Nested-Virt Cutover & Assurance Audit (`M62`)

Milestone `M62` (`DAB-3488`, `DAB-3491`, `DAB-3492`) consolidates conformance
execution, live nested-virtualization / fault-lab / cutover orchestration, and
fail-closed assurance gating.

## 71.1 Conformance & Nested-Virt Runners

- **`scripts/run-m62-conformance.py`** (`M62.1`, `DAB-3488`, tests:
  `scripts/test_run_m62_conformance.py`): pure Python 3 stdlib, `shell=False`
  runner wiring `elysian-uutils-conformance`, `elysian-relibc-verify`,
  `elysian-libc-oracle`, `elygit-tap-harness`, and `elysian-dev-qa` with
  symlink/ancestor confinement, sanitized child environments, atomic JSON
  output, and honest `skipped:requires-cargo-toolchain` accounting on hosts
  without Cargo.
- **`scripts/run-m62-nested-virt.py`** (`M62.4`, `DAB-3491`, tests:
  `scripts/test_run_m62_nested_virt.py`): orchestrates
  `elysian_nested_virt_oracle.py`, `run-nested-fault-lab.py`, and the five
  nested-virt / cutover crates with disk confinement under
  `/agents/elysian/vms/`, `--dry-run`, `--with-formal`, and atomic JSON output.

Both runners are wired into `.github/workflows/ci.yml` (`python-oracles` job).

## 71.2 Assurance Gate Purple-Team Audit (`M62.5`, `DAB-3492`)

Full findings are recorded in `docs/security/m62-assurance-purple-team-audit.md`:

- **`M62-1` (High, Fixed)**: closed fail-open `rc == 0` fall-through across 16
  Wave 17-24 artifact-backed oracles in `elysian_assurance_gate.py` and
  rejected Python `bool` (`False == 0`) on `elysian-browser-oracle`.
- **`M62-2` / `M62-3` (Medium, Fixed)**: repaired stale moved crate, Verus
  proof, and colocated `proofs/manifest.toml` paths in
  `docs/ledger/waves-1-20-closure.md` and
  `docs/architecture/ecosystem-integration-matrix.md`.
- **`M62-4` / `M62-5` (Medium/Low, Fixed)**: hardened `verify-ledger.py` and
  `verify-ecosystem-matrix.py` with `resolve().is_relative_to(repo_root.resolve())`,
  strict `external:` validation, and end-of-table parsing stops.
- **`M62-6` / `M62-7` (Low, Fixed)**: rejected non-positive/non-finite
  `--timeout`, explicit `ValueError` in `overall()`, and full inline-code
  sanitization in `render_markdown()`.
- **`M62-8` / `M62-9` (Open, non-blocking)**: CI wiring for the ledger/matrix
  validators and dedicated classifiers for `elysian-zswap-bench` /
  `elysian-secprofile-on-off-bench`.
- **`M62-10` (Pass)**: static audit of `crates/os/elysian-assurance-gate`
  confirmed `#![forbid(unsafe_code)]`, complete 11-domain bitmask enforcement,
  poison rejection, and CAS-checked `AtomicGateLatch::seal`.

## 71.3 Unverified Live Items (`PendingLive`)

- Live nested L1->L2 QEMU/KVM fault-lab and cutover runs, plus full
  `elysian-assurance-gate` execution on Cyrene, ThinkPad P16 Gen 2, and Surface
  Pro 11 hardware, remain `PendingLive` / `[hardware-blocked: DAB-638]`.

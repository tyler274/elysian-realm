# Milestone M27 FPGA, Studio, MCP, and HW-Debug Security Audit (`DAB-1449`, `DAB-1213`)

Independent Purple-Team security audit consolidating Wave 86 (`86A` through
`86F`) across all 10 pure-safe M27 crates, 6 standalone Verus models, and 6
drop-in proof manifests on `tyler274/elysian-realm`.

## Audited Crate Matrix

| Track | Ticket | Crate(s) | Key Fail-Closed Controls | Verus Proof & Manifest |
| --- | --- | --- | --- | --- |
| `86A` | `DAB-1445` | `elysian-fpga-db`, `elysian-fpga-amd` | Bounded FASM parser, CRC-32C + 13-bit SEC-DED ECC, FAR reserved-bit rejection, fixed `verify_bitstream` (blocks mid-stream `CMD_RCRC`, post-`REG_CRC` trailing injections, and malformed register payload lengths), absorbing `AtomicDbCommitLatch` | `formal/verus/w86a_fpga_amd.rs`, `formal/proof-manifest.d/w86a-fpga-amd.toml` |
| `86B` | `DAB-1446` | `elysian-fpga-lattice-intel` | Strict FAR reserved-bit + `block_type > 2` rejection, `check_packet_transition_raw` (blocks mid-stream `PKT_RESET_CRC`, post-CRC injections, post-`PKT_END` trailing words, duplicate `IDCODE`, reserved header bits `[23:16]`), `ecc_word > 0x1FFF` rejection, absorbing `AtomicBackendVerifyLatch` | `formal/verus/w86b_fpga_lattice_intel.rs`, `formal/proof-manifest.d/w86b-fpga-lattice-intel.toml` |
| `86C` | `DAB-1447` | `elysian-fpga-emerging` | Strict FAR bit-31 + minor `[9:8]` rejection, bounded packet length (`1..=512`), protected-frame blocking on `REG_FAR`/`REG_FDRI`, blocks mid-stream `CMD_RCRC`, post-CRC injections, and unknown tags | `formal/verus/w86c_fpga_emerging.rs`, `formal/proof-manifest.d/w86c-fpga-emerging.toml` |
| `86D` | `DAB-1448` | `elysian-zed-fpga`, `elysian-eda-lsp`, `elysian-eda-view` | Deny-by-default WASM capability allowlist (`AmbientEnvSecrets`/`UnrestrictedHostFs`/`ArbitraryShellExec` rejected), traversal/control/shell-char rejection in discovery, revision-tagged LSP cache, CDC sync-stage checks, `16 MiB` waveform cap + overflow-checked viewport culling, absorbing latches | `formal/verus/w86d_zed_fpga_studio.rs`, `formal/proof-manifest.d/w86d-zed-fpga-studio.toml` |
| `86E` | `DAB-1450` | `elysian-fpga-mcp` | Bounded JSON-RPC 2.0 frame (`16_384` B, depth `8`), duplicate-key rejection, `escape_json_str`, Ungate risk-tier consent bitmask + monotonic epoch + expiry, hard closure ceilings (`32` iters / `300_000` ms / `1_000_000` cells), absorbing `AtomicRevocationLatch` | `formal/verus/w86e_fpga_mcp.rs`, `formal/proof-manifest.d/w86e-fpga-mcp.toml` |
| `86F` | `DAB-1451` | `elysian-probe`, `elysian-hw-dbg` | JTAG 16-state FSM + 5-cycle reset, SWD parity/address checks, bounded XVC/MPSSE/USB-Blaster codecs, `read_only && non_destructive` frame readback, halt-gated `ClockStepController::single_step`, `[A-Za-z_][A-Za-z0-9_]{0,63}` RTL stub validation, `CrossTriggerMatrix` same-channel loop breaking, `16_384` B DAP frame cap, absorbing latches | `formal/verus/w86f_hw_dbg.rs`, `formal/proof-manifest.d/w86f-hw-dbg.toml` |

## Cross-Cutting Safety Properties

- All 10 crates are clean-room `MIT OR Apache-2.0` with zero GPL/CDDL/vendor
  proprietary code (no OpenOCD, YosysHQ, Vivado, Quartus, ModelSim, Surfer,
  Verilator, prjxray, prjtrellis, icestorm, apicula, or nextpnr sources).
- All 10 crates declare `#![no_std]` (with `alloc`) and `#![forbid(unsafe_code)]`,
  with zero `unsafe` blocks/fns and zero `kani::assume(` calls.
- All 6 Verus files are standalone (`fn main() {}`) with zero escapes and
  `binding = "model-bound"` drop-in manifests (`unbound = 0`).

## Resolved Pre-Merge Security Blockers

| PR | Track | Issue Caught & Fixed |
| --- | --- | --- |
| `elysian-realm#310` | `86A` | Mid-stream `CMD_RCRC` CRC-32C wipe, post-`REG_CRC` unverified `REG_FAR`/`REG_FDRI` injection, and `payload.len() != 1` fallthrough on single-word registers. Fixed with negative regression tests (`verify_bitstream_rejects_crc_bypass_and_malformed_lengths`) before merge. |

## Open Non-Blocking Defense-in-Depth Findings

| ID | Crate | Finding & Recommended Follow-Up |
| --- | --- | --- |
| `M27-1` | `elysian-fpga-db` | `crc_ecc.rs:91` masks `(wi * 32 + bi + 1) & 0x0FFF`, wrapping modulo 4096 when `words_per_frame > 127`. Built-in AMD (`93`/`101`), Lattice/Intel (`<= 96`), and emerging (`<= 64`) parts stay below 128; generic `DeviceSpec` allows up to `256`. |
| `M27-2` | `elysian-fpga-lattice-intel` | `PKT_RESET_CRC` does not check `current_far.is_some() || pending_ecc.is_some()` (neither bypasses CRC without `PKT_IDCODE`/`PKT_FRAME_DATA` + `PKT_CRC`). |
| `M27-3` | `elysian-fpga-emerging` | Pre-CRC duplicate matching `REG_IDCODE`, `current_far.is_some()` on `CMD_RCRC`, `REG_FRAME_ECC > 0x1FFF` truncation check, and unused header bits `[28:18]`/`[12:11]` can be tightened to match `86B`. |
| `M27-4` | `elysian-zed-fpga`, `elysian-eda-lsp` | `validate_project_rel_path` allows leading `-` and glob/quote chars; `bump_revision` saturates at `u64::MAX`. |
| `M27-5` | `elysian-hw-dbg` | `dap.rs` `extract_u64_field`/`extract_str_field` use substring `json.find(key)` (replace with a string-aware scanner before binding to a live socket); `encode_dap_frame` allows `0x7F` while `parse_dap_frame` rejects it; `CrossTriggerMatrix` blocks 1-channel self-loops but not 2-channel `PS->PL` + `PL->PS` pairs. |

## Honest `[hardware-blocked]` Silicon Matrix

- Physical AMD/Xilinx, Lattice, Intel/Altera, Gowin, Anlogic, Efinix,
  Cologne Chip, and Pango Micro FPGA bitstream programming and readback remain
  `[hardware-blocked]`.
- Physical USB/Ethernet debug probes (FTDI MPSSE, XVC, USB-Blaster, CMSIS-DAP,
  Digilent, Gowin, Lattice) and Ultra96-V2 ARM CoreSight <-> PL ILA hardware
  cross-triggering remain `[hardware-blocked]`.
- Live Vulkan/Wayland surface rendering and `mmap` waveform backing in
  `elysian-eda-view` remain `[hardware-blocked]`.

## Regression Test

- `tests/test_m27_security_audit.py` enforces `#![forbid(unsafe_code)]`,
  `no_std`, zero `unsafe`/`kani::assume(`/escape/GPL-reference/em-dash hits,
  standalone Verus `fn main() {}`, and `model-bound` drop-in manifests across
  all 10 M27 crates and 6 proof pairs.

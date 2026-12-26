# Chapter 43. Multi-Vendor FPGA Backends and Elysian FPGA Studio for Zed (`M27`)

Milestone `M27` turns Elysian's pure-Rust EDA engine into a multi-vendor FPGA
platform with first-class editor integration for Zed. Every crate is
clean-room `MIT OR Apache-2.0`, `#![no_std]` (`+ alloc`),
`#![forbid(unsafe_code)]`, and formally verified with standalone Verus proofs,
zero-assumption Kani harnesses, Loom DPOR concurrency tests, and Miri Tree
Borrows checks.

## 43.1. Canonical Vendor Backend Contract (`M27.1`-`M27.3`)

- **`elysian-fpga-db`**: Defines the canonical `FpgaVendorBackend` trait,
  tilegrid and frame-range metadata, bounded FASM parser/emitter, CRC-32C and
  SEC-DED ECC primitives, and the lock-free absorbing `AtomicDbCommitLatch`.
- **`elysian-fpga-amd`**: Supports AMD/Xilinx 7-Series (`xc7a35t`,
  `xc7a100t`), Zynq-7000 (`xc7z020`), UltraScale+/Ultra96-V2 (`xczu3eg`), and
  Versal (`xcvc1902`) with fail-closed sync-word, IDCODE, reserved-FAR,
  static-protected-range, CRC-32C, and SEC-DED verification.
- **`elysian-fpga-lattice-intel`**: Covers Lattice (`iCE40`, `ECP5`,
  `CrossLink-NX`/`Avant`) and Intel/Altera (`Cyclone V`/`10`, `Agilex`) behind
  the same fail-closed `FpgaVendorBackend` contract, rejecting mid-stream CRC
  wipes and post-CRC trailing injections.
- **`elysian-fpga-emerging`**: First-class backends for Gowin
  (`GW1N`/`2A`/`5A`), Anlogic (`EG4S`/`PH1A`), Efinix (`Trion`/`Titanium`),
  Cologne Chip (`GateMate`), and Pango Micro (`Logos`/`Titan`).

Physical silicon programming and readback remain honestly marked
`[hardware-blocked]` until target development boards are attached.

## 43.2. Elysian FPGA Studio for Zed (`M27.4`)

Three decoupled crates deliver a sandboxed, responsive IDE experience without
vendoring GPL tooling:

- **`elysian-zed-fpga`**: Sandboxed Rust-to-WASM extension manifest with a
  deny-by-default capability allowlist (`AmbientEnvSecrets`,
  `UnrestrictedHostFs`, and `ArbitraryShellExec` rejected unconditionally),
  permissive Tree-sitter grammar specs for `SV-2023`, `Verilog-2005`,
  `VHDL-2019`, `SDC`, `XDC`, and `FASM`, and bounded zero-config discovery for
  `elysian-fpga.toml`, FuseSoC (`.core`), Edalize (`.eda.yml`), and `.f`
  filelists with strict traversal and shell-character rejection.
- **`elysian-eda-lsp`**: Revision-tagged incremental memoization cache
  (`entry_rev >= current_rev`), Clock Domain Crossing checker enforcing at
  least two flip-flop synchronizer stages and handshake/gray encoding for
  multi-bit buses, identifier-validated port autofill, bounded idempotent HDL
  formatting, and honest `env_blocked` STA/utilization code lenses when backing
  reports are absent.
- **`elysian-eda-view`**: Safe zero-copy borrowed waveform cursor capped at
  `16 MiB`, exact `120 fps` viewport budget (`8_333_333 ns`), overflow-safe
  die/floorplan/ILA culling (`4096` render-command cap), and honest
  `SurfaceBackendStatus::HardwareBlocked` reporting for live Vulkan/Wayland
  swapchains.

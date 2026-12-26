# Chapter 16. Rootless Containers, Delegation & elysian-realm

> **Status:** `[Shipped]` (rootless containers, delegated ZFS leases, and `elysian-realm` CLI).

Unprivileged container execution eliminates setuid binaries and ambient host
root authority. In Elysia, **`elysian-realm`** serves as both the declarative
control plane and the unified operator CLI connecting installation, ZFS
provisioning, post-quantum SSH, offline LiveUSB tooling, CPU policy control,
and rootless OCI containers.

## 16.1. `elysian-realm` Architecture

Every control-plane module lives inside a pure-Rust workspace checked with
`cargo test`, Miri, and Kani:

| Module (`src/`) | Role |
| --- | --- |
| `oci.rs`, `oci_edera.rs`, `ctr/`, `ctr_gui/` | `elysian-oci` spec/FSM, zero-temp-disk layer streaming & `styrolite` hooks, `elysian-ctr` TUI & pure-Rust Wayland Unix-socket client `elysia-ctr-gui` (`src/ctr_gui/client.rs`, mock-compositor E2E, `#48`) |
| `ssh/` | Post-quantum `elysian-sshd` (X25519 + ML-KEM-768 {{cite:nist2024fips203}}) and sandboxed SFTP |
| `privilege.rs`, `ocap/` | Fail-closed `ElevationBroker` plus `capsudo`/`capcurl` zero-SUID object-capability socket policies and Unix transport (`src/ocap/transport.rs`, `#47`) |
| `provision.rs`, `install.rs`, `live_usb.rs`, `tui/` | Plan-then-confirm disk provisioning, ZFS setup, LiveUSB workflows, and installer TUI with offline assistant wiring (`src/tui/ai_assistant.rs`, `nix/modules/cyrene-live-iso-ai.nix`, `#49`) |
| `live_ai/`, `elysian_ai/` | Offline `rmcp` NixOS/Elysian option indexer, exact serial/WWN install FSM, WCAG AAA / speech / BRLTTY hooks, pure-Rust Qwen4/Qwen3-TTS runtime |
| `rkmod/`, `isolation_audit.rs` | Pure-safe `kmod`/`modprobe`/`depmod` with Ed25519 PKCS#7 signature enforcement, ZSTD type-2/XXH64 decompression (`#50`), `am-i-isolated` escape checks, `hyperbench`, and `cve-tarmageddon` regression suite |
| `cpu/`, `profiles.rs` | EPP / profile planning with RT-isolation safety guards |
| `guest_agent/` | Pure-safe clipboard policy and Hyper-V enhanced-session codec |
| `zero_c.rs`, `crates/elysian-relibc`, `oracle.rs` | Zero-C static ELF64 linkage auditor (`eyra`/`c-ward`/`rustix`), `elysian-relibc` ABI v1 bridge with `ElyMalloc` allocation hooks (`#50`), and oracle registry |
| `crates/elysian-install-gui` | Pure-safe 6-step Wayland installer GUI core (`DAB-683`, `#58`): pearlescent/sakura/champagne-gold & WCAG AAA palettes, checked HiDPI layouts, **RED LOCKED** `agents` (18) / `rpool` (19) protection, SVG/PPM/TUI/JSON renderers, zero-`kani::assume` proofs |
| `crates/elysian-zpool-compat` | `#![no_std]` OpenZFS 2.3+ feature gate & vdev label anti-clobber detector (`DAB-682`, `#52`) |
| `crates/elysian-cuda-p2p-oracle` | Standalone CUDA/`dma-buf` P2P differential oracle and Qwen3-TTS WAV harness (`DAB-548`, `#60`) |
| `crates/elysian-stage4-bench` | Pure-safe Stage 4 / Tier 3 differential benchmark suite (`DAB-666`, `#63`) |
| `crates/elysian-book-citations` | Zero-dependency DOI & pinned source-range hover-tooltip validator for this book and Papers P1–P8 (`#57`), paired with `docs/eac-v2-distro-dossier.md` |

## 16.2. Rootless OCI & Zero-SUID Sandboxes

Per-user control sockets verify peer identity via `SO_PEERCRED` before
processing container commands. Depending on workload sensitivity, the runtime
selects between:

- **Namespace + Capsicum containers:** Lightweight isolation combining mount,
  PID, user, and network namespaces with descriptor-scoped rights
  {{cite:watson2010capsicum}}, Landlock rules, and `seccomp` filters.
- **MicroVM isolation:** Dedicated per-container virtual machines using
  Firecracker or `elysia-bhyve`.
- **Dual-VTL isolation:** High-assurance workloads bounded behind `VTL1`
  memory and `GMET` execution traps.

Companion paper **P8** (`docs/papers/p8-rootless-oci-zfs/`) analyzes the full
containment and delegation state machine.

## 16.3. Crash-Safe Delegated `Elysia-ZFS` Leases

Ephemeral container root filesystems frequently leak snapshots or clones when
a container manager crashes. Elysia binds delegated `Elysia-ZFS` datasets
{{cite:bonwick2003zfs}} to kernel **`DatasetLease`** handles:

- While the owner descriptor remains open, the container may clone, snapshot,
  and mount within its delegated quota without host root rights.
- On normal exit (or abrupt crash/signal), closing the lease descriptor triggers
  deterministic atomic reclamation of ephemeral snapshots and clones.

## 16.4. Offline AI LiveUSB & Reproducible Provisioning

The `live_ai` subsystem eliminates cloud dependencies and C++ LLM runtimes
during bare-metal installation:

- **`mcp_offline`:** Pure-Rust JSON-RPC 2.0 server (`elysian-mcp-nixos-offline`)
  exposing searchable NixOS and Elysian configuration options offline.
- **`install_fsm`:** Fail-closed plan-then-confirm state machine pinning exact
  disk `serial`, `wwn`, minimum size (`>= 8 GiB`), native encryption, and
  FNV-1a plan digest, re-verifying live device identity before any write.
- **`accessibility`:** WCAG AAA (`>= 7:1`) dark/light palettes, speech cues,
  and bounded single-line BRLTTY formatting.

## 16.5. Reproducibility & Verification

`elysian-realm` ships end-to-end integration tests verifying live OpenSSH
hybrid post-quantum interoperation (`tests/openssh_interop.rs`) and `zdb`
elevation flows (`tests/zdb_elevation_e2e.rs`), alongside the headless
installer UX audit harness (`nix/packages/installer-ux-vm/`, `#58`), `ctr-gui`
mock-compositor EPIPE flake fix (`#64`), Secure Boot VM E2E soak harness
(`#61`, `DAB-681`), Stage 4a `--bootnext` preflight (`#62`, `DAB-638`),
standalone `crates/elysian-cuda-p2p-oracle` (`#60`, `DAB-548`), standalone
`crates/elysian-stage4-bench` (`#63`, `DAB-666`), standalone
`crates/elysian-book-citations` checks (`#57`), NixOS module eval checks
(`polkit.nix`, `philia093.nix`, `live-usb.nix`, `cyrene-live-iso-ai.nix`),
standalone `tyler274/Elysia` URL alignment (`#54`), and Release-tied
SemVer 2.0.0 `crates.io` publishing (`release-publish.yml` and
`semver-check.yml`). Live `pod.sock` IPC and kernel `DatasetLease` ioctl
bindings remain tracked follow-ups.

## 16.6. Modern DRM-KMS Boot Console & Sanitized Clipboard Bridge

To modernize interactive VT and recovery consoles without weakening isolation,
Wave 39B (`DAB-732`) adds an opt-in NixOS module and companion userspace helper:

- **`nix/modules/modern-console.nix` (`elysian.console.modern.enable = false`
  by default):** Configures `services.kmscon` using modern `services.kmscon.config`
  (never deprecated `extraConfig`) with TrueType/Nerd Font HiDPI scaling
  (`1x`/`2x`/`3x`), 24-bit TrueColor (`COLORTERM=truecolor`), bounded scrollback
  and search, `libseat` unprivileged seat handling, mouse selection and
  `Ctrl+Shift+C`/`V` shortcut metadata, WCAG AAA (`>= 7:1`) high-contrast
  palette toggling matching `PhiLia093`, and clean Plymouth handoff
  (`after = [ "plymouth-quit-wait.service" ]`).
- **`nix/packages/elysian-console-bridge/` (`elysian-clipboard-bridge`):**
  Pure Python 3 standard-library utility providing a strictly bounded OSC 52
  encoder/decoder (max-size cap up to `1 MiB`, default `64 KiB`; rejects
  invalid selections, invalid UTF-8, and C0/C1/ESC/BEL/DEL control bytes),
  fail-closed Wayland clipboard forwarding (`skipped:no-wayland-clipboard` when
  headless), and a read-only single-line console status bar reporting ZFS pool
  health, active NixOS generation, latest rollback snapshot hint, network IP,
  and keyboard layout.

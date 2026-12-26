# Future Horizons (`M23`-`M28`)

> **Status:** `[In Progress]` / `[Planned]` roadmap across milestones `M23` through `M28`; physical hardware steps remain `[hardware-blocked: DAB-638]`.

Part VIII outlines the forward-looking engineering tracks following the core OS
architecture, filesystem parity, formal telemetry, and desktop showcase
covered in Parts I through VII. Each item distinguishes already-landed crate
scaffolding from planned future work so documentation never overstates
completion.

## Milestone Overview

| Milestone | Domain | Status | Primary Crates / Artifacts |
| --- | --- | --- | --- |
| `M23` | Hot-swap kernel & driver updates | `[Planned]` | Atomic generation switching, ZFS pre-rebuild snapshots, rollback guards |
| `M24` | Open FPGA / EDA toolchain | `[Planned]` | Clean-room synthesis, bitstream verification, reproducible hardware CI |
| `M25` | Zed Studio, MCP & hardware debugging | `[In Progress]` | `nix/modules/zed-elyos.nix`, `elysian-acp-agent`, `elysian-agent-guardrails` |
| `M26` | IronTomb forge & pure-Rust Git (`elygit`) | `[In Progress]` | `irontomb`, `elysian-forge-{schema,mirror,git,ci}`, `elygit*` |
| `M27` | Skydive / Zed / Ungate & Audiobook Whispersync | `[In Progress]` | `elysian-skydive-{a11y,overlay}`, `elysian-book-{audiobook,director,render,web-reader}` |
| `M28` | Nested Sub-Host & Pre-Cutover Lab | `[In Progress]` | `elysian-subhost-{ctl,mcp,audit}`, `elysian-fault-lab`, `elysian-cutover-gate` ([Chapter 37](ch37-nested-subhost-and-cutover-lab.md)) |

## Hot-Swap Kernel and Driver Updates (`M23`) `[Planned]`

Building on the existing recursive ZFS pre-rebuild snapshot discipline
(`nix/modules/zfs-rebuild-snapshots.nix`) and one-shot `--bootnext` rollback
guards described in [Chapter 32](ch32-zero-touch-redeploy-and-desktop-showcase.md),
`M23` targets live driver and policy updates without discarding active memory
safety invariants:

- Versioned ABI boundaries between `#![forbid(unsafe_code)]` driver crates and
  `elysia-ostd` hardware primitives {{cite:chen2025asterinas}}.
- Transactional quiesce, state handoff, and automatic rollback on watchdog or
  invariant failure.
- Continuous enforcement of `formal/unsafe-ratchet.json` and
  `formal/proof-ratchet.json` across every live-patched image.

## Open FPGA and EDA Toolchain (`M24`) `[Planned]`

`M24` explores deterministic, auditable hardware development integrated with
ElyNix:

- Content-addressed build caching (`elynix-cargo-cas` model) extended to HDL
  simulation and synthesis artifacts.
- Formal equivalence and property checks complementing software Verus
  {{cite:lattuada2023verus}} and Kani {{cite:kroening2014cbmc}} suites.
- Strict license-boundary manifests mirroring `LICENSE-BOUNDARY.json` used in
  filesystem tooling.

## Zed Studio, MCP, and Hardware Debugging (`M25`) `[In Progress]`

Software integration is already underway in `elysian-realm`:

- **`elynix-mcp`:** Pure-safe JSON-RPC 2.0 stdio MCP server exposing cached
  Cargo checks and LSP queries confined strictly inside the workspace root
  ([Chapter 20](ch20-cargo-zfs-cas-mcp.md)).
- **ACP agent & guardrails:** `crates/elysian-acp-agent` and
  `crates/elysian-agent-guardrails` enforce explicit human-in-the-loop (HITL)
  approval and egress policy boundaries.
- **Hardware debugging:** JTAG/SWD and physical DMA-trace integration remain
  `[Planned]` / `[hardware-blocked: DAB-638]`.

## IronTomb Forge and Pure-Rust Git (`M26`) `[In Progress]`

The self-hosted forge stack reduces dependence on external hosting while
preserving shadow parity with GitHub mirrors ([Chapter 26](ch26-selfhosted-rust-forge.md)):

- **IronTomb (`tyler274/irontomb`):** Control-plane forge and issue board with
  `CWE-863`, `CWE-345`, and `CWE-200` hardening verified in PT-4.
- **`elysian-forge-*`:** Pure-Rust schema, anti-loop mirror, Git transport, and
  CI crates (`elysian-forge-schema`, `elysian-forge-mirror`,
  `elysian-forge-git`, `elysian-forge-ci`).
- **Pure-Rust Git (`elygit*`):** `elygit`, `elygit-core`, `elygit-merge`,
  `elygit-tap-harness`, and `elygit-transport` provide a zero-C Git surface
  under four-tool verification.

## Skydive, Zed, and Ungate Desktop Agent Workflow (`M27`) `[In Progress]`

The desktop agent stack combines accessibility, overlay isolation, and scoped
credential brokering:

- **Skydive crates:** `crates/elysian-skydive-a11y` and
  `crates/elysian-skydive-overlay` provide accessible desktop overlays with
  confined input routing.
- **Scoped token brokering:** `crates/elysian-sandbox-policy/src/broker.rs`
  enforces short-lived (`1..=900s`) tokens, `SO_PEERCRED` +
  `SO_PASSPIDFD_THREAD` peer binding, and fail-closed blocking of privileged
  ungate and admin routes ([Section 28.3](ch28-zfs-agent-sandboxes-and-purple-team.md#283-elysian-token-broker-and-signing-proxy-contract)).

## Audiobook and Whispersync Proof Narration (`M27`) `[In Progress]`

The living book toolchain pairs rendered prose with synchronized audio and
verifiable proof links ([Chapter 30](ch30-proof-narration-and-ecosystem-matrix.md)):

- **Narration & rendering crates:** `elysian-book-audiobook`,
  `elysian-book-director`, `elysian-book-render`, `elysian-book-web-reader`,
  and `elysian-book-citations`.
- **Fail-closed citation & timing contracts:** Lowercase `verus://`, `kani://`,
  `loom://`, and `lean://` proof URIs; canonical `N verified (0 errors)` Verus
  reporting; strictly positive, non-overlapping Whispersync segments; and
  WCAG 2.2 AA contrast validation (`contrast_ratio_x100 >= 450`).

## Nested Sub-Host and Pre-Cutover Lab (`M28`) `[In Progress]`

Milestone `M28` (`DAB-1475` through `DAB-1480`) validates `Elysia` inside an
isolated `L1` KVM sub-host VM on `Cyrene`'s `agents/elysian/vms` ZFS pool
before any bare-metal cutover ([Chapter 37](ch37-nested-subhost-and-cutover-lab.md)):

- **Lifecycle, fault lab, and dogfooding:** opt-in `elysian-subhost-vm.nix` +
  `elysian-subhost-ctl`, `QMP blkdebug` NVMe chaos and `L2` nested runner
  (`elysian-fault-lab`), scoped Host-to-`L1` MCP bridge (`elysian-subhost-mcp`),
  and native `L1` dogfooding harness (`elysian-dogfood-harness`).
- **Independent assurance & cutover gate:** `L2 -> L1 -> L0` escape audit
  (`elysian-subhost-audit`), live Zen 5 nested overhead profile
  ([`docs/benchmarks/m28-nested-zen5-profile.md`](../../benchmarks/m28-nested-zen5-profile.md)),
  and fail-closed storage denylist + 3-device stub matrix
  (`elysian-cutover-gate`).

# Chapter 16. Rootless Containers, Delegation & elysian-realm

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
| `oci.rs`, `oci_edera.rs`, `ctr/`, `ctr_gui/` | `elysian-oci` spec/FSM, zero-temp-disk layer streaming & `styrolite` hooks, `elysian-ctr` TUI & `elysia-ctr-gui` Wayland UI |
| `ssh/` | Post-quantum `elysian-sshd` (X25519 + ML-KEM-768 {{cite:nist2024fips203}}) and sandboxed SFTP |
| `privilege.rs`, `ocap/` | Fail-closed `ElevationBroker` plus `capsudo`/`capcurl` zero-SUID object-capability socket policies |
| `provision.rs`, `install.rs`, `live_usb.rs` | Plan-then-confirm disk provisioning, ZFS setup, and LiveUSB workflows |
| `live_ai/`, `elysian_ai/` | Offline `rmcp` NixOS/Elysian option indexer, exact serial/WWN install FSM, WCAG AAA / speech / BRLTTY hooks, pure-Rust Qwen4/Qwen3-TTS runtime |
| `rkmod/`, `isolation_audit.rs` | Pure-safe `kmod`/`modprobe`/`depmod` with PKCS#7 signature enforcement, `am-i-isolated` escape checks, `hyperbench`, and `cve-tarmageddon` regression suite |
| `cpu/`, `profiles.rs` | EPP / profile planning with RT-isolation safety guards |
| `guest_agent/` | Pure-safe clipboard policy and Hyper-V enhanced-session codec |
| `zero_c.rs`, `crates/elysian-relibc`, `oracle.rs` | Zero-C static ELF64 linkage auditor (`eyra`/`c-ward`/`rustix`), `elysian-relibc` ABI v1 bridge, and oracle registry |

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

Ephemereal container root filesystems frequently leak snapshots or clones when
a container manager crashes. Elysia binds delegated `Elysia-ZFS` datasets
{{cite:bonwick2003zfs}} to kernel **`DatasetLease`** handles:

- While the owner descriptor remains open, the container may clone, snapshot,
  and mount within its delegated quota without host root rights.
- On normal exit—or abrupt crash/signal—closing the lease descriptor triggers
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
elevation flows (`tests/zdb_elevation_e2e.rs`), alongside NixOS module eval
checks (`polkit.nix`, `philia093.nix`, `live-usb.nix`) plus Release-tied
SemVer 2.0.0 `crates.io` publishing (`release-publish.yml` and
`semver-check.yml`). Live `pod.sock` IPC and kernel `DatasetLease` ioctl
bindings remain tracked follow-ups.

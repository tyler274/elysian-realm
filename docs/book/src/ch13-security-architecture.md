# Chapter 13. Capabilities, Landlock & Exploit Mitigations

> **Status:** `[Shipped]` (Capsicum, Landlock, `mseal`, `pinsyscalls`, and `BPF_TOKEN` policy); physical mitigation WCET remains `[hardware-blocked: DAB-638]`.

Security in Elysia is layered: no single mitigation is trusted to stand alone,
and every policy engine lives inside a `#![no_std]` `#![forbid(unsafe_code)]`
crate (`security`, `caps`, `seccomp`, `landlock`, `capsicum`) tested against
adversarial inputs and red-team probes.

## 13.1. Security Policy Modules

The `security` crate consolidates core exploit-mitigation and confinement
state machines:

| Module | Defense / Primitive |
| --- | --- |
| `capsicum` | Per-descriptor rights (`FdRights`) and irreversible one-way capability mode {{cite:watson2010capsicum}} |
| `seccomp` | cBPF filter validator, bounded interpreter, and ABI guard |
| `io_uring_cbpf` | cBPF SQE opcode filter and `binfmt_misc` BPF dispatch policy |
| `pinsyscalls` | OpenBSD-style syscall-origin pinning (`PT_OPENBSD_SYSCALLS`) and `MAP_STACK` pivot policy |
| `sud` | Syscall User Dispatch address-range and selector policy |
| `toctou` | Single-fetch `CopyOnceSlice` and `SingleFetchGuard` eliminating double-fetch races |
| `bpf_cap` | Signed BPF bytecode enforcement, `BPF_TOKEN` delegation, and scoped BPF rights |
| `ptrace` | Linux `ptrace_may_access` and partition confinement |
| `uaccess` | Fail-closed canonical userspace slice and `iovec` bounds validation |
| `mitigations` | `kptr_restrict` scrubbing and `x86_64`/Zen 5 CPU mitigation controls |

## 13.2. Least Privilege: Capsicum, Landlock & `seccomp`

Ambient authority turns minor parser bugs into full host compromise. Elysia
layers three orthogonal confinement boundaries:

1. **Object Capabilities (Capsicum):** Processes enter one-way capability mode
   where global namespace lookups fail closed; operations proceed strictly via
   already-held file descriptors carrying explicit `FdRights` masks
   {{cite:watson2010capsicum}}.
2. **Landlock Path & Directory Mediation:** Stackable rulesets restrict file
   creation, execution, `REFER` renames/links, namespace creation, and
   capability grants, enforcing fail-closed inheritance checks across ancestor
   chains through `fork` and `exec`.
3. **cBPF Filtering (`seccomp` & `io_uring_cbpf`):** Filters both classic
   syscall entry and asynchronous `io_uring` SQE opcodes inside bounded,
   validated interpreters.

## 13.3. Post-Exploitation & Memory Hardening

Even if an attacker attains arbitrary execution inside a confined userspace
task, layered hardware and kernel defenses raise the exploitation bar:

- **Immutable & Execute-Only Memory:** `mseal(2)` locks critical mappings
  against unmapping or permission edits; Intel/AMD `PKU` (`WRPKRU`) enforces
  execute-only memory (`XOM`) while preserving key `0` invariants.
- **Control-Flow Integrity:** `x86_64` CET shadow stacks (`SHSTK`) protect
  return addresses, and `aarch64` `PAC`/`BTI` harden indirect branches.
- **Kernel Self-Protection:** `W^X` JIT backends (`Writable -> SealedRx ->
  Rejected`), strict module signature enforcement, `memfd_secret(2)` direct-map
  teardown with scrub-before-restore tracking, `lockdown=integrity` policies,
  and single-fetch `CopyOnceSlice` guards close common TOCTOU and double-fetch
  primitives.

## 13.4. Adversarial Testing

Security invariants are verified continuously via unit tests, Kani bounded
model checking {{cite:kroening2014cbmc}} (e.g., proving `PkruWord` preserves
key `0` and `XOM`, and `DirectMapTeardownTracker` forbids
restore-without-scrub), Miri strict provenance {{cite:villani2025treeborrows}},
and automated red-team regression suites inside isolated local sandboxes.

Wave 31 and Wave 33 security merges on `tyler274/Elysia` consolidated these
defenses into live kernel verification:
`Elysia#30` (`DAB-600`) wires the Wave 21/22 pure-safe security crates into
`crates/security/security-wire` behind `PR_ELYSIA_*` `prctl(2)` calls with
exit-time lease reaping (Firecracker `1.18.0` smoke green), `Elysia#32`
(`DAB-546`/`DAB-548`) aligns `io_uring` DMA-BUF UAPI flag positions with Linux
`v7.4` alongside pure-safe `dmabuf-nvme::dispatch` (Kani `5/5`, Miri `9/9`,
Loom `2/2`), and `Elysia#34` (`DAB-696`) adds Rust `kcfi` + Zen 5 `CET`
shadow-stack verification (`kcfi_cet.rs`) and the monotonic `VTL1`
`KeyGuardBridge` (`key_guard_bridge.rs`).

In Wave 52, `Elysia#79` (`ac241c78`, `DAB-535` / `DAB-467`, merged) adds
`crates/security/bpf/src/token_cap.rs` implementing a `#![no_std]`,
`#![forbid(unsafe_code)]` signed `BPF_TOKEN` capability gate
{{cite:linux2024bpf_token}}: `BpfTokenCapScope` enforces monotonic child
delegation (`delegate_child`), `BpfAuthTokenGate<N>` models absorbing permanent
revocation (`TOKEN_EMPTY -> TOKEN_ACTIVE -> TOKEN_REVOKED`), and
`authorize_signed_bpf_load` unifies FIPS 204 ML-DSA envelope validation
{{cite:nist2024fips204}} (`ebpf74::mldsa`), `PhiLia093` `/var/lib/sbctl` and
`VTL1` PKI trust-anchor checks, active `BPF_TOKEN` delegation, and Capsicum
capability-scoped BPF rights. Verified on `Elysia#79` with host tests (`1/1`),
Miri Tree Borrows (`1/1`, `0` leaks), Loom DPOR (`1/1`), Kani `0.68.0`
zero-`kani::assume` harnesses (`2/2`), and Verus
(`formal/verus/scx_hint_bpf_token_invariants.rs`, `20` verified, `0` errors
shared with the `rt` firmware-hint gate). Live `/var/lib/sbctl` keyring checks
and end-to-end cryptographic ML-DSA-65 `sys_bpf` dispatch remain follow-up work.

## 13.5. Anti-Cheat Attestation & EAC v2 Signing Packet

For partner anti-cheat attestation under the opt-in `elysian-eac` profile,
Elysian Realm OS publishes a reproducible Epic Games Easy Anti-Cheat v2 Linux
distribution signing and attestation specification in
`docs/security/eac-v2-signing-packet.md` (alongside the HSM ceremony template
in `docs/eac-v2-distro-dossier.md`). The packet documents the offline
`PK`/`KEK`/`db`/`kmod` key hierarchy, the `PhiLia093` TPM 2.0 PCR `5`/`11`/`12`
measurement chain (`tpm2.stablePcr5`, UKI sections, and boot configuration),
`eac-lockdown` read-only cmdline and `rkmod` module-signature enforcement, and
double-build Nix reproducibility verification via `philia-rebuild-oracle` without
committing any private keys, serial numbers, or partner tokens.

## 13.6. Application Sandboxing & Confinement (`elysian.sandboxing`)

To confine desktop and third-party applications alongside kernel-level
mitigations, `nix/modules/app-sandboxing.nix` provides an opt-in NixOS module
(`elysian.sandboxing.enable = false` by default) unifying five runtimes with
AppArmor:

- **Flatpak:** Enables `services.flatpak.enable` and `xdg.portal`
  (`xdg-desktop-portal-kde` primary, `xdg-desktop-portal-gtk` fallback) with a
  declarative global override at `/var/lib/flatpak/overrides/global` denying
  `host`, `home`, and raw `x11` while allowing Wayland and PipeWire portals.
- **Snaps (strict declarative confinement):** Because pinned `nixpkgs` does not
  provide `services.snap.enable`, `elysian.sandboxing.snap` installs a
  declarative AppArmor profile (`elysian-snap-strict`), cgroupv2 `MemoryMax`
  scoping, `programs.fuse.enable`, and `elysian-snap-exec` confining strict
  snaps inside unprivileged `bwrap`. Classic confinement is refused unless the
  snap name appears explicitly in `allowClassicSnaps`.
- **AppImage:** Wires `programs.appimage` (`binfmt` enabled by default) to
  `elysian-appimage-run`, executing every AppImage inside unprivileged
  `bubblewrap` (`--unshare-all --die-with-parent --new-session --tmpfs
  $XDG_RUNTIME_DIR`, explicit Wayland/PipeWire sockets, isolated per-app home)
  or optional Firejail backend.
- **Firejail, Bubblewrap & AppArmor:** Provides Cyrene-compatible hardened
  `programs.firejail` wrappers and `.local` fragments (`firefox`,
  `signal-desktop`, `thunderbird`, `fractal`, `halloy`, `microsoft-edge` with
  `noroot`, `nogroups`, `nonewprivs`, `seccomp`, `caps.drop all`, and
  blacklists for `~/.ssh`, `/etc/shadow`, and `/var/lib/sbctl`), the
  `elysian-bwrap-run` unprivileged profile generator, and
  `security.apparmor.{enable, killUnconfinedConfinables} = true`.

The standalone `#![no_std]` `#![forbid(unsafe_code)]` crate
`crates/elysian-sandbox-policy/` formalizes profile and path-grant evaluation
with zero-`kani::assume` Kani proofs ensuring no untrusted profile can acquire
host `/` read-write access, `~/.ssh`, `/etc/shadow`, or classic unconfined Snap
execution without an explicit allowlist. `nix/packages/app-sandbox-oracle/`
pairs Nix evaluation tests with a live unprivileged `bwrap` smoke test verifying
blocked access to a canary `~/.ssh`, host `/etc/shadow`, and host runtime
sockets.

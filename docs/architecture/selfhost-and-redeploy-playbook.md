# Zero-Touch Self-Host and Multi-Host Redeploy Playbook (`DAB-1264`, `DAB-1033`)

This playbook defines the repeatable, fail-closed, zero-touch redeploy
workflow for Cyrene desktop, the ThinkPad P16 Gen 2 laptop profile, the
Surface Pro 11 ARM64 profile, `agents/elysian/*` CoW sandboxes, the
self-hosted forge (`irontomb` + `elygit`), and downstream creative/application
workloads (`calibre-voicebox`, `hsr_by_brando`, `DabneyMoeWebsite`).

Validate offline with:

```sh
python3 -W error -B scripts/verify-redeploy-playbook.py
python3 -W error -B -m unittest -v scripts/test_verify_redeploy_playbook.py
```

## Schema

Every stage row uses exactly 7 pipe-delimited columns:

`| Stage | Target | Gate / Check | Artifact / Module | Version / Ref | Rollback | Status |`

Allowed `Status` values: `READY`, `IN-FLIGHT`, `HW-BLOCKED`.
`Artifact / Module` must be `none`, an existing repository-relative path in
`elysian-realm`, or `external:<repo>/<path>` for sibling repositories.

## Multi-Host Redeploy Stages

| Stage | Target | Gate / Check | Artifact / Module | Version / Ref | Rollback | Status |
| --- | --- | --- | --- | --- | --- | --- |
| 01-preflight | All hosts | Read-only preflight, ZFS health, ESP free space | docs/runbooks/cyrene-bare-metal-bringup.md | DAB-676 | Abort before writes | READY |
| 02-bootloader | PhiLia093 Secure Boot | OVMF + swtpm PCR 5/11/12, SKINIT PCR-17, SBAT/VDB | nix/modules/philia093.nix | da8c81b8 | Keep prior generation entry | READY |
| 03-allocator | System allocator | EM-1 3-state init & EM-2 Acquire Loom/Miri checks | external:ElyMalloc/releases/v3.8.2 | v3.8.2 | Flip provider back to glibc | READY |
| 04-linker | Default linker | PT-3 parser bounds + fail-closed incremental GC | external:ElyLD/releases/v1.1.2 | v1.1.2 | Fall back to bootstrap ld | READY |
| 05-toolchain | Self-host overlay | ElyLD-linked selfhostCore + link-audit caps | nix/overlays/elyos-toolchain.nix | DAB-781 | Disable overlay pin | READY |
| 06-zfs-snapshots | Pre-rebuild CoW | Atomic recursive snapshot + retention policy | nix/modules/zfs-rebuild-snapshots.nix | DAB-779 | Rollback to pre-rebuild snap | READY |
| 07-dualboot-kernel | Elysia UEFI entry | Dual-boot entry + `--bootnext` one-shot trial | nix/modules/elysia-dualboot.nix | cf41de1d | Auto-revert on failed tries | READY |
| 08-cyrene-desktop | Cyrene workstation | Branded Plasma 6 Wayland + CUDA/Vulkan + GPU mux | nix/modules/cuda-vulkan.nix | DAB-638 | Boot previous NixOS gen | HW-BLOCKED |
| 09-laptop-profile | ThinkPad P16 Gen 2 | Mobile hybrid-GPU, dock, suspend/resume check | docs/runbooks/thinkpad-p16-gen2-bringup.md | DAB-667 | Boot previous NixOS gen | HW-BLOCKED |
| 10-arm64-profile | Surface Pro 11 X1E80100 | ARM64 UEFI, DTB/SCMI/CPPC/EAS handoff check | external:PhiLia093/crates/bls | da8c81b8 | Boot previous EFI entry | HW-BLOCKED |
| 11-agent-sandboxes | agents/elysian/* CoW | Default-deny nix-daemon, 1733 spool, key fallback | external:nixos/modules/nixos/elysian-agent-sandbox.nix | DAB-1191 | Retain legacy key & datasets | IN-FLIGHT |
| 12-forge-stack | irontomb + elygit | PBKDF2-HMAC-SHA256 auth, zero-C Git, shadow parity | crates/elygit | 63900da7 | Keep GitHub mirror active | READY |
| 13-ide-acp | Zed + Skydive | Declarative zed-elyos + ACP HITL/egress policy | nix/modules/zed-elyos.nix | DAB-1060 | Revert editor profile | READY |
| 14-calibre-voicebox | calibre-voicebox | Book render/audio QA + SHA-256 manifest check | crates/elysian-book-render | DAB-1028 | Pin last verified M4B | READY |
| 15-hsr-by-brando | hsr_by_brando | Sandbox profile + catalog/audio/fictionary checks | crates/elysian-hw-profiles | DAB-1194 | Roll back worker dataset | IN-FLIGHT |
| 16-dabney-website | DabneyMoeWebsite | Sandbox profile + clean static/offline build gate | crates/elysian-hw-profiles | DAB-1194 | Roll back worker dataset | IN-FLIGHT |

## Safety & Cutover Rules

1. **Zero ambient secrets:** Signing keys, `/var/lib/sbctl`, and API tokens
   stay outside git and are never mounted into agent worker sandboxes.
2. **Reversible generations:** Every host switch runs after a recursive ZFS
   pre-rebuild snapshot (`nix/modules/zfs-rebuild-snapshots.nix`) and keeps at
   least 5 generations (`minKeep = 5`, `retentionDays = 14`).
3. **One-shot kernel trials:** Physical `Elysia` tests use `--bootnext` with
   automatic fallback to the previous NixOS generation (`DAB-638`).
4. **Verified toolchain pins:** Release pins target `ElyLD v1.1.2`
   (`19b42722`, OIDC release cut) and `ElyMalloc v3.8.2` (`8df66953`, live on
   crates.io), paired with `PhiLia093` `da8c81b8` (`#49`).
5. **Honest hardware gates:** Stages targeting physical Cyrene, ThinkPad P16
   Gen 2, and Surface Pro 11 hardware remain `HW-BLOCKED` (`DAB-638`) until
   bare-metal execution is directly captured.
6. **Staged book sync:** Chapter 32 and cross-repo metrics/README sync follow
   after Wave 71 Track 71G Part 2 lands.

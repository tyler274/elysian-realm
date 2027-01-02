# Milestone M68.4: L1+ Dogfood Stack Wiring & Mandatory ElyLD + ElyMalloc Enforcement

- **Ticket**: `DAB-3678`
- **Module**: `nix/modules/elysian-dogfood-stack.nix` (`enable = false` default)
- **Verifier**: `scripts/verify-elyld-elymalloc-dogfood.py`
- **Unit tests**: `scripts/test_verify_elyld_elymalloc_dogfood.py`

## Stack Wiring

`nix/modules/elysian-dogfood-stack.nix` composes the self-hosted Elysian desktop
and OS stack under `elysian.dogfoodStack`:

| Component | Option Path | Status on `origin/main` |
| --- | --- | --- |
| PipeWire daemon | `elysian.pipewireLive.enable` | Merged (`nix/modules/elysian-pipewire-live.nix`) |
| Systemd replacement | `elysian.systemd.enable` | Merged (`nix/modules/elysian-systemd.nix`) |
| Greeter / DM | `services.elysianGreeter.enable` | Merged (`nix/modules/elysian-greeter.nix`) |
| Vulkan compositor | `services.elysianKwin.enable` | Merged (`nix/modules/elysian-kwin.nix`) |
| XDG Desktop Portals | `elysian.dogfoodStack.enableXdgPortal` | Conditional hook (`./elysian-xdg-portal.nix`, Wave 35C) |
| Rust library overlays | `elysian.dogfoodStack.enableRustOverlays` | Conditional hooks (`./elysian-rust-{openssl,compression,corelibs,media-parsers}.nix`, Wave 34) |
| Allocator | `environment.memoryAllocator.provider = "elymalloc"` | Mandatory assertion when enabled |
| Linker | `ELYSIAN_REQUIRE_ELYLD = "1"` / `ELYSIAN_LINKER = "elyld"` | Mandatory assertion when enabled |
| Firefox Golden Oracle | `elysian.dogfoodStack.enableFirefoxOracle` | Opt-in toggle (`MOZ_ENABLE_WAYLAND = "1"`) |

## Verification Contract

`scripts/verify-elyld-elymalloc-dogfood.py` enforces three checks with zero
subprocesses for ELF and procfs inspection:

1. **ElyLD link provenance**: Parses ELF32/ELF64 `.comment` sections directly in
   Python, requires an `ElyLD` marker, and fails closed on GNU `ld.bfd`,
   `ld.lld`, `gold`, missing `.comment`, symlinks, or truncated headers.
2. **ElyMalloc runtime mapping**: Reads `/proc/<pid>/maps` (rejecting symlinks)
   to confirm `libelymalloc` is mapped, and optionally runs
   `elysia-elyld-probe --require-elymalloc` with `shell=False` and bounded
   timeout.
3. **Daemon inventory**: Reads `/proc/<pid>/comm` and `/proc/<pid>/cmdline` for
   all entries in `expectedDaemons` (or `/etc/elysian-dogfood/stack-manifest.json`)
   and requires each live daemon to have `libelymalloc` mapped.

## Offline Checks

```sh
nix-instantiate --parse nix/modules/elysian-dogfood-stack.nix
nixfmt --check nix/modules/elysian-dogfood-stack.nix
python3 -W error -B -m unittest -v scripts/test_verify_elyld_elymalloc_dogfood.py
```

## PendingLive L1+ / Hardware Items

- Live L1+ NixOS VM boot with `elysian.dogfoodStack.enable = true`: `PendingLive`
- Live `elysia-elyld-probe --require-elymalloc` run: `PendingLive`
- Live ELF `.comment` & `/proc/<pid>/maps` sweep across all running daemons: `PendingLive`
- Bare-metal Cyrene / ThinkPad P16 Gen 2 / Surface Pro 11 execution: `[hardware-blocked: DAB-638]`

# Chapter 25. ElyOS Toolchain and Self-Hosting Architecture

> **Status:** `[In Progress]` (self-hosting ladder and `ElyLD` coverage advancing in KVM).

Building an operating system kernel and its userspace with an external linker and
allocator leaves a blind spot in the trusted computing base. Wave 50 moves the
Elysian Realm stack toward self-hosting across three incremental stages:

1. **Stage 50A (`overlays.elyosToolchain`)**: Build the `selfhostCore` toolchain
   and ElyOS userspace packages with `ElyLD` (`useElyldLinker`) and `ElyMalloc`
   (`overlays.default` + `overlays.replaceMimalloc`), while explicitly
   allowlisting nixpkgs `bootstrap-tools` and the bootstrap-stage runtime
   (`glibc`, `libgcc`, `libstdc++`).
2. **Stage 50B (`root=zfs:` and the gap oracle)**: Boot `Elysia` with its root
   filesystem directly on an `elysia-zfs` pool (`root=zfs:rpool/elysia/root`),
   populate that pool with the `ElyLD`-linked `selfhostCore` closure, and run a
   graduated ladder of self-hosting checks (`selfhost-gap-oracle`).
3. **Stage 50C (fixpoint harness)**: Compare stage1 (host-built `selfhostCore`)
   against stage2 (built offline inside `Elysia`) and stage3 (rebuilt by
   stage2) by output paths and NAR hashes, emitting `diffoscope` reports on any
   mismatch and reporting honest `xfail` status until sandboxed `nix build` passes
   on the Stage 50B ladder.

## 25.1 The `overlays.elyosToolchain` Overlay

`nix/overlays/elyos-toolchain.nix` composes:

- `elyld.overlays.default`: exports `elyld`, `elyld-unwrapped`, `elyld-ld`, and
  the reusable stdenv adapter `useElyldLinker`.
- `elymalloc.overlays.default` and `elymalloc.overlays.replaceMimalloc`: expose
  `pkgs.elymalloc` and redirect `pkgs.mimalloc` to `ElyMalloc`.
- `pkgsElyOSWorld`: an opt-in nixpkgs instance setting
  `config.replaceStdenv = { pkgs }: pkgs.useElyldLinker pkgs.stdenv`. Default
  configurations do not switch their global stdenv; they add `selfhostCore` to
  `environment.systemPackages` with `lib.hiPrio`.
- `selfhostCore`: `bash`, `coreutils`, `findutils`, `gnugrep`, `gnused`, `gawk`,
  `gnumake`, `gnutar`, `gzip`, `xz`, `patch`, `diffutils`, `stdenv.cc`, `rustc`,
  `cargo`, `nix`, `git`, `openssl`, `zfs`, plus `elyld`, `elymalloc`,
  `elysian-realm`, and `philia093-nixos-tool`.

## 25.2 Closure Link Auditing (`elyos-link-audit`)

`nix/packages/elyos-link-audit/` walks any Nix closure (`nix-store -qR`), parses
every ELF executable and shared object directly in Python without external
tools, and classifies each file by inspecting its `.comment` section for
`Linker: ElyLD`.

The tool enforces two CI gates:

- `--require-all-elyld`: every ELF outside the explicit bootstrap seed closure
  (`stdenv.cc.libc`, `stdenv.cc.cc.lib`, and bootstrap-stage patterns) must be
  linked by `ElyLD`.
- `--cap-file` with `--baseline-cap-file` and `--expect-drv-path`: shrink-only
  caps on non-`ElyLD` ELF counts for desktop and LiveUSB closures, with a
  derivation-path freshness check rejecting stale committed reports.

## 25.3 Booting `Elysia` on `elysia-zfs` and the Gap Ladder

`Elysia` parses `root=zfs:<dataset>` in `crates/kernel/src/main.rs`, reusing
`elysia_zfs::validate_root_dataset_name` and passing `dataset=<dataset>` to
`VFS.mount_root_with_options("zfs", ...)`. The existing `ext4fs` root path
(`root=/dev/vd*` and `--rootfs=ext4fs`) remains unchanged.

`nix/packages/selfhost-gap-oracle/` runs nine ordered steps inside the guest
and parses serial output into `elyos-selfhost-ladder/v1` JSON:

| Step | Purpose |
| --- | --- |
| `cc_hello` | Compile, link with `ElyLD`, and run a minimal C program |
| `make_small` | Build and run a tiny project with `make` |
| `cargo_offline` | Run `cargo build --offline` on a vendored crate |
| `nix_store_version` | Execute `nix-store --version` |
| `nix_build_unsandboxed` | Build a trivial derivation with `sandbox = false` |
| `nix_build_sandboxed` | Build a trivial derivation with `sandbox = true` |
| `build_elymalloc` | Build `ElyMalloc` offline |
| `build_elyld` | Build `ElyLD` offline |
| `build_elysia_kernel` | Build the `Elysia` kernel offline |

CI checks `selfhost-ladder.json` monotonically so the number of passing steps
can only stay equal or increase.

## 25.4. End-to-End Desktop Showcase Video (`DAB-1214`)

<!-- SHOWCASE_VIDEO_SLOT:68L -->
Real, unmocked QEMU/KVM capture produced by Wave 68 Track 68L
(`elysian-realm#219`, `scripts/desktop-showcase-video/`, `1280x800`,
`99.917s` duration, continuous zero-based `adelay=48662:all=1,apad` guest
`ich9-intel-hda` audio timeline):

![Elysian Realm desktop showcase poster](../../../assets/demos/elysian-desktop-showcase-poster.png)

- **Poster:** [`assets/demos/elysian-desktop-showcase-poster.png`](../../../assets/demos/elysian-desktop-showcase-poster.png) (`102,593 B`, SHA-256 `c29ef8dbe9101492dd225e7c25f06ceb76cc74d7a6ccbc78216720d62ce1f4f9`)
- **Manifest:** [`assets/demos/elysian-desktop-showcase-manifest.json`](../../../assets/demos/elysian-desktop-showcase-manifest.json)
- **Video assets** (release/artifact files, kept out of git history):
  - `elysian-desktop-showcase.mp4` (`1,628,859 B`, H.264 `1280x800` + AAC `44100 Hz` 2ch, `start_time=0.0`, SHA-256 `13260196e5e3c24dd83f8d8aae312c9b20b54263963494850c4f4804b009af2c`)
  - `elysian-desktop-showcase.webm` (`1,886,400 B`, VP9 `1280x800` + Opus `48000 Hz` 2ch, `start_time=0.0`, SHA-256 `c249650a8e4e42c3f9da596eba60a4e6b314ae0f73de4e2bde44796738294a7c`)

**Four verified live scenes** (`399` PPM frames, `144` unique, `152` transitions; boot `0-45s` silence at `-91.0 dB`, media `48.6-71s` real guest audio at MP4 `-20.6 dB` mean / `-9.2 dB` max and WebM `-20.6 dB` mean / `-9.1 dB` max):

1. **Scene 1 (Boot to desktop):** `PhiLia093` UEFI Secure Boot -> OpenZFS `rpool` -> SDDM -> KDE Plasma 6 Wayland.
2. **Scene 2 (Video playback):** `mpv 0.42.0` playing a real test video clip inside the guest desktop.
3. **Scene 3 (Audio playback):** KDE Elisa `26.12.0` music playback with non-silent `ich9-intel-hda` WAV capture (`peak=11316`, `-20.52 dBFS`) muxed into the output recording.
4. **Scene 4 (Live IDE dev loop):** `zed-editor 1.27.0` (`pid 1916`, Restricted Mode behind Konsole) with live Konsole edit and `cargo test --offline` pass.

*Note:* `mpv` and `zed-editor` were mounted read-only via guest `overlayfs` onto a cached `rpool` closure during capture; the authentic recording preserves all runtime details as documented in the manifest.
<!-- /SHOWCASE_VIDEO_SLOT:68L -->

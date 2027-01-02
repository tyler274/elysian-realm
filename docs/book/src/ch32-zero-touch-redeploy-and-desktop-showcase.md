# Chapter 32. Zero-Touch Multi-Host Redeploy and Desktop Showcase

> **Status:** `[Shipped]` (default `PhiLia093` module, 16-stage playbook, and KVM showcase manifest); physical host stages remain `[hardware-blocked: DAB-638]`.

This chapter ties together the 16-stage zero-touch redeploy playbook
(`DAB-1264`, `DAB-1033`), default `PhiLia093` Boot-on-ZFS integration
(`DAB-1337`), and the reproducible QEMU/KVM boot-to-desktop showcase video
capture (`DAB-1214`, `DAB-586`).

## 32.1. Default Bootloader and Pre-Rebuild Safety

Following `elysian-realm#244` (`DAB-1337`), `PhiLia093` is the default
bootloader in `elysian-realm`:

- `elysian.boot.usePhiLia093` defaults to `true` in `nix/modules/philia093.nix`
  and force-disables `boot.lanzaboote.enable` and
  `boot.loader.systemd-boot.enable` when active.
- Opting back into Lanzaboote requires setting
  `elysian.boot.usePhiLia093 = false;`.
- Pass-through attributes (`enable`, `pkiBundle`, `configurationLimit`,
  `menuStyle`, `blsStrictMode`, `drivers`, `extraProfiles`, `settings`) use
  `lib.mkDefault` so `nix/modules/philia093.nix` composes cleanly with
  `nix/modules/elysia-dualboot.nix`.
- Live host Stage 1 preflight guards (`usePhiLia093Default = false` in
  `stage1-preflight.nix` / `stage1-oracle.nix`) remain separate and untouched
  for bare-metal rollout safety.

Every host generation switch sits behind a recursive ZFS pre-rebuild snapshot
(`nix/modules/zfs-rebuild-snapshots.nix`, `minKeep = 5`, `retentionDays = 14`),
and physical `Elysia` trials use one-shot `--bootnext` with automatic rollback.

## 32.2. Sixteen-Stage Redeploy Playbook (`DAB-1264`)

`docs/architecture/selfhost-and-redeploy-playbook.md` (merged in
`elysian-realm#232`) defines 16 fail-closed stages from preflight (`01`)
through companion workloads (`14`-`16`), validated offline with:

```sh
cargo run --offline -p xtask -- verify-redeploy-playbook
cargo test --offline -p xtask batch4
```

Stages `08-cyrene-desktop`, `09-laptop-profile`, and `10-arm64-profile` are
honestly marked `HW-BLOCKED` (`[hardware-blocked: DAB-638]`) pending direct
bare-metal capture. Stages `01`-`07`, `12`-`14` are `READY`, with `ElyLD`
(`v1.1.2`) and `ElyMalloc` (`v3.8.2`) pinned to verified crates.io OIDC
releases and `PhiLia093` pinned to `da8c81b8`.

## 32.3. Unmocked QEMU/KVM Boot-to-Desktop Showcase (`DAB-1214`)

The reproducible capture harness lives in `scripts/desktop-showcase-video/`
and outputs its verified manifest to
`assets/demos/elysian-desktop-showcase-manifest.json` (`schema:
elysian-desktop-showcase/v1`):

| Scene | Time Range (s) | Capture |
| --- | --- | --- |
| `boot_to_desktop` | `0.0 - 47.8759` | `PhiLia093` UEFI Secure Boot -> OpenZFS -> SDDM -> KDE Plasma 6 Wayland |
| `video_playback` | `48.6617 - 57.9584` | `mpv 0.42.0` (Wayland/OpenGL/PipeWire) |
| `music_playback` | `57.9584 - 69.1294` | KDE Elisa `26.12.0` (PipeWire) |
| `ide_rust_dev_loop` | `69.1294 - 100.1117` | `zed-editor 1.27.0` + Konsole + `cargo test --offline` |

Measured stream verification properties recorded in the manifest:

- **Video:** `399` frames (`144` unique, `152` transitions, `has_motion: true`),
  `1280x800`, duration `99.917s`.
- **Audio:** `44100 Hz` stereo (`ich9-intel-hda` WAV capture), `21.664s`
  active capture, `peak_abs: 11316`, `rms: 3086.21` (`-20.52 dBFS`),
  `51/87` active windows, `non_silent: true`.
- **Recorded outputs (large binaries stored outside git):**
  - `elysian-desktop-showcase.mp4` (`1,628,859` B, H.264/AAC,
    SHA-256 `13260196e5e3c24dd83f8d8aae312c9b20b54263963494850c4f4804b009af2c`)
  - `elysian-desktop-showcase.webm` (`1,886,400` B, VP9/Opus,
    SHA-256 `c249650a8e4e42c3f9da596eba60a4e6b314ae0f73de4e2bde44796738294a7c`)
  - `elysian-desktop-showcase-poster.png` (`102,593` B,
    SHA-256 `c29ef8dbe9101492dd225e7c25f06ceb76cc74d7a6ccbc78216720d62ce1f4f9`)

Run the offline verification tests with:

```sh
python3 -W error -B -m unittest discover -s scripts/desktop-showcase-video -p 'test_*.py' -v
```

## 32.4. Five-Scene Boot-to-YouTube Showcase & Animated WebP Architecture (`DAB-3764`)

Wave 56 (`56E`, `DAB-3764`) upgrades the `scripts/desktop-showcase-video/`
capture pipeline from the historical four-scene `DAB-1214` demo (§32.3) to a
five-scene Boot-to-YouTube showcase paired with a structured readiness-gap JSON
report:

| # | Scene | Target Capture | Status |
| --- | --- | --- | --- |
| 1 | `philia093_menu` | `PhiLia093` UEFI Secure Boot menu with boot artwork | Pending live capture |
| 2 | `zfs_elysia_boot` | OpenZFS `rpool` boot into `Elysia` | Pending live capture |
| 3 | `greeter_vulkan` | `elysian-greeter` Vulkan login and session handoff | Pending live capture |
| 4 | `kwin_pipewire_portals` | `elysian-kwin` Wayland compositor, PipeWire audio, and XDG portals | Pending live capture |
| 5 | `firefox_youtube_playback` | Firefox playing `https://www.youtube.com/watch?v=RUe2BDz6RO4` | Pending live capture |

### Media Encoding & GitHub Embedding Matrix

Large raw video binaries are never committed to git. The upgraded encoder
produces four complementary assets alongside the readiness-gap report:

| Asset | Codec / Format | Target Size & Role | Status |
| --- | --- | --- | --- |
| Animated WebP preview | `libwebp` (24-bit color) | `< 8 MiB` target for inline README preview without LFS bloat | Pending live capture |
| MP4 video | H.264 / AAC (`.mp4`) | External release asset or optional GitHub `user-attachments` `<video>` embed | Pending live capture |
| WebM video | VP9 / Opus (`.webm`) | External release / archival open-codec asset | Pending live capture |
| Static poster | PNG (`.png`) | Lightweight in-repo fallback thumbnail (`assets/demos/elysian-desktop-showcase-poster.png`) | Historical v1 on `main` |
| Readiness-gap report | JSON | Machine-readable list of desktop/greeter/KWin/portal gaps blocking live capture | Pending live capture |

When uploading an optional MP4 to GitHub `user-attachments`, keep the animated
WebP (`< 8 MiB`) and PNG poster as durable documentation targets so README
rendering does not depend on opaque attachment URLs alone.

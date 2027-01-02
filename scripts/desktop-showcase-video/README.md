# Desktop Showcase Video Capture (`DAB-1214`, `DAB-586`, `DAB-3764`)

Reproducible, 100% real (unmocked) QEMU/KVM capture and verification harness for
the Elysian Realm boot-to-desktop showcase video. Supports both the recorded
4-scene desktop flow (`legacy-4scene`) and the upgraded 5-scene Boot-to-YouTube
showcase (`youtube-5scene`, `DAB-3764`):

1. **`philia_boot_menu`**: `PhiLia093` UEFI Secure Boot menu with artwork (`swtpm`
   + ephemeral test keys).
2. **`zfs_elysia_boot`**: OpenZFS `rpool` -> Elysia kernel boot & services.
3. **`elysian_greeter_vulkan`**: `elysian-greeter` Vulkan login & auth (falls back
   honestly to SDDM when flagged in readiness report).
4. **`kwin_pipewire_portals`**: `elysian-kwin` Wayland + PipeWire + XDG Desktop
   Portals (`--self-check` / live sockets).
5. **`firefox_youtube_playback`**: Firefox playing
   `https://www.youtube.com/watch?v=RUe2BDz6RO4` over Wayland + PipeWire with
   real guest audio captured via QEMU `-audiodev wav` + `ich9-intel-hda`.

Outputs produced by `encode_and_verify.py`:

- `<prefix>.webp`: 24-bit animated WebP (`libwebp`), progressively stepped down
  across `WEBP_PRESETS` until strictly **`< 8 MiB`** (`MAX_WEBP_BYTES`).
- `<prefix>.mp4`: H.264 + AAC (`+faststart`).
- `<prefix>.webm`: VP9 + Opus.
- `<prefix>-poster.png`: PNG poster frame.
- `readiness_gaps.json` (via `--readiness-out`): structured honest gap report
  (`elysian-showcase-readiness/v1`, statuses `Ready` / `Missing` / `PendingLive`).

## Safety

- Boots over an ephemeral CoW `qcow2` overlay backed by a cached `rpool` raw
  disk image; never mutates the cached base image or touches host block devices,
  `/boot`, `/var/lib/sbctl`, or `/etc/nixos`.
- Mounts delta packages (`mpv 0.42.0`, `zed-editor 1.27.0`) and royalty-free
  media read-only over `/nix/store` via `overlayfs` inside the guest so the
  cached `rpool` closure stays untouched.
- Uses only ephemeral test Secure Boot keys and royalty-free synthesized media.
- Does not commit large raw videos to git; stores only the PNG poster, JSON
  manifest, and reproducible scripts/tests.

## Scripts

- `prepare_media.py`: synthesizes `showcase_video.mp4`, `showcase_music.wav`,
  and the `hello-elysia` sample Rust crate into a read-only squashfs bundle.
- `capture.py`: boots QEMU/KVM, captures continuous QMP `screendump` frames +
  guest WAV audio, and drives all four scenes live.
- `encode_and_verify.py`: verifies frame motion and WAV non-silence, scales
  early console frames cleanly to `1280x800`, aligns the captured guest WAV
  (emitted only while audio streams are active) to the start of
  `video_playback` with silent `apad` outside playback, encodes H.264 MP4 +
  VP9 WebM + PNG poster via `ffmpeg`, validates streams with `ffprobe`, and
  emits `assets/demos/elysian-desktop-showcase-manifest.json`.
- `test_showcase_video.py`: pure-stdlib unit tests for waveform analysis,
  motion detection, concat timeline generation, safety checks, and manifest
  validation.

## Recorded Assets & Offline Verification

The committed manifest (`assets/demos/elysian-desktop-showcase-manifest.json`,
schema `elysian-desktop-showcase/v1`) documents the verified QEMU/KVM capture
(`1280x800`, `99.917s`, `399` frames / `144` unique / `152` transitions,
`audio_offset_s: 48.662`, `44.1 kHz` stereo guest audio at `-20.52 dBFS` RMS):

| Scene | Start (s) | End (s) | Notes |
| --- | ---: | ---: | --- |
| `boot_to_desktop` | `0.0` | `47.8759` | `PhiLia093` UEFI Secure Boot -> OpenZFS -> SDDM -> KDE Plasma 6 Wayland |
| `video_playback` | `48.6617` | `57.9584` | `mpv 0.42.0` (Wayland/OpenGL/PipeWire) |
| `music_playback` | `57.9584` | `69.1294` | KDE Elisa `26.12.0` (PipeWire) |
| `ide_rust_dev_loop` | `69.1294` | `100.1117` | `zed-editor 1.27.0` + Konsole + `cargo test --offline` |

Asset digests recorded in the manifest (large encoded videos stay outside git):

| Asset | Codec / Format | Bytes | SHA-256 |
| --- | --- | ---: | --- |
| `elysian-desktop-showcase.mp4` | H.264 + AAC (`44.1 kHz`, 2ch) | `1,628,859` | `13260196e5e3c24dd83f8d8aae312c9b20b54263963494850c4f4804b009af2c` |
| `elysian-desktop-showcase.webm` | VP9 + Opus (`48 kHz`, 2ch) | `1,886,400` | `c249650a8e4e42c3f9da596eba60a4e6b314ae0f73de4e2bde44796738294a7c` |
| `elysian-desktop-showcase-poster.png` | PNG (committed in `assets/demos/`) | `102,593` | `c29ef8dbe9101492dd225e7c25f06ceb76cc74d7a6ccbc78216720d62ce1f4f9` |

Run offline verification without QEMU/KVM or `ffmpeg`:

```sh
python3 -W error -B -m unittest discover -s scripts/desktop-showcase-video -p 'test_*.py' -v
sha256sum assets/demos/elysian-desktop-showcase-poster.png
```

See Chapter 32 (`docs/book/src/ch32-zero-touch-redeploy-and-desktop-showcase.md`)
for full context alongside the 16-stage redeploy playbook.

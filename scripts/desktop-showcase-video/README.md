# Desktop Showcase Video Capture (`DAB-1214`, `DAB-586`)

Reproducible, 100% real (unmocked) QEMU/KVM capture and verification harness for
the Elysian Realm boot-to-desktop showcase video across four live scenes:

1. **Boot to Desktop**: `PhiLia093` UEFI Secure Boot (`swtpm` + ephemeral test
   keys) -> OpenZFS `rpool` -> SDDM interactive login -> KDE Plasma 6 Wayland.
2. **Video Playback**: royalty-free test video played in `mpv` over Wayland and
   PipeWire.
3. **Music Playback**: royalty-free melodic track played in KDE Elisa with real
   guest audio captured via QEMU `-audiodev wav` + `ich9-intel-hda`.
4. **IDE Live Rust Dev Loop**: `zed-editor 1.27.0` (with fallback to KDE Kate if
   software rendering rejects `zeditor`) plus Konsole running a real edit ->
   `cargo test --offline` pass.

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

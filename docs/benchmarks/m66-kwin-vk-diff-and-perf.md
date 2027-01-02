# Milestone M66 Compositor Differential & Vulkan Performance Specification

- **Tickets**: `DAB-3676` (`M68.2`), `DAB-3668` (`elysian-vk-compositor`), `DAB-3669` (`elysian-kwin`)
- **Runner**: `scripts/run-compositor-diff-perf.py` (offline tests: `scripts/test_run_compositor_diff_perf.py`)
- **Target compositor**: `elysian-kwin` backed by `elysian-vk-compositor` and `elysian-wayland-core`
- **Reference compositors**: `kwin_wayland` or headless `weston`
- **Allocator invariant**: mandatory `ElyMalloc` (`allocator_provider == "elymalloc"`)

## 1. Provenance Separation: Verified Constants vs Pending Live

No fabricated latency, SSIM, RSS, or scanout-bypass measurements appear in this
document. Every runtime comparison row is **`PendingLive`** until executed in
L1+ against live headless/DRM-backed compositor instances.

Verified constants on `origin/main` (`cd207e7131a3c8418c4f338c522b359334dbaf8f`):

| Crate | Source Path | Constant | Value |
| --- | --- | --- | --- |
| `elysian-vk-compositor` | `crates/desktop/elysian-vk-compositor/src/lib.rs:16` | `MAX_DAMAGE_RECTS` | `64` |
| `elysian-vk-compositor` | `crates/desktop/elysian-vk-compositor/src/lib.rs:18` | `MAX_SWAPCHAIN_IMAGES` | `8` |
| `elysian-vk-compositor` | `crates/desktop/elysian-vk-compositor/src/lib.rs:20` | `FRAME_BUDGET_US` | `500` |
| `elysian-vk-compositor` | `crates/desktop/elysian-vk-compositor/src/budget.rs:7` | `MAX_FRAME_HISTORY` | `64` |
| `elysian-wayland-core` | `crates/desktop/elysian-wayland-core/src/lib.rs:18` | `WL_HEADER_BYTES` | `8` |
| `elysian-wayland-core` | `crates/desktop/elysian-wayland-core/src/lib.rs:20` | `MAX_WL_MSG_BYTES` | `65536` |
| `elysian-wayland-core` | `crates/desktop/elysian-wayland-core/src/lib.rs:22` | `MAX_WL_FDS_PER_MSG` | `16` |
| `elysian-wayland-core` | `crates/desktop/elysian-wayland-core/src/lib.rs:24` | `MAX_WL_OBJECTS` | `1024` |

Vulkan extension capability constants verified in
`crates/desktop/elysian-vk-compositor/src/extensions.rs:4-14`:
`VK_KHR_dynamic_rendering`, `VK_EXT_descriptor_buffer`,
`VK_KHR_timeline_semaphore`, `VK_EXT_external_memory_dma_buf`,
`VK_EXT_image_drm_format_modifier`, and `VK_KHR_present_wait`.

Note: `elysian-kwin` (PR `#516`, `DAB-3669`) and `elysian-drm-kms` (PR `#517`,
`DAB-3667`) complete the runtime stack once merged to `main`.

## 2. Differential Scenario Matrix (`PendingLive`)

Default pixel-diff acceptance thresholds enforced by
`scripts/run-compositor-diff-perf.py`:

- Minimum block luminance SSIM: `>= 0.995`
- Maximum differing pixel percentage (per-channel tolerance `2/255`): `<= 0.5%`
- Exact sorted integer geometry rectangle equality where `checks_rects == true`

| Scenario ID | Protocol Area | Rect Check | Pixel/SSIM Check | Status |
| --- | --- | --- | --- | --- |
| `wl_surface_commit` | `wl_compositor` | Yes | Yes | `PendingLive` |
| `xdg_toplevel_resize` | `xdg_shell` | Yes | Yes | `PendingLive` |
| `xdg_toplevel_maximize` | `xdg_shell` | Yes | Yes | `PendingLive` |
| `xdg_toplevel_fullscreen` | `xdg_shell` | Yes | Yes | `PendingLive` |
| `wp_fractional_scale_v1` | `wp_fractional_scale_v1` | Yes | Yes | `PendingLive` |
| `zwp_linux_dmabuf_v1` | `zwp_linux_dmabuf_v1` | No | Yes | `PendingLive` |
| `wp_presentation` | `wp_presentation` | No | No | `PendingLive` |
| `wp_tearing_control_v1` | `wp_tearing_control_v1` | No | No | `PendingLive` |
| `ext_session_lock_v1` | `ext_session_lock_v1` | Yes | Yes | `PendingLive` |
| `occlusion_damage_rects` | `damage_and_occlusion` | Yes | Yes | `PendingLive` |
| `quick_tile_layout` | `window_management` | Yes | No | `PendingLive` |

## 3. Vulkan Performance Target Gates (`PendingLive`)

| Metric ID | Unit | Target | Gating | Status |
| --- | --- | --- | --- | --- |
| `cpu_submit_p50_us` | `us` | `<= 300.0` | No | `PendingLive` |
| `cpu_submit_p95_us` | `us` | `< 500.0` (`FRAME_BUDGET_US`) | **Yes** | `PendingLive` |
| `cpu_submit_p99_us` | `us` | `<= 750.0` | No | `PendingLive` |
| `input_to_photon_p95_ms` | `ms` | `<= 16.6` (60 Hz envelope) | No | `PendingLive` |
| `vrr_cadence_jitter_p95_us` | `us` | `<= 500.0` | No | `PendingLive` |
| `damage_reduction_ratio` | `ratio` | `>= 0.5` | No | `PendingLive` |
| `direct_scanout_bypass_rate` | `ratio` | `>= 0.9` | No | `PendingLive` |
| `elymalloc_rss_mib` | `MiB` | info (recorded under `ElyMalloc`) | No | `PendingLive` |

## 4. Runner Invocation & Security Invariants

```sh
# Emit full scenario/metric plan without launching a compositor
python3 -W error -B scripts/run-compositor-diff-perf.py --dry-run --format markdown

# Validate an offline fixture (inline base64 RGB24 or P6 PPM pairs)
python3 -W error -B scripts/run-compositor-diff-perf.py \
  --offline-fixture path/to/fixture.json \
  --reference kwin_wayland \
  --output path/to/report.json

# Live L1+ probe (fails closed with exit 2 if compositor binaries are absent)
python3 -W error -B scripts/run-compositor-diff-perf.py \
  --elysian-bin elysian-kwin \
  --reference weston \
  --format json
```

Security and integrity invariants:

- Pure Python 3 stdlib; zero external packages and zero `shell=True`.
- Atomic `--output` writes via `NamedTemporaryFile` + `fsync` + `os.replace`.
- Symlink components and non-regular files rejected on both input fixtures/PPMs and `--output`.
- Provenance tag (`dry_run`, `offline_fixture`, or `live_probe`) always emitted so offline results cannot masquerade as live hardware runs.
- Non-`elymalloc` `allocator_provider` fails the fixture gate (`elymalloc_provenance_ok: false`).

## 5. Gaps Before Promoting `PendingLive` to `Pass`/`Fail`

- Merge `elysian-kwin` (`#516`) and `elysian-drm-kms` (`#517`) to `main` and build L1+ headless/DRM images with `ElyMalloc` active.
- Wire automated frame capture (`P6` PPM export) and Wayland event logging from both `elysian-kwin` and reference compositor (`kwin_wayland` / `weston`).
- Execute live capture matrix under `DAB-3680` (`M68.6`) and on bare-metal AMD/Intel/NVIDIA GPUs (`DAB-638`), replacing `PendingLive` rows with captured JSON reports.

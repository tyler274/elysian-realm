# elysian-kwin

Clean-room KWin-parity Wayland workspace manager, window rules, tiling,
XWayland bridge, and CLI control plane (`DAB-3669`, Milestone M66.4).

Clean-room, pure-Rust, `#![forbid(unsafe_code)]`, `#![warn(missing_docs)]`,
zero external runtime or C dependencies (`std` only).

## Modules

- `geometry`: output geometry, all Quick Tile zones, clamping, and magnetic
  edge snapping.
- `rules`: declarative INI-style and `elysian-kwin-window-rules/v1` JSON
  window-rules matcher (exact, contains, prefix, bounded glob), symlink-safe
  `load_rules_file`, and directory-confined `load_rules_file_confined`.
- `workspace`: `Workspace` state machine with KWin stacking layers, 4 focus
  policies, virtual desktops, activities, MRU focus history, Quick Tile, snap,
  rule reloading, and direct-scanout eligibility evaluation.
- `effects`: bounded compositor effects scheduler (`Overview`, `PresentWindows`,
  `AltTab`, `DesktopSwitch`, `WindowOpen`, `WindowClose`) with integer smoothstep
  easing (`0..=1000` permille).
- `xwayland`: rootless XWayland lifecycle and X11-to-Wayland surface bridge
  state machine with bounded crash backoff.
- `ipc`: hardened Unix domain socket control protocol (`sun_path <= 107`,
  symlink-free ancestors, leaf parent `mode & 0o007 == 0` or created `0700`,
  private `0700` staging bind with `0600` perms before atomic rename, bounded
  line reads, `2s` timeouts, drop cleanup). `ReloadRules(Some(path))` is
  rejected unless `--rules-dir` is configured and confines the target inside it.

## Binaries

- `elysian-kwin`: `--wayland-socket`, `--control-socket`, `--rules` (INI or
  JSON; falls back to `ELYSIAN_KWIN_WINDOW_RULES`), `--rules-dir`,
  `--outputs <WxH>`, `--headless`, `--check-config`, `--max-frames`, `-h`/`--help`.
- `elysian-kwin-cli`: `--socket <path>` with subcommands `list-windows`,
  `focus <id>`, `tile <id> <zone>`, `switch-desktop <id>`,
  `reload-rules [path]`, `stats`, `direct-scanout-status`, and `quit`.

## Verification

- Lean 4 proof manifest: `proofs/manifest.toml` (`ElysianKwin.lean`).
- Assumption-free Kani harnesses: `src/kani_proofs.rs`.
- Headless and IPC integration tests: `tests/kwin_integration.rs`.

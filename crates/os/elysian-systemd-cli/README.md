# elysian-systemd-cli

Clean-room (`MIT OR Apache-2.0`), `#![forbid(unsafe_code)]`, zero-external-dependency
CLI suite, D-Bus object-tree dispatcher, and Varlink service endpoint layer for
Elysia (`DAB-2005`, Milestone `M47.5`).

## Contents

- **CLI tools** (`cli`): argv, exit-code, and RFC-8259 JSON parity for
  `systemctl`, `journalctl`, `systemd-run`, `udevadm`, `loginctl`,
  `hostnamectl`, `timedatectl`, `resolvectl`, `systemd-tmpfiles`,
  `systemd-sysusers`, and `systemd-analyze`.
- **D-Bus object trees** (`dbus`): validated dispatch for
  `org.freedesktop.systemd1`, `org.freedesktop.login1`,
  `org.freedesktop.hostname1`, `org.freedesktop.timedate1`, and
  `org.freedesktop.resolve1`.
- **Varlink endpoints** (`varlink`): bounded JSON-framed dispatch for
  `io.systemd.Login`, `io.systemd.Hostname`, `io.systemd.Resolve`, and
  `io.systemd.UserDatabase`.
- **Latch** (`latch`): single-word lock-free `AtomicCliState` with absorbing
  fault bit and saturating monotonic epoch.

Zero LGPL-2.1 C `systemd` source code is used. Live guest cutover and IPC
transport wiring belong to `M47.6` (`DAB-2006`).

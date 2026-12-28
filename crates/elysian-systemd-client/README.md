# elysian-systemd-client

Clean-room, `#![forbid(unsafe_code)]`, `#![warn(missing_docs)]` pure-Rust
client APIs for systemd service and IPC protocols (`DAB-2004`, Milestone M47.4),
with zero LGPL-2.1 C systemd code and zero external runtime dependencies.

## Modules

- `notify`: `sd_notify`, `sd_pid_notify`, and `sd_notify_barrier` state
  validation and formatting (`MAX_NOTIFY_BYTES = 4096`).
- `listen`: `sd_listen_fds`, `sd_listen_fds_with_names`, `sd_is_fifo`, and
  `sd_is_socket` socket-activation helpers (`SD_LISTEN_FDS_START = 3`,
  `MAX_LISTEN_FDS = 64`).
- `journal`: bounded structured ring-buffer client for `sd_journal_*`
  (`MAX_JOURNAL_ENTRIES = 256`, `MAX_JOURNAL_FIELDS = 64`).
- `bus`: D-Bus name/path/interface/member validators and refcounted `SdBus`
  message client (`MAX_BUS_NAME_LEN = 255`, `MAX_BUS_MSG_BYTES = 65536`).
- `login`: `sd_login_*` session/seat/unit/slice snapshot queries
  (`MAX_SESSIONS = 128`, `MAX_SEATS = 16`).
- `event`: `sd_event_*` refcounted event loop model with monotonic/realtime
  clocks and bounded sources (`MAX_EVENT_SOURCES = 256`).
- `latch`: lock-free absorbing `AtomicClientState` verified under Loom DPOR.

## License

Dual-licensed under `MIT OR Apache-2.0`.

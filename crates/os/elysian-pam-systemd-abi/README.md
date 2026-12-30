# elysian-pam-systemd-abi

Dedicated clean-room `pam_systemd.so` `cdylib` facade (`DAB-3409`, Milestone `M49.2`) reusing `elysian-systemd-nss-pam`'s `#![forbid(unsafe_code)]` core runtime.

## Role

- Sets ELF `SONAME: pam_systemd.so` and links `pam_systemd.map` (`local: *;`) so only `pam_sm_*` symbols are exported.
- Keeps `#![deny(unsafe_code)]` with zero `unsafe` blocks or `unsafe` functions (allowing only `#[unsafe(no_mangle)]` on the 4 exported C symbols) while reusing `elysian-systemd-nss-pam`'s `#![forbid(unsafe_code)]` core runtime.
- License: `MIT OR Apache-2.0`, zero LGPL-2.1 C `systemd` source code.

## Limitations

- Live `libpam.so` callback integration (`pam_get_item`/`pam_putenv`) and OpenSSH `UsePAM = true` boot parity are verified once `DAB-3380` (`M45.19`) boots Stage 2.

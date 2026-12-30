# elysian-libnss-systemd-abi

Dedicated clean-room `libnss_systemd.so.2` `cdylib` facade (`DAB-3409`, Milestone `M49.2`) reusing `elysian-systemd-nss-pam`'s `#![forbid(unsafe_code)]` core runtime.

## Role

- Sets ELF `SONAME: libnss_systemd.so.2` and links `libnss_systemd.map` (`local: *;`) so only `_nss_systemd_*` symbols are exported.
- Re-exports `_nss_systemd_{getpwnam_r,getpwuid_r,getgrnam_r,getgrgid_r,initgroups_dyn}` from `elysian-systemd-nss-pam` without duplicating `unsafe` FFI code.
- Adds `_nss_systemd_{setpwent,endpwent,getpwent_r,setgrent,endgrent,getgrent_r,block,is_blocked}` enumeration cursor and recursion guard entry points.
- License: `MIT OR Apache-2.0`, zero LGPL-2.1 C `systemd` source code.

## Limitations

- `getpwent_r` / `getgrent_r` currently return `NSS_STATUS_NOTFOUND` until dynamic enumeration is wired to `elysian-sysusers` live state.
- Live glibc NSS `dlopen` integration is verified once `DAB-3380` (`M45.19`) boots Stage 2.

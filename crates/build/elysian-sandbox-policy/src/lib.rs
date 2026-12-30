//! Pure-safe `#![no_std]` application sandboxing policy evaluator covering
//! Flatpak, Snap, AppImage, Firejail, and Bubblewrap (`bwrap`).
//!
//! Enforces fail-closed invariants so untrusted profiles cannot gain host `/`
//! read-write access, `~/.ssh`, `/etc/shadow`, or classic unconfined Snap
//! execution without an explicit caller allowlist.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod broker;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

/// Application sandboxing runtime or packaging format.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SandboxKind {
    /// Flatpak container with XDG Desktop Portals.
    Flatpak,
    /// Snap package under strict AppArmor, cgroupv2, and seccomp confinement.
    Snap,
    /// AppImage executed through an unprivileged `bwrap` or `firejail` launcher.
    AppImage,
    /// Firejail wrapper profile.
    Firejail,
    /// Direct unprivileged Bubblewrap (`bwrap`) sandbox.
    Bubblewrap,
}

/// Confinement level requested by a package or profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfinementMode {
    /// Strict confinement with isolated filesystem, namespaces, and filters.
    Strict,
    /// Classic (unconfined host-access) mode, used by legacy Snaps.
    Classic,
}

/// Filesystem access level requested for a path or root class.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FsAccess {
    /// No access mapped inside the sandbox.
    None,
    /// Read-only access.
    ReadOnly,
    /// Read-write access.
    ReadWrite,
}

impl FsAccess {
    /// Returns `true` when any access (`ReadOnly` or `ReadWrite`) is granted.
    #[inline]
    pub const fn is_granted(self) -> bool {
        !matches!(self, Self::None)
    }

    /// Returns `true` when read-write access is granted.
    #[inline]
    pub const fn is_rw(self) -> bool {
        matches!(self, Self::ReadWrite)
    }
}

/// Classification of a normalized path against protected host locations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathClass {
    /// Host root (`/` or Flatpak `host` pseudo-path).
    HostRoot,
    /// User home directory (`~`, `$HOME`, `/home/<user>`, or Flatpak `home`).
    HomeRoot,
    /// SSH configuration and private keys (`~/.ssh`, `/home/<user>/.ssh`, `/root/.ssh`).
    SshDir,
    /// Password shadow database (`/etc/shadow` or `/etc/shadow-`).
    EtcShadow,
    /// Secure Boot signing key bundle (`/var/lib/sbctl`).
    SbctlKeys,
    /// Unrelated path (e.g., XDG cache/downloads or isolated app home).
    Other,
}

/// Explicit caller allowlist overriding individual fail-closed denials.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Allowlist {
    /// Explicitly permit host `/` read-write access.
    pub allow_host_root_rw: bool,
    /// Explicitly permit access to the user's home directory.
    pub allow_home_access: bool,
    /// Explicitly permit access to `~/.ssh`.
    pub allow_ssh: bool,
    /// Explicitly permit access to `/etc/shadow`.
    pub allow_etc_shadow: bool,
    /// Explicitly permit access to `/var/lib/sbctl`.
    pub allow_sbctl: bool,
    /// Explicitly permit `ConfinementMode::Classic` on Snap packages.
    pub allow_classic_snap: bool,
    /// Explicitly permit raw X11 socket exposure.
    pub allow_x11: bool,
}

impl Allowlist {
    /// Strict default allowlist granting zero sensitive overrides.
    pub const STRICT: Self = Self {
        allow_host_root_rw: false,
        allow_home_access: false,
        allow_ssh: false,
        allow_etc_shadow: false,
        allow_sbctl: false,
        allow_classic_snap: false,
        allow_x11: false,
    };
}

/// Policy descriptor extracted from a Flatpak, Snap, AppImage, Firejail, or `bwrap` profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SandboxProfile {
    /// Sandbox runtime kind.
    pub kind: SandboxKind,
    /// Strict vs classic confinement mode.
    pub confinement: ConfinementMode,
    /// Access level to host `/`.
    pub host_root_access: FsAccess,
    /// Access level to user `$HOME`.
    pub home_access: FsAccess,
    /// Access level to `~/.ssh`.
    pub ssh_access: FsAccess,
    /// Access level to `/etc/shadow`.
    pub etc_shadow_access: FsAccess,
    /// Access level to `/var/lib/sbctl`.
    pub sbctl_access: FsAccess,
    /// Whether raw X11 socket is exposed.
    pub x11_socket: bool,
    /// Whether Wayland socket is exposed.
    pub wayland_socket: bool,
    /// Whether PipeWire socket is exposed.
    pub pipewire_socket: bool,
    /// Whether unprivileged namespaces (`--unshare-all` / equivalent) are enabled.
    pub unshare_namespaces: bool,
    /// Whether seccomp filtering is enabled.
    pub seccomp_enabled: bool,
    /// Whether AppArmor confinement is enabled.
    pub apparmor_enabled: bool,
    /// Whether `--die-with-parent` is enabled (required for `bwrap`/AppImage).
    pub die_with_parent: bool,
    /// Whether `--new-session` is enabled (mitigates `TIOCSTI` escape).
    pub new_session: bool,
    /// Whether `noroot` is enabled (required for Firejail).
    pub noroot: bool,
    /// Whether a per-application isolated home is configured.
    pub isolated_home: bool,
}

impl SandboxProfile {
    /// Hardened default profile for Flatpak (`--nofilesystem=host`, `--nofilesystem=home`, `--nosocket=x11`).
    pub const fn hardened_flatpak() -> Self {
        Self {
            kind: SandboxKind::Flatpak,
            confinement: ConfinementMode::Strict,
            host_root_access: FsAccess::None,
            home_access: FsAccess::None,
            ssh_access: FsAccess::None,
            etc_shadow_access: FsAccess::None,
            sbctl_access: FsAccess::None,
            x11_socket: false,
            wayland_socket: true,
            pipewire_socket: true,
            unshare_namespaces: true,
            seccomp_enabled: true,
            apparmor_enabled: true,
            die_with_parent: true,
            new_session: true,
            noroot: true,
            isolated_home: true,
        }
    }

    /// Hardened default profile for Snap packages (strict confinement only).
    pub const fn hardened_snap() -> Self {
        Self {
            kind: SandboxKind::Snap,
            confinement: ConfinementMode::Strict,
            ..Self::hardened_flatpak()
        }
    }

    /// Hardened default profile for AppImages confined inside unprivileged `bwrap`.
    pub const fn hardened_appimage() -> Self {
        Self {
            kind: SandboxKind::AppImage,
            confinement: ConfinementMode::Strict,
            ..Self::hardened_flatpak()
        }
    }

    /// Hardened default profile for Firejail wrappers.
    pub const fn hardened_firejail() -> Self {
        Self {
            kind: SandboxKind::Firejail,
            confinement: ConfinementMode::Strict,
            ..Self::hardened_flatpak()
        }
    }

    /// Hardened default profile for unprivileged Bubblewrap (`bwrap`) sandboxes.
    pub const fn hardened_bwrap() -> Self {
        Self {
            kind: SandboxKind::Bubblewrap,
            confinement: ConfinementMode::Strict,
            ..Self::hardened_flatpak()
        }
    }
}

/// Bitmask of policy violations returned when [`evaluate_profile`] denies a profile.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PolicyViolations(u16);

impl PolicyViolations {
    /// Host `/` read-write access requested without allowlist.
    pub const HOST_ROOT_RW: u16 = 1 << 0;
    /// Host `$HOME` access requested without allowlist.
    pub const HOME_ACCESS: u16 = 1 << 1;
    /// `~/.ssh` access requested without allowlist.
    pub const SSH_ACCESS: u16 = 1 << 2;
    /// `/etc/shadow` access requested without allowlist.
    pub const ETC_SHADOW: u16 = 1 << 3;
    /// `/var/lib/sbctl` access requested without allowlist.
    pub const SBCTL_KEYS: u16 = 1 << 4;
    /// Classic unconfined Snap execution requested without allowlist.
    pub const CLASSIC_SNAP: u16 = 1 << 5;
    /// Raw X11 socket exposed without allowlist.
    pub const X11_SOCKET: u16 = 1 << 6;
    /// Namespace isolation disabled.
    pub const NO_NAMESPACES: u16 = 1 << 7;
    /// Seccomp filtering disabled.
    pub const NO_SECCOMP: u16 = 1 << 8;
    /// AppArmor confinement disabled for Snap.
    pub const NO_APPARMOR: u16 = 1 << 9;
    /// `bwrap`/AppImage missing `--die-with-parent` or `--new-session`.
    pub const MISSING_BWRAP_GUARD: u16 = 1 << 10;
    /// Firejail profile missing `noroot`.
    pub const MISSING_NOROOT: u16 = 1 << 11;
    /// Invalid or empty path encountered.
    pub const INVALID_PATH: u16 = 1 << 12;

    /// Empty violation set.
    pub const NONE: Self = Self(0);

    /// Returns the raw violation bitmask.
    #[inline]
    pub const fn bits(self) -> u16 {
        self.0
    }

    /// Returns `true` when zero violations are recorded.
    #[inline]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Returns `true` if `flag` is set.
    #[inline]
    pub const fn contains(self, flag: u16) -> bool {
        (self.0 & flag) != 0
    }

    #[inline]
    const fn with(self, flag: u16) -> Self {
        Self(self.0 | flag)
    }
}

/// Evaluation verdict for a [`SandboxProfile`] or filesystem grant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyVerdict {
    /// Profile satisfies all enforced security invariants.
    Allow,
    /// Profile violates one or more security invariants.
    Deny(PolicyViolations),
}

impl PolicyVerdict {
    /// Returns `true` iff the verdict is [`Self::Allow`].
    #[inline]
    pub const fn is_allow(self) -> bool {
        matches!(self, Self::Allow)
    }
}

/// Evaluates `profile` against `allowlist`, failing closed on every sensitive grant.
pub const fn evaluate_profile(profile: &SandboxProfile, allowlist: &Allowlist) -> PolicyVerdict {
    let mut v = PolicyViolations::NONE;

    if profile.host_root_access.is_rw() && !allowlist.allow_host_root_rw {
        v = v.with(PolicyViolations::HOST_ROOT_RW);
    }
    if profile.home_access.is_granted() && !allowlist.allow_home_access {
        v = v.with(PolicyViolations::HOME_ACCESS);
    }
    if profile.ssh_access.is_granted() && !allowlist.allow_ssh {
        v = v.with(PolicyViolations::SSH_ACCESS);
    }
    if profile.etc_shadow_access.is_granted() && !allowlist.allow_etc_shadow {
        v = v.with(PolicyViolations::ETC_SHADOW);
    }
    if profile.sbctl_access.is_granted() && !allowlist.allow_sbctl {
        v = v.with(PolicyViolations::SBCTL_KEYS);
    }
    if matches!(profile.kind, SandboxKind::Snap)
        && matches!(profile.confinement, ConfinementMode::Classic)
        && !allowlist.allow_classic_snap
    {
        v = v.with(PolicyViolations::CLASSIC_SNAP);
    }
    if profile.x11_socket && !allowlist.allow_x11 {
        v = v.with(PolicyViolations::X11_SOCKET);
    }
    if !profile.unshare_namespaces {
        v = v.with(PolicyViolations::NO_NAMESPACES);
    }
    if !profile.seccomp_enabled {
        v = v.with(PolicyViolations::NO_SECCOMP);
    }
    if matches!(profile.kind, SandboxKind::Snap) && !profile.apparmor_enabled {
        v = v.with(PolicyViolations::NO_APPARMOR);
    }
    if matches!(
        profile.kind,
        SandboxKind::AppImage | SandboxKind::Bubblewrap
    ) && (!profile.die_with_parent || !profile.new_session)
    {
        v = v.with(PolicyViolations::MISSING_BWRAP_GUARD);
    }
    if matches!(profile.kind, SandboxKind::Firejail) && !profile.noroot {
        v = v.with(PolicyViolations::MISSING_NOROOT);
    }

    if v.is_empty() {
        PolicyVerdict::Allow
    } else {
        PolicyVerdict::Deny(v)
    }
}

/// Checks whether two byte slices are equal in a `no_std` context.
#[inline]
fn eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// Maximum path components tracked during zero-alloc canonicalization.
const MAX_COMPONENTS: usize = 32;

/// Classifies a filesystem path or Flatpak pseudo-path (`host`, `home`) after
/// normalizing repeated `/`, `.`, and `..` segments in fixed stack memory.
///
/// Returns `None` for empty inputs or paths exceeding `MAX_COMPONENTS` segments.
pub fn classify_path(raw: &str) -> Option<PathClass> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    // Flatpak shorthand tokens.
    if trimmed == "host" || trimmed == "host-os" || trimmed == "host-etc" {
        return Some(PathClass::HostRoot);
    }
    if trimmed == "home" {
        return Some(PathClass::HomeRoot);
    }

    let bytes = trimmed.as_bytes();
    let is_abs = bytes[0] == b'/';
    let mut stack: [&[u8]; MAX_COMPONENTS] = [&[]; MAX_COMPONENTS];
    let mut depth: usize = 0;
    let mut start: usize = 0;
    let mut i: usize = 0;
    while i <= bytes.len() {
        if i == bytes.len() || bytes[i] == b'/' {
            let s = &bytes[start..i];
            start = i + 1;
            if !s.is_empty() && !eq_bytes(s, b".") {
                if eq_bytes(s, b"..") {
                    depth = depth.saturating_sub(1);
                } else {
                    if depth >= MAX_COMPONENTS {
                        return None;
                    }
                    stack[depth] = s;
                    depth += 1;
                }
            }
        }
        i += 1;
    }

    if is_abs && depth == 0 {
        return Some(PathClass::HostRoot);
    }
    if depth == 0 {
        return Some(PathClass::Other);
    }

    // /etc/shadow or /etc/shadow-
    if is_abs
        && depth >= 2
        && eq_bytes(stack[0], b"etc")
        && (eq_bytes(stack[1], b"shadow") || eq_bytes(stack[1], b"shadow-"))
    {
        return Some(PathClass::EtcShadow);
    }

    // /var/lib/sbctl...
    if is_abs
        && depth >= 3
        && eq_bytes(stack[0], b"var")
        && eq_bytes(stack[1], b"lib")
        && eq_bytes(stack[2], b"sbctl")
    {
        return Some(PathClass::SbctlKeys);
    }

    // ~/.ssh, $HOME/.ssh, /root/.ssh, /home/<user>/.ssh
    let starts_home_token =
        eq_bytes(stack[0], b"~") || eq_bytes(stack[0], b"$HOME") || eq_bytes(stack[0], b"${HOME}");
    if starts_home_token {
        if depth >= 2 && eq_bytes(stack[1], b".ssh") {
            return Some(PathClass::SshDir);
        }
        if depth == 1 {
            return Some(PathClass::HomeRoot);
        }
    }
    if is_abs && eq_bytes(stack[0], b"root") {
        if depth >= 2 && eq_bytes(stack[1], b".ssh") {
            return Some(PathClass::SshDir);
        }
        if depth == 1 {
            return Some(PathClass::HomeRoot);
        }
    }
    if is_abs && eq_bytes(stack[0], b"home") {
        if depth >= 3 && eq_bytes(stack[2], b".ssh") {
            return Some(PathClass::SshDir);
        }
        if depth == 2 {
            return Some(PathClass::HomeRoot);
        }
    }

    // A bare relative ".ssh" reference is still treated as SSH material.
    if !is_abs && eq_bytes(stack[0], b".ssh") {
        return Some(PathClass::SshDir);
    }

    Some(PathClass::Other)
}

/// Evaluates a single filesystem grant string (supporting optional `:ro` / `:rw` suffix).
pub fn evaluate_fs_grant(
    raw_grant: &str,
    default_access: FsAccess,
    allowlist: &Allowlist,
) -> PolicyVerdict {
    let trimmed = raw_grant.trim();
    if trimmed.is_empty() {
        return PolicyVerdict::Deny(PolicyViolations::NONE.with(PolicyViolations::INVALID_PATH));
    }

    let (path_part, access) = if let Some(p) = trimmed.strip_suffix(":ro") {
        (p, FsAccess::ReadOnly)
    } else if let Some(p) = trimmed.strip_suffix(":rw") {
        (p, FsAccess::ReadWrite)
    } else if let Some(p) = trimmed.strip_suffix(":create") {
        (p, FsAccess::ReadWrite)
    } else {
        (trimmed, default_access)
    };

    let Some(class) = classify_path(path_part) else {
        return PolicyVerdict::Deny(PolicyViolations::NONE.with(PolicyViolations::INVALID_PATH));
    };

    let mut v = PolicyViolations::NONE;
    match class {
        PathClass::HostRoot => {
            if access.is_rw() && !allowlist.allow_host_root_rw {
                v = v.with(PolicyViolations::HOST_ROOT_RW);
            }
        }
        PathClass::HomeRoot => {
            if access.is_granted() && !allowlist.allow_home_access {
                v = v.with(PolicyViolations::HOME_ACCESS);
            }
        }
        PathClass::SshDir => {
            if access.is_granted() && !allowlist.allow_ssh {
                v = v.with(PolicyViolations::SSH_ACCESS);
            }
        }
        PathClass::EtcShadow => {
            if access.is_granted() && !allowlist.allow_etc_shadow {
                v = v.with(PolicyViolations::ETC_SHADOW);
            }
        }
        PathClass::SbctlKeys => {
            if access.is_granted() && !allowlist.allow_sbctl {
                v = v.with(PolicyViolations::SBCTL_KEYS);
            }
        }
        PathClass::Other => {}
    }

    if v.is_empty() {
        PolicyVerdict::Allow
    } else {
        PolicyVerdict::Deny(v)
    }
}

/// Validates a Flatpak `[Context]` override entry (`filesystems=...` or `sockets=...`).
pub fn evaluate_flatpak_override_token(token: &str, allowlist: &Allowlist) -> PolicyVerdict {
    let t = token.trim();
    if t.is_empty() {
        return PolicyVerdict::Allow;
    }
    // Negated tokens (`!host`, `!home`, `!x11`) drop access and are always safe.
    if t.starts_with('!') {
        return PolicyVerdict::Allow;
    }
    if t == "x11" || t == "fallback-x11" {
        return if allowlist.allow_x11 {
            PolicyVerdict::Allow
        } else {
            PolicyVerdict::Deny(PolicyViolations::NONE.with(PolicyViolations::X11_SOCKET))
        };
    }
    if t == "wayland" || t == "pulseaudio" || t == "pcsc" || t == "cups" || t == "session-bus" {
        return PolicyVerdict::Allow;
    }
    evaluate_fs_grant(t, FsAccess::ReadWrite, allowlist)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hardened_defaults_all_allow_under_strict_allowlist() {
        for profile in [
            SandboxProfile::hardened_flatpak(),
            SandboxProfile::hardened_snap(),
            SandboxProfile::hardened_appimage(),
            SandboxProfile::hardened_firejail(),
            SandboxProfile::hardened_bwrap(),
        ] {
            assert_eq!(
                evaluate_profile(&profile, &Allowlist::STRICT),
                PolicyVerdict::Allow,
                "expected hardened default for {:?} to allow",
                profile.kind
            );
        }
    }

    #[test]
    fn sensitive_grants_denied_without_explicit_allowlist() {
        let mut p = SandboxProfile::hardened_flatpak();
        p.host_root_access = FsAccess::ReadWrite;
        p.ssh_access = FsAccess::ReadOnly;
        p.etc_shadow_access = FsAccess::ReadOnly;
        p.sbctl_access = FsAccess::ReadOnly;
        p.x11_socket = true;

        match evaluate_profile(&p, &Allowlist::STRICT) {
            PolicyVerdict::Deny(v) => {
                assert!(v.contains(PolicyViolations::HOST_ROOT_RW));
                assert!(v.contains(PolicyViolations::SSH_ACCESS));
                assert!(v.contains(PolicyViolations::ETC_SHADOW));
                assert!(v.contains(PolicyViolations::SBCTL_KEYS));
                assert!(v.contains(PolicyViolations::X11_SOCKET));
            }
            PolicyVerdict::Allow => panic!("expected deny"),
        }

        let mut snap = SandboxProfile::hardened_snap();
        snap.confinement = ConfinementMode::Classic;
        match evaluate_profile(&snap, &Allowlist::STRICT) {
            PolicyVerdict::Deny(v) => assert!(v.contains(PolicyViolations::CLASSIC_SNAP)),
            PolicyVerdict::Allow => panic!("classic snap must be denied"),
        }

        let allow_classic = Allowlist {
            allow_classic_snap: true,
            ..Allowlist::STRICT
        };
        assert_eq!(
            evaluate_profile(&snap, &allow_classic),
            PolicyVerdict::Allow
        );
    }

    #[test]
    fn runtime_specific_guards_enforced() {
        let mut ai = SandboxProfile::hardened_appimage();
        ai.die_with_parent = false;
        match evaluate_profile(&ai, &Allowlist::STRICT) {
            PolicyVerdict::Deny(v) => assert!(v.contains(PolicyViolations::MISSING_BWRAP_GUARD)),
            PolicyVerdict::Allow => panic!("expected bwrap guard denial"),
        }

        let mut fj = SandboxProfile::hardened_firejail();
        fj.noroot = false;
        match evaluate_profile(&fj, &Allowlist::STRICT) {
            PolicyVerdict::Deny(v) => assert!(v.contains(PolicyViolations::MISSING_NOROOT)),
            PolicyVerdict::Allow => panic!("expected noroot denial"),
        }

        let mut snap = SandboxProfile::hardened_snap();
        snap.apparmor_enabled = false;
        match evaluate_profile(&snap, &Allowlist::STRICT) {
            PolicyVerdict::Deny(v) => assert!(v.contains(PolicyViolations::NO_APPARMOR)),
            PolicyVerdict::Allow => panic!("expected apparmor denial"),
        }
    }

    #[test]
    fn path_normalization_catches_evasion_variants() {
        assert_eq!(classify_path("/"), Some(PathClass::HostRoot));
        assert_eq!(classify_path("///./"), Some(PathClass::HostRoot));
        assert_eq!(classify_path("host"), Some(PathClass::HostRoot));
        assert_eq!(classify_path("home"), Some(PathClass::HomeRoot));
        assert_eq!(classify_path("~/.ssh"), Some(PathClass::SshDir));
        assert_eq!(
            classify_path("/home/elysian/.ssh/id_ed25519"),
            Some(PathClass::SshDir)
        );
        assert_eq!(
            classify_path("/home/elysian/tmp/../.ssh"),
            Some(PathClass::SshDir)
        );
        assert_eq!(classify_path("//etc/./shadow"), Some(PathClass::EtcShadow));
        assert_eq!(
            classify_path("/tmp/../etc/shadow-"),
            Some(PathClass::EtcShadow)
        );
        assert_eq!(
            classify_path("/var/lib/sbctl/keys"),
            Some(PathClass::SbctlKeys)
        );
        assert_eq!(classify_path("xdg-download"), Some(PathClass::Other));
        assert_eq!(classify_path(""), None);
    }

    #[test]
    fn flatpak_override_tokens_and_fs_grants() {
        assert_eq!(
            evaluate_flatpak_override_token("!host", &Allowlist::STRICT),
            PolicyVerdict::Allow
        );
        assert_eq!(
            evaluate_flatpak_override_token("!home", &Allowlist::STRICT),
            PolicyVerdict::Allow
        );
        assert_eq!(
            evaluate_flatpak_override_token("!x11", &Allowlist::STRICT),
            PolicyVerdict::Allow
        );
        assert_eq!(
            evaluate_flatpak_override_token("wayland", &Allowlist::STRICT),
            PolicyVerdict::Allow
        );
        assert_eq!(
            evaluate_flatpak_override_token("host:rw", &Allowlist::STRICT),
            PolicyVerdict::Deny(PolicyViolations::NONE.with(PolicyViolations::HOST_ROOT_RW))
        );
        assert_eq!(
            evaluate_flatpak_override_token("home", &Allowlist::STRICT),
            PolicyVerdict::Deny(PolicyViolations::NONE.with(PolicyViolations::HOME_ACCESS))
        );
        assert_eq!(
            evaluate_flatpak_override_token("x11", &Allowlist::STRICT),
            PolicyVerdict::Deny(PolicyViolations::NONE.with(PolicyViolations::X11_SOCKET))
        );
        assert_eq!(
            evaluate_fs_grant("/etc/shadow:ro", FsAccess::None, &Allowlist::STRICT),
            PolicyVerdict::Deny(PolicyViolations::NONE.with(PolicyViolations::ETC_SHADOW))
        );
        assert_eq!(
            evaluate_fs_grant("~/.ssh:ro", FsAccess::None, &Allowlist::STRICT),
            PolicyVerdict::Deny(PolicyViolations::NONE.with(PolicyViolations::SSH_ACCESS))
        );
    }
}

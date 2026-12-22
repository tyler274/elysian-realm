//! Zero-`kani::assume` bounded model checking proofs for `elysian-sandbox-policy`.

use crate::{
    Allowlist, ConfinementMode, FsAccess, PolicyVerdict, PolicyViolations, SandboxKind,
    SandboxProfile, evaluate_fs_grant, evaluate_profile,
};

fn any_kind() -> SandboxKind {
    match kani::any::<u8>() % 5 {
        0 => SandboxKind::Flatpak,
        1 => SandboxKind::Snap,
        2 => SandboxKind::AppImage,
        3 => SandboxKind::Firejail,
        _ => SandboxKind::Bubblewrap,
    }
}

fn any_confinement() -> ConfinementMode {
    if kani::any::<bool>() {
        ConfinementMode::Strict
    } else {
        ConfinementMode::Classic
    }
}

fn any_fs_access() -> FsAccess {
    match kani::any::<u8>() % 3 {
        0 => FsAccess::None,
        1 => FsAccess::ReadOnly,
        _ => FsAccess::ReadWrite,
    }
}

fn any_profile() -> SandboxProfile {
    SandboxProfile {
        kind: any_kind(),
        confinement: any_confinement(),
        host_root_access: any_fs_access(),
        home_access: any_fs_access(),
        ssh_access: any_fs_access(),
        etc_shadow_access: any_fs_access(),
        sbctl_access: any_fs_access(),
        x11_socket: kani::any(),
        wayland_socket: kani::any(),
        pipewire_socket: kani::any(),
        unshare_namespaces: kani::any(),
        seccomp_enabled: kani::any(),
        apparmor_enabled: kani::any(),
        die_with_parent: kani::any(),
        new_session: kani::any(),
        noroot: kani::any(),
        isolated_home: kani::any(),
    }
}

fn any_allowlist() -> Allowlist {
    Allowlist {
        allow_host_root_rw: kani::any(),
        allow_home_access: kani::any(),
        allow_ssh: kani::any(),
        allow_etc_shadow: kani::any(),
        allow_sbctl: kani::any(),
        allow_classic_snap: kani::any(),
        allow_x11: kani::any(),
    }
}

#[kani::proof]
fn kani_no_host_root_rw_without_allowlist() {
    let profile = any_profile();
    let allowlist = any_allowlist();
    let verdict = evaluate_profile(&profile, &allowlist);
    if profile.host_root_access.is_rw() && !allowlist.allow_host_root_rw {
        match verdict {
            PolicyVerdict::Deny(v) => {
                assert!(v.contains(PolicyViolations::HOST_ROOT_RW));
            }
            PolicyVerdict::Allow => panic!("host root RW allowed without allowlist"),
        }
    }
}

#[kani::proof]
fn kani_no_ssh_or_etc_shadow_without_allowlist() {
    let profile = any_profile();
    let allowlist = any_allowlist();
    let verdict = evaluate_profile(&profile, &allowlist);
    if profile.ssh_access.is_granted() && !allowlist.allow_ssh {
        match verdict {
            PolicyVerdict::Deny(v) => {
                assert!(v.contains(PolicyViolations::SSH_ACCESS));
            }
            PolicyVerdict::Allow => panic!("ssh access allowed without allowlist"),
        }
    }
    if profile.etc_shadow_access.is_granted() && !allowlist.allow_etc_shadow {
        match verdict {
            PolicyVerdict::Deny(v) => {
                assert!(v.contains(PolicyViolations::ETC_SHADOW));
            }
            PolicyVerdict::Allow => panic!("etc/shadow access allowed without allowlist"),
        }
    }
}

#[kani::proof]
fn kani_no_classic_snap_without_allowlist() {
    let profile = any_profile();
    let allowlist = any_allowlist();
    let verdict = evaluate_profile(&profile, &allowlist);
    if matches!(profile.kind, SandboxKind::Snap)
        && matches!(profile.confinement, ConfinementMode::Classic)
        && !allowlist.allow_classic_snap
    {
        match verdict {
            PolicyVerdict::Deny(v) => {
                assert!(v.contains(PolicyViolations::CLASSIC_SNAP));
            }
            PolicyVerdict::Allow => panic!("classic snap allowed without allowlist"),
        }
    }
}

#[kani::proof]
fn kani_hardened_defaults_always_allow_under_strict() {
    assert!(evaluate_profile(&SandboxProfile::hardened_flatpak(), &Allowlist::STRICT).is_allow());
    assert!(evaluate_profile(&SandboxProfile::hardened_snap(), &Allowlist::STRICT).is_allow());
    assert!(evaluate_profile(&SandboxProfile::hardened_appimage(), &Allowlist::STRICT).is_allow());
    assert!(evaluate_profile(&SandboxProfile::hardened_firejail(), &Allowlist::STRICT).is_allow());
    assert!(evaluate_profile(&SandboxProfile::hardened_bwrap(), &Allowlist::STRICT).is_allow());
}

#[kani::proof]
fn kani_fs_grant_denies_sensitive_targets() {
    let access = any_fs_access();
    let ssh = evaluate_fs_grant("~/.ssh", access, &Allowlist::STRICT);
    assert_eq!(ssh.is_allow(), !access.is_granted());
    let shadow = evaluate_fs_grant("/etc/shadow", access, &Allowlist::STRICT);
    assert_eq!(shadow.is_allow(), !access.is_granted());
    let root = evaluate_fs_grant("/", access, &Allowlist::STRICT);
    assert_eq!(root.is_allow(), !access.is_rw());
}

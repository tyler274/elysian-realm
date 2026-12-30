//! Deterministic Firecracker config + extension manifest generator and
//! lock-free lifecycle state guard (`M46.4`, `DAB-1946`).

use alloc::format;
use alloc::string::String;
#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU8, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU8, Ordering};

use crate::cpuid::{NestedVirtPolicy, allowed_nested_msrs, compute_cpuid_masks};
use crate::devices::{FaultBlkAttachment, SeedFatAttachment, UsernetAttachment};
use crate::gdbstub::{GdbEndpoint, validate_gdb_endpoint};

/// Maximum guest vCPU count accepted by extension configs.
pub const MAX_VCPUS: u8 = 64;
/// Minimum guest RAM in MiB.
pub const MIN_MEM_MIB: u32 = 16;
/// Maximum guest RAM in MiB (`64 GiB`).
pub const MAX_MEM_MIB: u32 = 65_536;

/// Errors returned by `elysian-fc-ext` validators and generators.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FcExtError {
    /// Core VM geometry, id, path, or boot-args failed validation.
    InvalidConfig,
    /// Opt-in nested virtualization requested an unknown CPU vendor.
    UnsupportedCpuVendor,
    /// `gdbstub` endpoint violated loopback/port/prefix/mode policy.
    InvalidGdbEndpoint,
    /// Attached `elysian-vmm-faultblk` rule or budget was invalid.
    InvalidFaultRule,
    /// Attached `elysian-vmm-seedfat` keys or label failed validation.
    InvalidSeedKeys,
    /// Attached `elysian-vmm-usernet` `hostfwd` rule was invalid or duplicated.
    InvalidHostFwd,
    /// Invalid lifecycle state transition.
    InvalidTransition,
}

/// Lifecycle state of an extension config launch guard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FcExtLifecycleState {
    /// Mutable configuration draft.
    Draft = 0,
    /// All policies and attachments validated.
    Validated = 1,
    /// Handed off to hypervisor launch.
    Launched = 2,
    /// Absorbing safety-abort state.
    Aborted = 3,
}

impl FcExtLifecycleState {
    const fn from_u8(val: u8) -> Self {
        match val {
            0 => Self::Draft,
            1 => Self::Validated,
            2 => Self::Launched,
            _ => Self::Aborted,
        }
    }
}

/// Lock-free single-byte atomic lifecycle state machine ensuring validated
/// handoff and an absorbing `Aborted` state.
pub struct AtomicFcExtLifecycle {
    state: AtomicU8,
}

impl AtomicFcExtLifecycle {
    /// Creates a new lifecycle guard in [`FcExtLifecycleState::Draft`].
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: AtomicU8::new(FcExtLifecycleState::Draft as u8),
        }
    }

    /// Creates a new lifecycle guard under Loom.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: AtomicU8::new(FcExtLifecycleState::Draft as u8),
        }
    }

    /// Loads the current lifecycle state.
    #[must_use]
    pub fn state(&self) -> FcExtLifecycleState {
        FcExtLifecycleState::from_u8(self.state.load(Ordering::Acquire))
    }

    /// Transitions `Draft -> Validated`.
    pub fn mark_validated(&self) -> Result<(), FcExtError> {
        self.transition(FcExtLifecycleState::Draft, FcExtLifecycleState::Validated)
    }

    /// Transitions `Validated -> Launched`.
    pub fn mark_launched(&self) -> Result<(), FcExtError> {
        self.transition(
            FcExtLifecycleState::Validated,
            FcExtLifecycleState::Launched,
        )
    }

    /// Unconditionally transitions to absorbing [`FcExtLifecycleState::Aborted`].
    pub fn abort(&self) {
        let _ = self
            .state
            .swap(FcExtLifecycleState::Aborted as u8, Ordering::AcqRel);
    }

    fn transition(
        &self,
        expected: FcExtLifecycleState,
        next: FcExtLifecycleState,
    ) -> Result<(), FcExtError> {
        self.state
            .compare_exchange(
                expected as u8,
                next as u8,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .map(|_| ())
            .map_err(|_| FcExtError::InvalidTransition)
    }
}

impl Default for AtomicFcExtLifecycle {
    fn default() -> Self {
        Self::new()
    }
}

/// Complete validated Firecracker fast-loop extension configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FcExtConfig {
    /// Guest vCPU count (`1..=MAX_VCPUS`).
    pub vcpus: u8,
    /// Guest RAM in MiB (`MIN_MEM_MIB..=MAX_MEM_MIB`).
    pub mem_mib: u32,
    /// Absolute kernel image path.
    pub kernel_path: String,
    /// Kernel command line arguments.
    pub boot_args: String,
    /// Opt-in nested virtualization policy (disabled by default).
    pub nested_virt: NestedVirtPolicy,
    /// `gdbstub` endpoint policy (disabled by default).
    pub gdb: GdbEndpoint,
    /// Optional deterministic block fault injector attachment.
    pub fault_blk: Option<FaultBlkAttachment>,
    /// Optional read-only GPT + FAT32 seed disk attachment.
    pub seed_fat: Option<SeedFatAttachment>,
    /// Optional unprivileged loopback `hostfwd` userspace NAT attachment.
    pub usernet: Option<UsernetAttachment>,
}

/// Validates all VM bounds, CPUID policy, `gdbstub` policy, and attachments.
pub fn validate_fc_ext_config(cfg: &FcExtConfig) -> Result<(), FcExtError> {
    if cfg.vcpus == 0 || cfg.vcpus > MAX_VCPUS {
        return Err(FcExtError::InvalidConfig);
    }
    if cfg.mem_mib < MIN_MEM_MIB || cfg.mem_mib > MAX_MEM_MIB {
        return Err(FcExtError::InvalidConfig);
    }
    if !cfg.kernel_path.starts_with('/') || cfg.kernel_path.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err(FcExtError::InvalidConfig);
    }
    if cfg.boot_args.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err(FcExtError::InvalidConfig);
    }
    let _ = compute_cpuid_masks(&cfg.nested_virt)?;
    validate_gdb_endpoint(&cfg.gdb)?;
    if let Some(fb) = &cfg.fault_blk {
        fb.validate()?;
    }
    if let Some(sf) = &cfg.seed_fat {
        sf.validate()?;
    }
    if let Some(un) = &cfg.usernet {
        un.validate()?;
    }
    Ok(())
}

/// Renders deterministic Firecracker `config.json` with validated drive and
/// machine configuration.
pub fn render_firecracker_json(cfg: &FcExtConfig) -> Result<String, FcExtError> {
    validate_fc_ext_config(cfg)?;
    let mut drives = String::new();
    let mut first = true;
    if let Some(fb) = &cfg.fault_blk {
        if !first {
            drives.push(',');
        }
        first = false;
        drives.push_str(&format!(
            "{{\"drive_id\":\"{}\",\"path_on_host\":\"faultblk://{}\",\"is_root_device\":false,\"is_read_only\":false}}",
            json_escape(&fb.drive_id),
            json_escape(&fb.drive_id),
        ));
    }
    if let Some(sf) = &cfg.seed_fat {
        if !first {
            drives.push(',');
        }
        drives.push_str(&format!(
            "{{\"drive_id\":\"{}\",\"path_on_host\":\"seedfat://{}\",\"is_root_device\":false,\"is_read_only\":true}}",
            json_escape(&sf.drive_id),
            json_escape(&sf.drive_id),
        ));
    }
    Ok(format!(
        "{{\"boot-source\":{{\"kernel_image_path\":\"{}\",\"boot_args\":\"{}\"}},\"drives\":[{}],\"machine-config\":{{\"vcpu_count\":{},\"mem_size_mib\":{},\"smt\":false}}}}",
        json_escape(&cfg.kernel_path),
        json_escape(&cfg.boot_args),
        drives,
        cfg.vcpus,
        cfg.mem_mib,
    ))
}

/// Renders deterministic JSON describing the validated `elysian-fc-ext`
/// policy manifest consumed by Firecracker extension seams.
pub fn render_extension_manifest_json(cfg: &FcExtConfig) -> Result<String, FcExtError> {
    validate_fc_ext_config(cfg)?;
    let masks = compute_cpuid_masks(&cfg.nested_virt)?;
    let msrs = allowed_nested_msrs(&cfg.nested_virt);

    let mut masks_json = String::new();
    for (i, m) in masks.iter().enumerate() {
        if i > 0 {
            masks_json.push(',');
        }
        masks_json.push_str(&format!(
            "{{\"leaf\":\"0x{:08x}\",\"ecx_and\":\"0x{:08x}\",\"ecx_or\":\"0x{:08x}\",\"edx_and\":\"0x{:08x}\",\"edx_or\":\"0x{:08x}\"}}",
            m.leaf, m.ecx_and, m.ecx_or, m.edx_and, m.edx_or
        ));
    }

    let mut msrs_json = String::new();
    for (i, msr) in msrs.iter().enumerate() {
        if i > 0 {
            msrs_json.push(',');
        }
        msrs_json.push_str(&format!("\"0x{msr:08x}\""));
    }

    let gdb_json = match &cfg.gdb {
        GdbEndpoint::Disabled => String::from("{\"mode\":\"disabled\"}"),
        GdbEndpoint::LoopbackTcp { ip, port } => format!(
            "{{\"mode\":\"tcp\",\"host\":\"{}.{}.{}.{}\",\"port\":{port}}}",
            ip[0], ip[1], ip[2], ip[3]
        ),
        GdbEndpoint::UnixSocket { path, mode } => format!(
            "{{\"mode\":\"unix\",\"path\":\"{}\",\"file_mode\":\"0{mode:o}\"}}",
            json_escape(path)
        ),
    };

    let fault_rules = cfg.fault_blk.as_ref().map_or(0, |f| f.rules.len());
    let has_seed = cfg.seed_fat.is_some();
    let usernet_rules = cfg.usernet.as_ref().map_or(0, |u| u.hostfwd_rules.len());

    Ok(format!(
        "{{\"schema\":\"elysian-fc-ext/v1\",\"nested_virt\":{{\"enabled\":{},\"cpuid_masks\":[{}],\"allowed_msrs\":[{}]}},\"gdb\":{},\"fault_blk_rules\":{},\"seed_fat_readonly\":{},\"usernet_hostfwd_rules\":{}}}",
        cfg.nested_virt.enable_nested_virt,
        masks_json,
        msrs_json,
        gdb_json,
        fault_rules,
        has_seed,
        usernet_rules,
    ))
}

fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c => out.push(c),
        }
    }
    out
}

#[cfg(all(test, not(loom)))]
mod tests {
    use alloc::vec;
    use elysian_vmm_usernet::{HostFwdRule, Proto};

    use super::*;
    use crate::cpuid::CpuVendor;

    const TEST_KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA test@lab\n";

    fn base_cfg() -> FcExtConfig {
        FcExtConfig {
            vcpus: 2,
            mem_mib: 512,
            kernel_path: String::from("/agents/elysian/vms/elysia.elf"),
            boot_args: String::from("console=ttyS0 reboot=k panic=1"),
            nested_virt: NestedVirtPolicy::default(),
            gdb: GdbEndpoint::Disabled,
            fault_blk: None,
            seed_fat: None,
            usernet: None,
        }
    }

    #[test]
    fn default_policy_disables_nested_virt_and_gdb() {
        let cfg = base_cfg();
        let masks = compute_cpuid_masks(&cfg.nested_virt).expect("masks");
        assert_eq!(masks.len(), 2);
        assert_eq!(masks[0].ecx_or, 0);
        assert_eq!(masks[1].ecx_or, 0);
        assert!(allowed_nested_msrs(&cfg.nested_virt).is_empty());

        let manifest = render_extension_manifest_json(&cfg).expect("manifest");
        assert!(manifest.contains("\"enabled\":false"));
        assert!(manifest.contains("\"mode\":\"disabled\""));
    }

    #[test]
    fn opt_in_amd_and_intel_nested_virt_masks_and_msrs() {
        let mut amd = base_cfg();
        amd.nested_virt.enable_nested_virt = true;
        amd.nested_virt.vendor = CpuVendor::Amd;
        let masks = compute_cpuid_masks(&amd.nested_virt).expect("amd");
        assert_eq!(masks[0].ecx_or, crate::cpuid::AMD_SVM_ECX_BIT);
        assert_eq!(allowed_nested_msrs(&amd.nested_virt).len(), 2);

        let mut intel = base_cfg();
        intel.nested_virt.enable_nested_virt = true;
        intel.nested_virt.vendor = CpuVendor::Intel;
        let imasks = compute_cpuid_masks(&intel.nested_virt).expect("intel");
        assert_eq!(imasks[0].ecx_or, crate::cpuid::INTEL_VMX_ECX_BIT);
        assert_eq!(allowed_nested_msrs(&intel.nested_virt).len(), 2);

        let mut unk = base_cfg();
        unk.nested_virt.enable_nested_virt = true;
        assert_eq!(
            compute_cpuid_masks(&unk.nested_virt),
            Err(FcExtError::UnsupportedCpuVendor)
        );
    }

    #[test]
    fn gdb_policy_enforces_loopback_port_prefix_and_mode() {
        assert!(validate_gdb_endpoint(&GdbEndpoint::Disabled).is_ok());
        assert!(
            validate_gdb_endpoint(&GdbEndpoint::LoopbackTcp {
                ip: [127, 0, 0, 1],
                port: 2345
            })
            .is_ok()
        );
        assert!(
            validate_gdb_endpoint(&GdbEndpoint::LoopbackTcp {
                ip: [0, 0, 0, 0],
                port: 2345
            })
            .is_err()
        );
        assert!(
            validate_gdb_endpoint(&GdbEndpoint::LoopbackTcp {
                ip: [127, 0, 0, 1],
                port: 22
            })
            .is_err()
        );
        assert!(
            validate_gdb_endpoint(&GdbEndpoint::UnixSocket {
                path: String::from("/run/elysian-fc/gdb.sock"),
                mode: 0o600
            })
            .is_ok()
        );
        assert!(
            validate_gdb_endpoint(&GdbEndpoint::UnixSocket {
                path: String::from("/run/elysian-fc/gdb.sock"),
                mode: 0o666
            })
            .is_err()
        );
        assert!(
            validate_gdb_endpoint(&GdbEndpoint::UnixSocket {
                path: String::from("/run/elysian-fc/../escape.sock"),
                mode: 0o600
            })
            .is_err()
        );
        assert!(
            validate_gdb_endpoint(&GdbEndpoint::UnixSocket {
                path: String::from("/tmp/gdb.sock"),
                mode: 0o600
            })
            .is_err()
        );
    }

    #[test]
    fn composes_faultblk_seedfat_and_usernet_into_deterministic_json() {
        let mut cfg = base_cfg();
        cfg.fault_blk = Some(FaultBlkAttachment {
            drive_id: String::from("blk0"),
            backing_sectors: 16,
            seed: 42,
            budget: 4,
            rules: vec![],
        });
        cfg.seed_fat = Some(SeedFatAttachment {
            drive_id: String::from("seed0"),
            volume_label: *b"ELYSIANSEED",
            authorized_keys: TEST_KEY.as_bytes().to_vec(),
        });
        let rule = HostFwdRule::loopback_default(Proto::Tcp, 2222, [10, 0, 2, 15], 22).unwrap();
        cfg.usernet = Some(UsernetAttachment {
            iface_id: String::from("net0"),
            hostfwd_rules: vec![rule],
        });

        let fc_json = render_firecracker_json(&cfg).expect("fc json");
        assert!(fc_json.contains("\"drive_id\":\"seed0\""));
        assert!(fc_json.contains("\"is_read_only\":true"));
        assert!(fc_json.contains("\"drive_id\":\"blk0\""));

        let dev = cfg.fault_blk.as_ref().unwrap().build_device().expect("dev");
        assert_eq!(
            dev.state_snapshot().0,
            elysian_vmm_faultblk::FaultBlkPhase::Active
        );

        let img = cfg.seed_fat.as_ref().unwrap().build_image().expect("img");
        assert_eq!(img.total_sectors(), elysian_vmm_seedfat::TOTAL_DISK_SECTORS);
    }
}

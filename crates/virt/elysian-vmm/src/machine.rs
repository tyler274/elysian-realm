//! Unified `ElysianVmm` orchestrating `nvme`, `faultblk`, `seedfat`, and `usernet`.

use elysian_vmm_faultblk::{FaultBlkDevice, MemBlockDisk};
use elysian_vmm_nvme::{GuestMemory, NvmeController, NvmeError};
use elysian_vmm_seedfat::{SeedDiskBuilder, SeedDiskImage, SeedEntry, SeedError};
use elysian_vmm_usernet::{HostFwdRule, Proto, SwitchAction, UsernetPolicy, UsernetSwitch};

use crate::adapter::FaultBlkBackendAdapter;
use crate::backend::{VmmConfig, VmmConfigError};
use crate::devices::{
    DEFAULT_VHOST_VSOCK_DEV, DeviceError, FileBlockDisk, IsaDebugExit, PflashStore, SerialConsole,
    SwtpmChannel, UsernetLoopbackBridge, VhostVsockConfig,
};
use crate::lifecycle::{AtomicVmmState, VmmPhase};
use crate::rpc::{RpcCommand, RpcResponse};

/// Pure-safe Cloud Hypervisor VMM instance composing the shared device crates
/// and host-side file-backed disk/`pflash`/serial/`vhost-vsock`/`isa-debug-exit` wiring.
pub struct ElysianVmm {
    config: VmmConfig,
    nvme: NvmeController<FaultBlkBackendAdapter>,
    file_disk: Option<FileBlockDisk>,
    seed: Option<SeedDiskImage>,
    usernet: UsernetSwitch,
    serial: SerialConsole,
    pflash_code: Option<PflashStore>,
    pflash_vars: Option<PflashStore>,
    swtpm: Option<SwtpmChannel>,
    usernet_bridge: Option<UsernetLoopbackBridge>,
    vsock: Option<VhostVsockConfig>,
    debug_exit: IsaDebugExit,
    state: AtomicVmmState,
    shutdown_requested: bool,
}

impl ElysianVmm {
    /// Builds and validates a new [`ElysianVmm`] with fault-injectable NVMe storage,
    /// optional read-only GPT+FAT32 seed disk, and unprivileged loopback `usernet`.
    pub fn new(
        config: VmmConfig,
        fault_seed: u64,
        fault_budget: u32,
        authorized_keys_raw: Option<&str>,
    ) -> Result<Self, VmmInitError> {
        config.validate().map_err(VmmInitError::Config)?;

        let disk = MemBlockDisk::new(config.disk_sectors).map_err(|_| VmmInitError::DiskAlloc)?;
        let faultblk = FaultBlkDevice::new(disk, fault_seed, fault_budget);
        let adapter = FaultBlkBackendAdapter::new(faultblk);
        let nvme = NvmeController::new(adapter);
        let file_disk = match config.disk_path.as_deref() {
            Some(p) => Some(
                FileBlockDisk::open(std::path::Path::new(p), false)
                    .map_err(VmmInitError::Device)?,
            ),
            None => None,
        };

        let seed = if let Some(raw_keys) = authorized_keys_raw {
            let mut key_bytes = raw_keys.as_bytes().to_vec();
            if !key_bytes.is_empty() && !key_bytes.ends_with(b"\n") {
                key_bytes.push(b'\n');
            }
            let entry = SeedEntry::authorized_keys(key_bytes).map_err(VmmInitError::Seed)?;
            let img = SeedDiskBuilder::new(*b"ELYSIANSEED")
                .add_entry(entry)
                .map_err(VmmInitError::Seed)?
                .build()
                .map_err(VmmInitError::Seed)?;
            Some(img)
        } else {
            None
        };

        let mut net_policy = UsernetPolicy::default();
        if let Some(port) = config.ssh_port {
            let rule = HostFwdRule::loopback_default(Proto::Tcp, port, net_policy.guest_ip, 22)
                .map_err(|_| VmmInitError::Usernet)?;
            net_policy
                .add_hostfwd(rule)
                .map_err(|_| VmmInitError::Usernet)?;
        }
        let usernet = UsernetSwitch::new(net_policy);
        let serial = match config.serial_log_path.as_deref() {
            Some(p) => SerialConsole::with_log_file(std::path::Path::new(p))
                .map_err(VmmInitError::Device)?,
            None => SerialConsole::new(),
        };
        let pflash_code = match config.pflash_code_path.as_deref() {
            Some(p) => Some(
                PflashStore::open(std::path::Path::new(p), true).map_err(VmmInitError::Device)?,
            ),
            None => None,
        };
        let pflash_vars = match config.pflash_vars_path.as_deref() {
            Some(p) => Some(
                PflashStore::open(std::path::Path::new(p), false).map_err(VmmInitError::Device)?,
            ),
            None => None,
        };
        let swtpm = match config.swtpm_socket_path.as_deref() {
            Some(p) => Some(
                SwtpmChannel::connect(std::path::Path::new(p), std::time::Duration::from_secs(5))
                    .map_err(VmmInitError::Device)?,
            ),
            None => None,
        };
        let vsock = if config.vhost_vsock_enabled {
            Some(
                VhostVsockConfig::new(config.vsock_cid, DEFAULT_VHOST_VSOCK_DEV)
                    .map_err(VmmInitError::Device)?,
            )
        } else {
            None
        };
        let debug_exit =
            IsaDebugExit::new(config.debug_exit_port, 4).map_err(VmmInitError::Device)?;

        let state = AtomicVmmState::new();
        let _ = state.mark_configured();
        let _ = state.mark_running();

        Ok(Self {
            config,
            nvme,
            file_disk,
            seed,
            usernet,
            serial,
            pflash_code,
            pflash_vars,
            swtpm,
            usernet_bridge: None,
            vsock,
            debug_exit,
            state,
            shutdown_requested: false,
        })
    }

    /// Returns `true` once an authenticated `SHUTDOWN` RPC command has been accepted
    /// (including when the lifecycle phase remains absorbing `Detached`).
    #[must_use]
    pub const fn shutdown_requested(&self) -> bool {
        self.shutdown_requested
    }

    /// Returns the validated VMM configuration.
    #[must_use]
    pub const fn config(&self) -> &VmmConfig {
        &self.config
    }

    /// Borrows the atomic lifecycle state word.
    #[must_use]
    pub const fn state(&self) -> &AtomicVmmState {
        &self.state
    }

    /// Borrows the virtual NVMe controller.
    #[must_use]
    pub const fn nvme(&self) -> &NvmeController<FaultBlkBackendAdapter> {
        &self.nvme
    }

    /// Mutably borrows the virtual NVMe controller.
    pub const fn nvme_mut(&mut self) -> &mut NvmeController<FaultBlkBackendAdapter> {
        &mut self.nvme
    }

    /// Borrows the optional file-backed block disk image.
    #[must_use]
    pub const fn file_disk(&self) -> Option<&FileBlockDisk> {
        self.file_disk.as_ref()
    }

    /// Mutably borrows the optional file-backed block disk image.
    pub const fn file_disk_mut(&mut self) -> Option<&mut FileBlockDisk> {
        self.file_disk.as_mut()
    }

    /// Borrows the optional read-only GPT+FAT32 seed disk.
    #[must_use]
    pub const fn seed(&self) -> Option<&SeedDiskImage> {
        self.seed.as_ref()
    }

    /// Borrows the unprivileged userspace NAT switch.
    #[must_use]
    pub const fn usernet(&self) -> &UsernetSwitch {
        &self.usernet
    }

    /// Borrows the serial console.
    #[must_use]
    pub const fn serial(&self) -> &SerialConsole {
        &self.serial
    }

    /// Mutably borrows the serial console.
    pub const fn serial_mut(&mut self) -> &mut SerialConsole {
        &mut self.serial
    }

    /// Borrows the optional read-only UEFI `pflash` code store.
    #[must_use]
    pub const fn pflash_code(&self) -> Option<&PflashStore> {
        self.pflash_code.as_ref()
    }

    /// Mutably borrows the optional read-only UEFI `pflash` code store.
    pub const fn pflash_code_mut(&mut self) -> Option<&mut PflashStore> {
        self.pflash_code.as_mut()
    }

    /// Borrows the optional writable UEFI `pflash` variable store.
    #[must_use]
    pub const fn pflash_vars(&self) -> Option<&PflashStore> {
        self.pflash_vars.as_ref()
    }

    /// Mutably borrows the optional writable UEFI `pflash` variable store.
    pub const fn pflash_vars_mut(&mut self) -> Option<&mut PflashStore> {
        self.pflash_vars.as_mut()
    }

    /// Borrows the optional connected `swtpm` Unix-domain control channel.
    #[must_use]
    pub const fn swtpm(&self) -> Option<&SwtpmChannel> {
        self.swtpm.as_ref()
    }

    /// Mutably borrows the optional connected `swtpm` Unix-domain control channel.
    pub const fn swtpm_mut(&mut self) -> Option<&mut SwtpmChannel> {
        self.swtpm.as_mut()
    }

    /// Borrows the optional bound loopback TCP listener backing `usernet` `hostfwd`.
    #[must_use]
    pub const fn usernet_bridge(&self) -> Option<&UsernetLoopbackBridge> {
        self.usernet_bridge.as_ref()
    }

    /// Binds the non-blocking loopback listener for `config.ssh_port` if configured
    /// and not already bound. Returns `Ok(None)` when `ssh_port` is disabled.
    pub fn bind_usernet_bridge(&mut self) -> Result<Option<std::net::SocketAddrV4>, DeviceError> {
        if let Some(ref bridge) = self.usernet_bridge {
            return Ok(Some(bridge.bound_addr()));
        }
        let Some(port) = self.config.ssh_port else {
            return Ok(None);
        };
        let bridge = UsernetLoopbackBridge::bind_loopback(port)?;
        let addr = bridge.bound_addr();
        self.usernet_bridge = Some(bridge);
        Ok(Some(addr))
    }

    /// Flushes durable state for attached file-backed block, `pflash` vars, and serial log.
    pub fn flush_devices(&mut self) -> Result<(), DeviceError> {
        if let Some(ref disk) = self.file_disk {
            disk.flush_data()?;
        }
        if let Some(ref vars) = self.pflash_vars {
            vars.flush()?;
        }
        self.serial.flush_log()
    }

    /// Borrows the optional validated `vhost-vsock` descriptor.
    #[must_use]
    pub const fn vsock(&self) -> Option<&VhostVsockConfig> {
        self.vsock.as_ref()
    }

    /// Borrows the `isa-debug-exit` port model.
    #[must_use]
    pub const fn debug_exit(&self) -> &IsaDebugExit {
        &self.debug_exit
    }

    /// Mutably borrows the `isa-debug-exit` port model.
    pub const fn debug_exit_mut(&mut self) -> &mut IsaDebugExit {
        &mut self.debug_exit
    }

    /// Reads a 32-bit NVMe BAR0 register (`0xFFFF_FFFF` when poisoned or detached).
    #[must_use]
    pub fn nvme_read_mmio32(&self, offset: u64) -> u32 {
        self.nvme.read_mmio32(offset)
    }

    /// Writes a 32-bit NVMe BAR0 register against guest memory.
    pub fn nvme_write_mmio32<M: GuestMemory>(
        &mut self,
        offset: u64,
        val: u32,
        mem: &mut M,
    ) -> Result<(), NvmeError> {
        self.nvme.write_mmio32(offset, val, mem)
    }

    /// Processes pending NVMe I/O submissions on `sq_id`.
    pub fn process_nvme_io_queue<M: GuestMemory>(
        &mut self,
        sq_id: u16,
        mem: &mut M,
    ) -> Result<usize, NvmeError> {
        self.nvme.process_io_queue(sq_id, mem)
    }

    /// Processes a guest Ethernet frame through `elysian-vmm-usernet`.
    pub fn process_guest_frame(&mut self, frame: &[u8], now_secs: u64) -> SwitchAction {
        self.usernet.process_guest_frame(frame, now_secs)
    }

    /// Checks whether loopback TCP `hostfwd` is active for `port`.
    #[must_use]
    pub fn has_ssh_hostfwd(&self, port: u16) -> bool {
        self.usernet
            .policy()
            .hostfwd_rules()
            .iter()
            .any(|r| r.proto == Proto::Tcp && r.host_port == port && r.guest_port == 22)
    }

    /// Executes an already-authenticated control RPC command against this VMM.
    pub fn dispatch_rpc_command(&mut self, command: RpcCommand) -> RpcResponse {
        match command {
            RpcCommand::Ping => {
                let s = self.state.snapshot();
                RpcResponse::ok(format!("PONG {} {}", s.epoch, s.phase.as_str()))
            }
            RpcCommand::Status => {
                let s = self.state.snapshot();
                let flows = self.usernet.flows().len();
                let aborted = self.nvme.aborted_dma_writes();
                let debug_exit_code = match self.debug_exit.latched_exit_code() {
                    Some(code) => code.to_string(),
                    None => "none".to_string(),
                };
                RpcResponse::ok(format!(
                    "phase={} epoch={} hot_unplugged={} poisoned={} aborted_dma={} flows={} seed={} file_disk={} pflash={} swtpm={} usernet_bound={} serial_dropped={} vsock={} debug_exit={:#x} debug_exit_code={debug_exit_code}",
                    s.phase.as_str(),
                    s.epoch,
                    u8::from(s.nvme_hot_unplugged),
                    u8::from(s.mmio_poisoned),
                    aborted,
                    flows,
                    u8::from(self.seed.is_some()),
                    u8::from(self.file_disk.is_some()),
                    u8::from(self.pflash_code.is_some() || self.pflash_vars.is_some()),
                    u8::from(self.swtpm.is_some()),
                    u8::from(self.usernet_bridge.is_some()),
                    self.serial.dropped_tx_bytes(),
                    u8::from(self.vsock.is_some()),
                    self.debug_exit.port(),
                ))
            }
            RpcCommand::NvmePoison => {
                self.nvme.inject_mmio_poison();
                match self.state.set_poisoned(true) {
                    Ok(s) => RpcResponse::ok(format!("POISONED {}", s.epoch)),
                    Err(_) => RpcResponse::err("POISON_FAILED"),
                }
            }
            RpcCommand::NvmeClearPoison => {
                if self.state.snapshot().phase == VmmPhase::Detached {
                    return RpcResponse::err("DEVICE_DETACHED");
                }
                if self.nvme.clear_mmio_poison().is_err() {
                    return RpcResponse::err("DEVICE_DETACHED");
                }
                match self.state.set_poisoned(false) {
                    Ok(s) => RpcResponse::ok(format!("POISON_CLEARED {}", s.epoch)),
                    Err(_) => RpcResponse::err("DEVICE_DETACHED"),
                }
            }
            RpcCommand::NvmeSurprisePull => {
                let aborted = self.nvme.surprise_pull();
                let s = self.state.detach_nvme();
                RpcResponse::ok(format!(
                    "SURPRISE_PULLED aborted_dma={aborted} epoch={}",
                    s.epoch
                ))
            }
            RpcCommand::NvmeHotUnplug => {
                let aborted = self.nvme.surprise_pull();
                let s = self.state.detach_nvme();
                RpcResponse::ok(format!(
                    "HOT_UNPLUGGED aborted_dma={aborted} epoch={}",
                    s.epoch
                ))
            }
            RpcCommand::FaultPowerCut => {
                if self.nvme.backend_mut().trigger_power_cut().is_err() {
                    return RpcResponse::err("POWER_CUT_FAILED");
                }
                let _ = self.nvme.backend_mut().reboot_after_cut();
                RpcResponse::ok("POWER_CUT_ROLLED_BACK")
            }
            RpcCommand::Shutdown => match self.state.shutdown() {
                Ok(s) => {
                    self.shutdown_requested = true;
                    RpcResponse::ok(format!("SHUTTING_DOWN {}", s.epoch))
                }
                Err(s) if s.phase == VmmPhase::Detached => {
                    self.shutdown_requested = true;
                    RpcResponse::ok(format!("ALREADY_DETACHED {}", s.epoch))
                }
                Err(_) => RpcResponse::err("INVALID_PHASE"),
            },
        }
    }
}

/// Errors returned while constructing an [`ElysianVmm`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VmmInitError {
    /// Configuration failed validation or violated M28.6 denylist.
    Config(VmmConfigError),
    /// Backing disk allocation failed or exceeded bounds.
    DiskAlloc,
    /// Seed `authorized_keys` validation or GPT+FAT32 synthesis failed.
    Seed(SeedError),
    /// Userspace NAT loopback `hostfwd` configuration failed.
    Usernet,
    /// Host-side device backend (`pflash`/serial/`vhost-vsock`/`isa-debug-exit`) failed.
    Device(DeviceError),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::{is_allowed_pci_id, is_safe_rpc_socket_path, render_manifest};
    use crate::lifecycle::MAX_AUTH_FAILURES;
    use crate::rpc::{
        MAX_RPC_LINE_BYTES, RpcAuthPolicy, RpcError, RpcRequest, constant_time_eq, decode_hex_token,
    };
    use elysian_vmm_nvme::regs::MMIO_POISON_32;

    const TEST_KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA test@elysian";
    const HEX_OK: &str = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
    const HEX_BAD: &str = "ff02030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";

    #[test]
    fn machine_composes_all_four_crates_and_enforces_lifecycle() {
        assert!(!is_allowed_pci_id("144d:a80a"));
        assert!(!is_allowed_pci_id("144d:a80c"));
        assert!(is_safe_rpc_socket_path("/run/elysian-subhost/vmm-rpc.sock"));
        assert!(!is_safe_rpc_socket_path("/tmp/bad.sock"));

        let cfg = VmmConfig::default();
        assert!(render_manifest(&cfg).is_ok());

        let mut vmm = ElysianVmm::new(cfg, 99, 4, Some(TEST_KEY)).expect("init vmm");
        assert!(vmm.seed().is_some());
        assert!(vmm.has_ssh_hostfwd(2222));

        let tok_ok = decode_hex_token(HEX_OK).expect("decode ok");
        let tok_bad = decode_hex_token(HEX_BAD).expect("decode bad");
        assert!(constant_time_eq(&tok_ok, &tok_ok));
        assert!(!constant_time_eq(&tok_ok, &tok_bad));

        let req = RpcRequest::parse_line(&format!("{HEX_OK} NVME_POISON\n")).expect("parse");
        let auth = RpcAuthPolicy::new(tok_ok);
        auth.verify(&req.token, vmm.state()).expect("verify ok");
        assert!(vmm.dispatch_rpc_command(req.command).ok);
        assert_eq!(vmm.nvme_read_mmio32(0), MMIO_POISON_32);

        assert!(vmm.dispatch_rpc_command(RpcCommand::NvmeClearPoison).ok);
        assert!(vmm.dispatch_rpc_command(RpcCommand::FaultPowerCut).ok);
        assert!(vmm.dispatch_rpc_command(RpcCommand::NvmeSurprisePull).ok);
        assert!(!vmm.dispatch_rpc_command(RpcCommand::NvmeClearPoison).ok);
        assert_eq!(vmm.state().snapshot().phase, VmmPhase::Detached);
        assert_eq!(vmm.nvme_read_mmio32(0), MMIO_POISON_32);

        let huge = "A".repeat(MAX_RPC_LINE_BYTES + 1);
        assert_eq!(
            RpcRequest::parse_line(&huge).unwrap_err(),
            RpcError::LineTooLong
        );

        for _ in 0..MAX_AUTH_FAILURES {
            let _ = auth.verify(&tok_bad, vmm.state());
        }
        assert_eq!(
            auth.verify(&tok_ok, vmm.state()).unwrap_err(),
            RpcError::AuthLocked
        );
    }
}

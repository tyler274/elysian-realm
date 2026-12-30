//! Read-only forensic policy engine and double-confirmation repair gating.

/// Protected production ZFS pools that can never be destroyed and always
/// require explicit double-confirmation plus matching typed pool name for any
/// mutating repair command.
pub const PROTECTED_POOLS: [&str; 2] = ["agents", "rpool"];

/// Maximum allowed byte length for identifiers, pool names, or paths.
pub const MAX_TOKEN_LEN: usize = 128;

/// Allowlisted recovery binaries that `elysian-recovery-ctl` may emit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Binary {
    /// OpenZFS pool administration tool (`zpool`).
    Zpool,
    /// OpenZFS dataset administration tool (`zfs`).
    Zfs,
    /// OpenZFS on-disk forensic debugger (`zdb`).
    Zdb,
    /// LUKS/dm-crypt utility (`cryptsetup`).
    Cryptsetup,
    /// NVMe diagnostic tool (`nvme`).
    Nvme,
    /// SMART health diagnostic tool (`smartctl`).
    Smartctl,
    /// GPT partition table utility (`sgdisk`).
    Sgdisk,
    /// UEFI Boot Manager tool (`efibootmgr`).
    Efibootmgr,
    /// Secure Boot signing/inspection tool (`sbctl`).
    Sbctl,
    /// Filesystem consistency check (`fsck`).
    Fsck,
    /// Mount utility (`mount`).
    Mount,
    /// Unmount utility (`umount`).
    Umount,
}

impl Binary {
    /// Returns the executable basename for this allowlisted binary.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Zpool => "zpool",
            Self::Zfs => "zfs",
            Self::Zdb => "zdb",
            Self::Cryptsetup => "cryptsetup",
            Self::Nvme => "nvme",
            Self::Smartctl => "smartctl",
            Self::Sgdisk => "sgdisk",
            Self::Efibootmgr => "efibootmgr",
            Self::Sbctl => "sbctl",
            Self::Fsck => "fsck",
            Self::Mount => "mount",
            Self::Umount => "umount",
        }
    }
}

/// Execution mode enforcing read-only forensic inspection by default.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OperationMode<'a> {
    /// Strictly read-only forensic inspection. Mutating and destructive actions
    /// are unconditionally denied.
    ReadOnlyForensic,
    /// Guided repair mode requiring explicit confirmation flags.
    Repair {
        /// Operator explicitly confirmed mutating repair execution.
        confirm_mutating: bool,
        /// Operator explicitly confirmed touching a protected pool or disk.
        confirm_protected: bool,
        /// Typed pool name confirmation (must match target protected pool).
        typed_pool_name: Option<&'a str>,
    },
}

/// Recovery actions modeled and gated by `elysian-recovery-ctl`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RepairAction<'a> {
    /// Read-only list of importable ZFS pools (`zpool import`).
    ListPools,
    /// Read-only forensic import with zero pool writes (`zpool import -N -o readonly=on`).
    ImportReadOnly {
        /// Pool name.
        pool: &'a str,
        /// Alternate mount root (e.g. `/mnt`).
        altroot: &'a str,
    },
    /// Read-only `zdb` label/uberblock inspection.
    InspectZdb {
        /// Pool name.
        pool: &'a str,
    },
    /// Read-only UEFI boot entry listing (`efibootmgr -v`).
    InspectEfiBootEntries,
    /// Read-only Secure Boot status (`sbctl status`).
    InspectSecureBootStatus,
    /// Read-only SMART health check (`smartctl -a`).
    CheckSmart {
        /// Block device path.
        device: &'a str,
    },
    /// Read-only filesystem check (`fsck -n`).
    CheckFsReadOnly {
        /// Block device path.
        device: &'a str,
    },
    /// Mutating: unlock encrypted ZFS pool key (`zfs load-key`).
    UnlockEncryptedPool {
        /// Pool name.
        pool: &'a str,
        /// Key file path (must be operator-supplied, never inline secret).
        key_file: &'a str,
    },
    /// Mutating: import pool under alternate root for guided repair (`zpool import -N -R`).
    ImportForRepair {
        /// Pool name.
        pool: &'a str,
        /// Alternate mount root (e.g. `/mnt`).
        altroot: &'a str,
    },
    /// Mutating: roll back dataset to a verified snapshot (`zfs rollback -r`).
    RollbackDataset {
        /// Full dataset name (e.g. `rpool/nixos/root`).
        dataset: &'a str,
        /// Snapshot identifier (e.g. `pre-rebuild-42`).
        snapshot: &'a str,
    },
    /// Mutating: mount ESP partition read-write to repair BLS/initrd pointers.
    MountEspRepair {
        /// ESP device path.
        device: &'a str,
        /// Mount directory (e.g. `/mnt/boot`).
        mountpoint: &'a str,
    },
    /// Mutating: restore UEFI loader entry (`efibootmgr --create`).
    RestoreEfiBootEntry {
        /// Target disk path.
        disk: &'a str,
        /// EFI binary path on ESP (e.g. `\\EFI\\BOOT\\BOOTX64.EFI`).
        loader_efi: &'a str,
    },
    /// Mutating: filesystem repair (`fsck -p`).
    RepairFilesystem {
        /// Block device path.
        device: &'a str,
    },
    /// Destructive: destroy an entire ZFS pool (ALWAYS denied for protected pools).
    DestroyPool {
        /// Pool name.
        pool: &'a str,
    },
}

impl<'a> RepairAction<'a> {
    /// Returns the target pool name if this action references a pool or dataset.
    #[must_use]
    pub fn target_pool(&self) -> Option<&'a str> {
        match *self {
            Self::ImportReadOnly { pool, .. }
            | Self::InspectZdb { pool }
            | Self::UnlockEncryptedPool { pool, .. }
            | Self::ImportForRepair { pool, .. }
            | Self::DestroyPool { pool } => Some(pool),
            Self::RollbackDataset { dataset, .. } => {
                let bytes = dataset.as_bytes();
                let mut i = 0usize;
                while i < bytes.len() && bytes[i] != b'/' {
                    i += 1;
                }
                dataset.get(..i)
            }
            Self::ListPools
            | Self::InspectEfiBootEntries
            | Self::InspectSecureBootStatus
            | Self::CheckSmart { .. }
            | Self::CheckFsReadOnly { .. }
            | Self::MountEspRepair { .. }
            | Self::RestoreEfiBootEntry { .. }
            | Self::RepairFilesystem { .. } => None,
        }
    }
}

/// Errors raised when a recovery action fails policy or safety validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyError {
    /// Read-only forensic mode refused a mutating or destructive action.
    ReadOnlyModeViolation,
    /// Repair mode lacked explicit `confirm_mutating = true`.
    MissingMutatingConfirmation,
    /// Protected pool (`agents` or `rpool`) lacked double-confirmation and matching typed name.
    ProtectedPoolConfirmationRequired,
    /// Destructive pool destruction is unconditionally forbidden on protected pools.
    ProtectedPoolDestroyDenied,
    /// Identifier or path token was empty, oversized, contained control chars, or traversed `..`.
    InvalidToken,
    /// A mount path was not absolute or pointed at a forbidden host directory.
    InvalidMountPath,
}

/// Authorized, sanitized command specification ready for display or execution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorizedCommand {
    /// Allowlisted executable.
    pub binary: Binary,
    /// Sanitized CLI arguments (no shell interpolation).
    pub args: Vec<String>,
    /// True iff this command modifies disk, pool, or boot state.
    pub mutating: bool,
    /// True iff this command is destructive/irreversible.
    pub destructive: bool,
}

/// Returns `true` iff `pool` matches a protected production pool name.
#[must_use]
pub fn is_protected_pool(pool: &str) -> bool {
    matches!(pool, "agents" | "rpool")
}

#[inline]
fn str_eq(a: &str, b: &str) -> bool {
    a == b
}

/// Returns `true` iff `action` modifies disk, ZFS pool, or EFI boot state.
#[must_use]
pub const fn is_mutating(action: &RepairAction<'_>) -> bool {
    match *action {
        RepairAction::ListPools
        | RepairAction::ImportReadOnly { .. }
        | RepairAction::InspectZdb { .. }
        | RepairAction::InspectEfiBootEntries
        | RepairAction::InspectSecureBootStatus
        | RepairAction::CheckSmart { .. }
        | RepairAction::CheckFsReadOnly { .. } => false,
        RepairAction::UnlockEncryptedPool { .. }
        | RepairAction::ImportForRepair { .. }
        | RepairAction::RollbackDataset { .. }
        | RepairAction::MountEspRepair { .. }
        | RepairAction::RestoreEfiBootEntry { .. }
        | RepairAction::RepairFilesystem { .. }
        | RepairAction::DestroyPool { .. } => true,
    }
}

/// Returns `true` iff `action` is irreversible/destructive.
#[must_use]
pub const fn is_destructive(action: &RepairAction<'_>) -> bool {
    matches!(*action, RepairAction::DestroyPool { .. })
}

/// Validates a non-empty identifier (pool name, dataset, snapshot) against injection.
pub fn validate_identifier(token: &str) -> Result<(), PolicyError> {
    let bytes = token.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_TOKEN_LEN {
        return Err(PolicyError::InvalidToken);
    }
    if token.contains("..") {
        return Err(PolicyError::InvalidToken);
    }
    for &b in bytes {
        let ok = b.is_ascii_alphanumeric()
            || matches!(b, b'_' | b'-' | b'.' | b'/' | b':' | b'\\' | b'@');
        if !ok {
            return Err(PolicyError::InvalidToken);
        }
    }
    Ok(())
}

/// Validates an absolute recovery mount path (must start with `/`, no `..`, no control bytes).
pub fn validate_mount_path(path: &str) -> Result<(), PolicyError> {
    if !path.starts_with('/') || path.len() > MAX_TOKEN_LEN || path.contains("..") {
        return Err(PolicyError::InvalidMountPath);
    }
    for &b in path.as_bytes() {
        if b < 0x20 || b == 0x7f || b.is_ascii_whitespace() {
            return Err(PolicyError::InvalidMountPath);
        }
    }
    Ok(())
}

/// Pure zero-allocation authorization gate enforcing read-only mode,
/// protected-pool destroy refusal, and double-confirmation requirements.
pub fn check_authorization(
    mode: OperationMode<'_>,
    action: &RepairAction<'_>,
) -> Result<(), PolicyError> {
    let mutating = is_mutating(action);
    let destructive = is_destructive(action);
    let protected_target = action.target_pool().is_some_and(is_protected_pool);

    if destructive && protected_target {
        return Err(PolicyError::ProtectedPoolDestroyDenied);
    }

    if mutating || destructive {
        match mode {
            OperationMode::ReadOnlyForensic => {
                return Err(PolicyError::ReadOnlyModeViolation);
            }
            OperationMode::Repair {
                confirm_mutating,
                confirm_protected,
                typed_pool_name,
            } => {
                if !confirm_mutating {
                    return Err(PolicyError::MissingMutatingConfirmation);
                }
                if protected_target {
                    let Some(target) = action.target_pool() else {
                        return Err(PolicyError::ProtectedPoolConfirmationRequired);
                    };
                    if !confirm_protected
                        || !matches!(typed_pool_name, Some(t) if str_eq(t, target))
                    {
                        return Err(PolicyError::ProtectedPoolConfirmationRequired);
                    }
                }
            }
        }
    }
    Ok(())
}

/// Authorizes `action` under `mode` and returns an allowlisted argv representation.
///
/// Enforces:
/// 1. `ReadOnlyForensic` rejects ALL mutating or destructive actions.
/// 2. `DestroyPool` on a protected pool (`agents` or `rpool`) is unconditionally denied.
/// 3. Mutating actions on a protected pool require `confirm_mutating`,
///    `confirm_protected`, AND `typed_pool_name == Some(pool)`.
/// 4. All identifiers and paths pass strict sanitization.
pub fn authorize_action(
    mode: OperationMode<'_>,
    action: RepairAction<'_>,
) -> Result<AuthorizedCommand, PolicyError> {
    check_authorization(mode, &action)?;
    let mutating = is_mutating(&action);
    let destructive = is_destructive(&action);
    let (binary, args) = build_argv(&action)?;
    Ok(AuthorizedCommand {
        binary,
        args,
        mutating,
        destructive,
    })
}

fn build_argv(action: &RepairAction<'_>) -> Result<(Binary, Vec<String>), PolicyError> {
    match *action {
        RepairAction::ListPools => Ok((Binary::Zpool, vec!["import".to_string()])),
        RepairAction::ImportReadOnly { pool, altroot } => {
            validate_identifier(pool)?;
            validate_mount_path(altroot)?;
            Ok((
                Binary::Zpool,
                vec![
                    "import".to_string(),
                    "-N".to_string(),
                    "-o".to_string(),
                    "readonly=on".to_string(),
                    "-R".to_string(),
                    altroot.to_string(),
                    pool.to_string(),
                ],
            ))
        }
        RepairAction::InspectZdb { pool } => {
            validate_identifier(pool)?;
            Ok((Binary::Zdb, vec!["-e".to_string(), pool.to_string()]))
        }
        RepairAction::InspectEfiBootEntries => Ok((Binary::Efibootmgr, vec!["-v".to_string()])),
        RepairAction::InspectSecureBootStatus => Ok((Binary::Sbctl, vec!["status".to_string()])),
        RepairAction::CheckSmart { device } => {
            validate_mount_path(device)?;
            Ok((Binary::Smartctl, vec!["-a".to_string(), device.to_string()]))
        }
        RepairAction::CheckFsReadOnly { device } => {
            validate_mount_path(device)?;
            Ok((Binary::Fsck, vec!["-n".to_string(), device.to_string()]))
        }
        RepairAction::UnlockEncryptedPool { pool, key_file } => {
            validate_identifier(pool)?;
            validate_mount_path(key_file)?;
            Ok((
                Binary::Zfs,
                vec![
                    "load-key".to_string(),
                    "-L".to_string(),
                    format!("file://{key_file}"),
                    pool.to_string(),
                ],
            ))
        }
        RepairAction::ImportForRepair { pool, altroot } => {
            validate_identifier(pool)?;
            validate_mount_path(altroot)?;
            Ok((
                Binary::Zpool,
                vec![
                    "import".to_string(),
                    "-N".to_string(),
                    "-R".to_string(),
                    altroot.to_string(),
                    pool.to_string(),
                ],
            ))
        }
        RepairAction::RollbackDataset { dataset, snapshot } => {
            validate_identifier(dataset)?;
            validate_identifier(snapshot)?;
            Ok((
                Binary::Zfs,
                vec![
                    "rollback".to_string(),
                    "-r".to_string(),
                    format!("{dataset}@{snapshot}"),
                ],
            ))
        }
        RepairAction::MountEspRepair { device, mountpoint } => {
            validate_mount_path(device)?;
            validate_mount_path(mountpoint)?;
            Ok((
                Binary::Mount,
                vec![
                    "-t".to_string(),
                    "vfat".to_string(),
                    device.to_string(),
                    mountpoint.to_string(),
                ],
            ))
        }
        RepairAction::RestoreEfiBootEntry { disk, loader_efi } => {
            validate_mount_path(disk)?;
            validate_identifier(loader_efi)?;
            Ok((
                Binary::Efibootmgr,
                vec![
                    "--create".to_string(),
                    "--disk".to_string(),
                    disk.to_string(),
                    "--label".to_string(),
                    "Elysian Realm".to_string(),
                    "--loader".to_string(),
                    loader_efi.to_string(),
                ],
            ))
        }
        RepairAction::RepairFilesystem { device } => {
            validate_mount_path(device)?;
            Ok((Binary::Fsck, vec!["-p".to_string(), device.to_string()]))
        }
        RepairAction::DestroyPool { pool } => {
            validate_identifier(pool)?;
            Ok((Binary::Zpool, vec!["destroy".to_string(), pool.to_string()]))
        }
    }
}

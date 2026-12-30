//! Typestate derivation builder (`Drv<A, O, L, I>`) with compile-time PCI
//! denylist and storage path validation.

use std::collections::BTreeMap;
use std::marker::PhantomData;

use elynix_drv::{Derivation, DrvOutput};
use elynix_typed_ir::{
    InputRef, MAX_PATH_BYTES, PolicyConstraint, TypedDrv, TypedModule, lower_drv, lower_module,
};

use crate::typestate::{
    ArchMarker, DslError, HasIfd, IfdState, LicenseMarker, OsMarker, ZeroIfd, resolve_target,
};

/// Maximum builder arguments allowed per derivation (`#6286` hardening).
pub const MAX_DRV_ARGS: usize = 128;
/// Unconditionally denied NVMe controller ID (`144d:a80a`, `M28.6`).
pub const DENIED_PCI_A80A: (u16, u16) = (0x144d, 0xa80a);
/// Unconditionally denied NVMe controller ID (`144d:a80c`, `M28.6`).
pub const DENIED_PCI_A80C: (u16, u16) = (0x144d, 0xa80c);

/// Returns `true` when `(vendor, device)` is permitted under `M28.6`.
#[must_use]
pub const fn is_pci_allowed(vendor: u16, device: u16) -> bool {
    !(vendor == 0x144d && (device == 0xa80a || device == 0xa80c))
}

/// Compile-time assertion rejecting denied `M28.6` PCI storage controllers.
pub const fn assert_pci_allowed<const VENDOR: u16, const DEVICE: u16>() {
    assert!(
        is_pci_allowed(VENDOR, DEVICE),
        "PCI device denied by M28.6 storage policy"
    );
}

/// Returns `true` when `arg_count` stays within [`MAX_DRV_ARGS`].
#[must_use]
pub const fn validate_args_count(arg_count: usize) -> bool {
    arg_count <= MAX_DRV_ARGS
}

const fn ascii_lower(b: u8) -> u8 {
    if b >= b'A' && b <= b'Z' { b + 32 } else { b }
}

const fn seg_eq_icase(bytes: &[u8], start: usize, end: usize, lit: &[u8]) -> bool {
    if end - start != lit.len() {
        return false;
    }
    let mut i = 0;
    while i < lit.len() {
        if ascii_lower(bytes[start + i]) != ascii_lower(lit[i]) {
            return false;
        }
        i += 1;
    }
    true
}

/// Const-friendly check rejecting bare `"/"`, traversal, double slashes,
/// control/DEL bytes, and protected host mounts (`boot`, `dev`, `etc`, `proc`,
/// `sys`, `rpool`, `/var/lib/sbctl`).
#[must_use]
pub const fn is_storage_path_allowed(path: &str) -> bool {
    let bytes = path.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_PATH_BYTES || bytes[0] != b'/' {
        return false;
    }
    if bytes.len() == 1 {
        return false;
    }
    let mut i = 0usize;
    let mut prev_slash = false;
    let mut seg_start = 1usize;
    let mut seg_idx = 0usize;
    let mut seg1_is_var = false;
    let mut seg2_is_lib = false;

    while i < bytes.len() {
        let b = bytes[i];
        if b < 0x20 || b == 0x7f || b == b'\\' {
            return false;
        }
        if b == b'/' {
            if prev_slash {
                return false;
            }
            if i > seg_start {
                if (i - seg_start == 1 && bytes[seg_start] == b'.')
                    || (i - seg_start == 2
                        && bytes[seg_start] == b'.'
                        && bytes[seg_start + 1] == b'.')
                {
                    return false;
                }
                if seg_idx == 0 {
                    if seg_eq_icase(bytes, seg_start, i, b"boot")
                        || seg_eq_icase(bytes, seg_start, i, b"dev")
                        || seg_eq_icase(bytes, seg_start, i, b"etc")
                        || seg_eq_icase(bytes, seg_start, i, b"proc")
                        || seg_eq_icase(bytes, seg_start, i, b"sys")
                        || seg_eq_icase(bytes, seg_start, i, b"rpool")
                    {
                        return false;
                    }
                    seg1_is_var = seg_eq_icase(bytes, seg_start, i, b"var");
                } else if seg_idx == 1 {
                    seg2_is_lib = seg1_is_var && seg_eq_icase(bytes, seg_start, i, b"lib");
                } else if seg_idx == 2 && seg2_is_lib && seg_eq_icase(bytes, seg_start, i, b"sbctl")
                {
                    return false;
                }
                seg_idx += 1;
            }
            prev_slash = true;
            seg_start = i + 1;
        } else {
            prev_slash = false;
        }
        i += 1;
    }

    if bytes.len() > seg_start {
        if (bytes.len() - seg_start == 1 && bytes[seg_start] == b'.')
            || (bytes.len() - seg_start == 2
                && bytes[seg_start] == b'.'
                && bytes[seg_start + 1] == b'.')
        {
            return false;
        }
        if seg_idx == 0 {
            if seg_eq_icase(bytes, seg_start, bytes.len(), b"boot")
                || seg_eq_icase(bytes, seg_start, bytes.len(), b"dev")
                || seg_eq_icase(bytes, seg_start, bytes.len(), b"etc")
                || seg_eq_icase(bytes, seg_start, bytes.len(), b"proc")
                || seg_eq_icase(bytes, seg_start, bytes.len(), b"sys")
                || seg_eq_icase(bytes, seg_start, bytes.len(), b"rpool")
            {
                return false;
            }
        } else if seg_idx == 2
            && seg2_is_lib
            && seg_eq_icase(bytes, seg_start, bytes.len(), b"sbctl")
        {
            return false;
        }
    }
    true
}

/// Strongly typed derivation builder parameterized by architecture, OS,
/// license, and IFD typestate.
///
/// Attempting to call `lower_zero_ifd()` on a [`HasIfd`] derivation fails to
/// compile:
///
/// ```compile_fail
/// use elynix_rs_dsl::{Drv, Elysia, MitOrApache2, X86_64};
///
/// let tainted = Drv::<X86_64, Elysia, MitOrApache2>::new(
///     "/nix/store/aaaa-tainted.drv",
///     "/nix/store/0000-sh",
/// )
/// .output("out", "/nix/store/1111-out")
/// .ifd_input("builtins.readFile drv");
///
/// let _ = tainted.lower_zero_ifd();
/// ```
#[derive(Clone, Debug)]
pub struct Drv<A, O, L, I = ZeroIfd> {
    name: String,
    builder: String,
    args: Vec<String>,
    outputs: Vec<DrvOutput>,
    inputs: Vec<InputRef>,
    env: BTreeMap<String, String>,
    requested_caps: u64,
    pci_devices: Vec<(u16, u16)>,
    _markers: PhantomData<(A, O, L, I)>,
}

impl<A: ArchMarker, O: OsMarker, L: LicenseMarker> Drv<A, O, L, ZeroIfd> {
    /// Creates a new zero-IFD typed derivation builder.
    #[must_use]
    pub fn new(name: impl Into<String>, builder: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            builder: builder.into(),
            args: Vec::new(),
            outputs: Vec::new(),
            inputs: Vec::new(),
            env: BTreeMap::new(),
            requested_caps: 0,
            pci_devices: Vec::new(),
            _markers: PhantomData,
        }
    }

    /// Converts this zero-IFD derivation into [`TypedDrv`], validating path
    /// and argument count limits (`#6286`).
    pub fn into_typed_drv(self) -> Result<TypedDrv, DslError> {
        if self.name == "/" || self.builder == "/" {
            return Err(DslError::BareRootPath);
        }
        if !is_storage_path_allowed(&self.name) {
            return Err(DslError::StorageDenied(self.name));
        }
        if !is_storage_path_allowed(&self.builder) {
            return Err(DslError::StorageDenied(self.builder));
        }
        if !validate_args_count(self.args.len()) {
            return Err(DslError::TooManyArgs(self.args.len()));
        }
        for out in &self.outputs {
            if !out.path.is_empty() && !is_storage_path_allowed(&out.path) {
                return Err(DslError::StorageDenied(out.path.clone()));
            }
        }
        for inp in &self.inputs {
            match inp {
                InputRef::PureStorePath { path, .. } => {
                    if !is_storage_path_allowed(path) {
                        return Err(DslError::StorageDenied(path.clone()));
                    }
                }
                InputRef::PureDrvOutput { drv_path, .. } => {
                    if !is_storage_path_allowed(drv_path) {
                        return Err(DslError::StorageDenied(drv_path.clone()));
                    }
                }
                InputRef::IfdForbidden { .. } => {}
            }
        }
        Ok(TypedDrv {
            name: self.name,
            target: resolve_target::<A, O>(),
            license: L::TAG,
            builder: self.builder,
            args: self.args,
            outputs: self.outputs,
            inputs: self.inputs,
            env: self.env,
            requested_caps: self.requested_caps,
            pci_devices: self.pci_devices,
        })
    }

    /// Lowers a [`ZeroIfd`] derivation directly into [`elynix_drv::Derivation`]
    /// using the default zero-IFD permissive policy.
    pub fn lower_zero_ifd(self) -> Result<Derivation, DslError> {
        let typed = self.into_typed_drv()?;
        Ok(lower_drv(&typed, &PolicyConstraint::default())?)
    }
}

impl<A: ArchMarker, O: OsMarker, L: LicenseMarker, I: IfdState> Drv<A, O, L, I> {
    /// Appends a builder argument.
    #[must_use]
    pub fn arg(mut self, arg: impl Into<String>) -> Self {
        self.args.push(arg.into());
        self
    }

    /// Inserts or replaces an environment variable.
    #[must_use]
    pub fn env(mut self, key: impl Into<String>, val: impl Into<String>) -> Self {
        self.env.insert(key.into(), val.into());
        self
    }

    /// Declares an output path.
    #[must_use]
    pub fn output(mut self, name: impl Into<String>, path: impl Into<String>) -> Self {
        self.outputs.push(DrvOutput {
            name: name.into(),
            path: path.into(),
            hash_algo: String::new(),
            hash: String::new(),
        });
        self
    }

    /// Adds a pure store input (preserves IFD typestate `I`).
    #[must_use]
    pub fn pure_input(mut self, path: impl Into<String>, sha256_hex: impl Into<String>) -> Self {
        self.inputs.push(InputRef::PureStorePath {
            path: path.into(),
            sha256_hex: sha256_hex.into(),
        });
        self
    }

    /// Adds a dependency on another derivation's output (preserves typestate `I`).
    #[must_use]
    pub fn dep_output(mut self, drv_path: impl Into<String>, output: impl Into<String>) -> Self {
        self.inputs.push(InputRef::PureDrvOutput {
            drv_path: drv_path.into(),
            output: output.into(),
        });
        self
    }

    /// Attaches a PCI device ID after verifying it is allowed at compile time.
    #[must_use]
    pub fn pci_device<const VENDOR: u16, const DEVICE: u16>(mut self) -> Self {
        const { assert_pci_allowed::<VENDOR, DEVICE>() };
        self.pci_devices.push((VENDOR, DEVICE));
        self
    }

    /// Sets the requested capability bitmask.
    #[must_use]
    pub fn requested_caps(mut self, caps: u64) -> Self {
        self.requested_caps = caps;
        self
    }

    /// Marks this derivation as tainted by Import-From-Derivation (`HasIfd`).
    #[must_use]
    pub fn ifd_input(mut self, expr: impl Into<String>) -> Drv<A, O, L, HasIfd> {
        self.inputs
            .push(InputRef::IfdForbidden { expr: expr.into() });
        Drv {
            name: self.name,
            builder: self.builder,
            args: self.args,
            outputs: self.outputs,
            inputs: self.inputs,
            env: self.env,
            requested_caps: self.requested_caps,
            pci_devices: self.pci_devices,
            _markers: PhantomData,
        }
    }
}

/// Bundles validated [`TypedDrv`] values into a [`TypedModule`].
pub fn build_module(
    name: impl Into<String>,
    policy: PolicyConstraint,
    derivations: Vec<TypedDrv>,
) -> Result<TypedModule, DslError> {
    for drv in &derivations {
        if !validate_args_count(drv.args.len()) {
            return Err(DslError::TooManyArgs(drv.args.len()));
        }
    }
    Ok(TypedModule {
        name: name.into(),
        policy,
        derivations,
    })
}

/// Lowers a [`TypedModule`] into canonical [`elynix_drv::Derivation`] records.
pub fn lower_module_to_drv(module: &TypedModule) -> Result<BTreeMap<String, Derivation>, DslError> {
    Ok(lower_module(module)?)
}

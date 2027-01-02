//! Bounded Wayland object registry and protocol interface catalog (`wl_*`,
//! `xdg_*`, DMA-BUF, presentation, tearing control, fractional scale, color
//! management, session lock, layer shell, and KDE Plasma/KWin extensions).

use std::collections::BTreeMap;

use crate::MAX_WL_OBJECTS;
use crate::error::WaylandError;

/// Maximum number of simultaneously advertised globals.
pub const MAX_WL_GLOBALS: usize = 64;

/// Reserved `wl_display` object ID on every Wayland connection.
pub const WL_DISPLAY_ID: u32 = 1;

/// First object ID reserved for server-allocated objects (`new_id` events).
pub const MIN_SERVER_OBJECT_ID: u32 = 0xFF00_0000;

/// Supported Wayland protocol interfaces.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum WlInterface {
    /// Core `wl_display` singleton.
    WlDisplay,
    /// Core `wl_registry`.
    WlRegistry,
    /// Core `wl_callback`.
    WlCallback,
    /// Core `wl_compositor`.
    WlCompositor,
    /// Core `wl_shm_pool`.
    WlShmPool,
    /// Core `wl_shm`.
    WlShm,
    /// Core `wl_buffer`.
    WlBuffer,
    /// Core `wl_data_offer`.
    WlDataOffer,
    /// Core `wl_data_source`.
    WlDataSource,
    /// Core `wl_data_device`.
    WlDataDevice,
    /// Core `wl_data_device_manager`.
    WlDataDeviceManager,
    /// Core `wl_surface`.
    WlSurface,
    /// Core `wl_seat`.
    WlSeat,
    /// Core `wl_pointer`.
    WlPointer,
    /// Core `wl_keyboard`.
    WlKeyboard,
    /// Core `wl_touch`.
    WlTouch,
    /// Core `wl_output`.
    WlOutput,
    /// Core `wl_region`.
    WlRegion,
    /// Core `wl_subcompositor`.
    WlSubcompositor,
    /// Core `wl_subsurface`.
    WlSubsurface,
    /// `xdg_wm_base`.
    XdgWmBase,
    /// `xdg_positioner`.
    XdgPositioner,
    /// `xdg_surface`.
    XdgSurface,
    /// `xdg_toplevel`.
    XdgToplevel,
    /// `xdg_popup`.
    XdgPopup,
    /// `zwp_linux_dmabuf_v1`.
    ZwpLinuxDmabufV1,
    /// `wp_presentation`.
    WpPresentation,
    /// `wp_tearing_control_v1`.
    WpTearingControlV1,
    /// `wp_fractional_scale_v1`.
    WpFractionalScaleV1,
    /// `wp_color_management_v1`.
    WpColorManagementV1,
    /// `ext_session_lock_v1`.
    ExtSessionLockV1,
    /// `zwlr_layer_shell_v1`.
    ZwlrLayerShellV1,
    /// `org_kde_plasma_shell`.
    OrgKdePlasmaShell,
    /// `org_kde_kwin_server_decoration_manager`.
    OrgKdeKwinServerDecorationManager,
}

impl WlInterface {
    /// Canonical Wayland protocol interface name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WlDisplay => "wl_display",
            Self::WlRegistry => "wl_registry",
            Self::WlCallback => "wl_callback",
            Self::WlCompositor => "wl_compositor",
            Self::WlShmPool => "wl_shm_pool",
            Self::WlShm => "wl_shm",
            Self::WlBuffer => "wl_buffer",
            Self::WlDataOffer => "wl_data_offer",
            Self::WlDataSource => "wl_data_source",
            Self::WlDataDevice => "wl_data_device",
            Self::WlDataDeviceManager => "wl_data_device_manager",
            Self::WlSurface => "wl_surface",
            Self::WlSeat => "wl_seat",
            Self::WlPointer => "wl_pointer",
            Self::WlKeyboard => "wl_keyboard",
            Self::WlTouch => "wl_touch",
            Self::WlOutput => "wl_output",
            Self::WlRegion => "wl_region",
            Self::WlSubcompositor => "wl_subcompositor",
            Self::WlSubsurface => "wl_subsurface",
            Self::XdgWmBase => "xdg_wm_base",
            Self::XdgPositioner => "xdg_positioner",
            Self::XdgSurface => "xdg_surface",
            Self::XdgToplevel => "xdg_toplevel",
            Self::XdgPopup => "xdg_popup",
            Self::ZwpLinuxDmabufV1 => "zwp_linux_dmabuf_v1",
            Self::WpPresentation => "wp_presentation",
            Self::WpTearingControlV1 => "wp_tearing_control_v1",
            Self::WpFractionalScaleV1 => "wp_fractional_scale_v1",
            Self::WpColorManagementV1 => "wp_color_management_v1",
            Self::ExtSessionLockV1 => "ext_session_lock_v1",
            Self::ZwlrLayerShellV1 => "zwlr_layer_shell_v1",
            Self::OrgKdePlasmaShell => "org_kde_plasma_shell",
            Self::OrgKdeKwinServerDecorationManager => "org_kde_kwin_server_decoration_manager",
        }
    }

    /// Resolve an interface from its canonical protocol name.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "wl_display" => Some(Self::WlDisplay),
            "wl_registry" => Some(Self::WlRegistry),
            "wl_callback" => Some(Self::WlCallback),
            "wl_compositor" => Some(Self::WlCompositor),
            "wl_shm_pool" => Some(Self::WlShmPool),
            "wl_shm" => Some(Self::WlShm),
            "wl_buffer" => Some(Self::WlBuffer),
            "wl_data_offer" => Some(Self::WlDataOffer),
            "wl_data_source" => Some(Self::WlDataSource),
            "wl_data_device" => Some(Self::WlDataDevice),
            "wl_data_device_manager" => Some(Self::WlDataDeviceManager),
            "wl_surface" => Some(Self::WlSurface),
            "wl_seat" => Some(Self::WlSeat),
            "wl_pointer" => Some(Self::WlPointer),
            "wl_keyboard" => Some(Self::WlKeyboard),
            "wl_touch" => Some(Self::WlTouch),
            "wl_output" => Some(Self::WlOutput),
            "wl_region" => Some(Self::WlRegion),
            "wl_subcompositor" => Some(Self::WlSubcompositor),
            "wl_subsurface" => Some(Self::WlSubsurface),
            "xdg_wm_base" => Some(Self::XdgWmBase),
            "xdg_positioner" => Some(Self::XdgPositioner),
            "xdg_surface" => Some(Self::XdgSurface),
            "xdg_toplevel" => Some(Self::XdgToplevel),
            "xdg_popup" => Some(Self::XdgPopup),
            "zwp_linux_dmabuf_v1" => Some(Self::ZwpLinuxDmabufV1),
            "wp_presentation" => Some(Self::WpPresentation),
            "wp_tearing_control_v1" => Some(Self::WpTearingControlV1),
            "wp_fractional_scale_v1" => Some(Self::WpFractionalScaleV1),
            "wp_color_management_v1" => Some(Self::WpColorManagementV1),
            "ext_session_lock_v1" => Some(Self::ExtSessionLockV1),
            "zwlr_layer_shell_v1" => Some(Self::ZwlrLayerShellV1),
            "org_kde_plasma_shell" => Some(Self::OrgKdePlasmaShell),
            "org_kde_kwin_server_decoration_manager" => {
                Some(Self::OrgKdeKwinServerDecorationManager)
            }
            _ => None,
        }
    }

    /// Default maximum supported protocol version advertised by the compositor.
    #[must_use]
    pub const fn default_max_version(self) -> u32 {
        match self {
            Self::WlDisplay | Self::WlRegistry | Self::WlCallback | Self::WlBuffer => 1,
            Self::WlCompositor | Self::WlOutput => 6,
            Self::WlShmPool | Self::WlShm | Self::WlRegion | Self::WlSubcompositor => 1,
            Self::WlSubsurface => 1,
            Self::WlDataOffer | Self::WlDataSource | Self::WlDataDevice => 3,
            Self::WlDataDeviceManager => 3,
            Self::WlSurface => 6,
            Self::WlSeat | Self::WlPointer | Self::WlKeyboard | Self::WlTouch => 9,
            Self::XdgWmBase
            | Self::XdgPositioner
            | Self::XdgSurface
            | Self::XdgToplevel
            | Self::XdgPopup => 6,
            Self::ZwpLinuxDmabufV1 => 5,
            Self::WpPresentation => 2,
            Self::WpTearingControlV1 => 1,
            Self::WpFractionalScaleV1 => 1,
            Self::WpColorManagementV1 => 1,
            Self::ExtSessionLockV1 => 1,
            Self::ZwlrLayerShellV1 => 5,
            Self::OrgKdePlasmaShell => 8,
            Self::OrgKdeKwinServerDecorationManager => 1,
        }
    }
}

/// Default global interfaces advertised by a full-featured compositor.
pub const DEFAULT_GLOBALS: &[WlInterface] = &[
    WlInterface::WlCompositor,
    WlInterface::WlShm,
    WlInterface::WlDataDeviceManager,
    WlInterface::WlSubcompositor,
    WlInterface::WlSeat,
    WlInterface::WlOutput,
    WlInterface::XdgWmBase,
    WlInterface::ZwpLinuxDmabufV1,
    WlInterface::WpPresentation,
    WlInterface::WpTearingControlV1,
    WlInterface::WpFractionalScaleV1,
    WlInterface::WpColorManagementV1,
    WlInterface::ExtSessionLockV1,
    WlInterface::ZwlrLayerShellV1,
    WlInterface::OrgKdePlasmaShell,
    WlInterface::OrgKdeKwinServerDecorationManager,
];

/// Advertised global entry in `wl_registry`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GlobalEntry {
    /// Numeric global name announced by `wl_registry.global`.
    pub name: u32,
    /// Protocol interface.
    pub interface: WlInterface,
    /// Maximum supported protocol version.
    pub version: u32,
}

/// Live object tracked inside [`ObjectRegistry`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ObjectEntry {
    /// Numeric object ID.
    pub id: u32,
    /// Bound protocol interface.
    pub interface: WlInterface,
    /// Negotiated protocol version.
    pub version: u32,
    /// Global name from which this object was bound, if any.
    pub owner_global: Option<u32>,
}

/// Bounded per-connection Wayland global advertisement and object table.
#[derive(Clone, Debug)]
pub struct ObjectRegistry {
    globals: BTreeMap<u32, GlobalEntry>,
    objects: BTreeMap<u32, ObjectEntry>,
    next_global_name: u32,
    next_server_id: u32,
}

impl ObjectRegistry {
    /// Create a registry seeded with the reserved `wl_display` object at ID `1`.
    #[must_use]
    pub fn new() -> Self {
        let mut objects = BTreeMap::new();
        objects.insert(
            WL_DISPLAY_ID,
            ObjectEntry {
                id: WL_DISPLAY_ID,
                interface: WlInterface::WlDisplay,
                version: 1,
                owner_global: None,
            },
        );
        Self {
            globals: BTreeMap::new(),
            objects,
            next_global_name: 1,
            next_server_id: MIN_SERVER_OBJECT_ID,
        }
    }

    /// Create a registry advertising all [`DEFAULT_GLOBALS`] at their default versions.
    #[must_use]
    pub fn with_default_globals() -> Self {
        let mut reg = Self::new();
        for &iface in DEFAULT_GLOBALS {
            let _ = reg.advertise_global(iface, iface.default_max_version());
        }
        reg
    }

    /// Advertise a new global entry and return its numeric name.
    pub fn advertise_global(
        &mut self,
        interface: WlInterface,
        version: u32,
    ) -> Result<u32, WaylandError> {
        if self.globals.len() >= MAX_WL_GLOBALS {
            return Err(WaylandError::TooManyGlobals {
                limit: MAX_WL_GLOBALS,
            });
        }
        if version == 0 || version > interface.default_max_version() {
            return Err(WaylandError::VersionMismatch {
                interface: interface.as_str().to_string(),
                requested: version,
                max: interface.default_max_version(),
            });
        }
        let name = self.next_global_name;
        self.next_global_name = self.next_global_name.saturating_add(1);
        self.globals.insert(
            name,
            GlobalEntry {
                name,
                interface,
                version,
            },
        );
        Ok(name)
    }

    /// Remove a previously advertised global.
    pub fn remove_global(&mut self, name: u32) -> Result<GlobalEntry, WaylandError> {
        self.globals
            .remove(&name)
            .ok_or(WaylandError::GlobalNotFound(name))
    }

    /// Iterate over currently advertised globals in ascending numeric order.
    pub fn globals(&self) -> impl Iterator<Item = &GlobalEntry> {
        self.globals.values()
    }

    /// Number of live objects including `wl_display`.
    #[must_use]
    pub fn live_count(&self) -> usize {
        self.objects.len()
    }

    /// Return `true` when the live object table is at [`MAX_WL_OBJECTS`].
    #[must_use]
    pub fn is_full(&self) -> bool {
        self.objects.len() >= MAX_WL_OBJECTS
    }

    /// Look up a live object by numeric ID.
    #[must_use]
    pub fn get(&self, id: u32) -> Option<&ObjectEntry> {
        self.objects.get(&id)
    }

    /// Bind an advertised global to a caller-chosen client object ID.
    pub fn bind_global(
        &mut self,
        global_name: u32,
        new_id: u32,
        requested_version: u32,
    ) -> Result<ObjectEntry, WaylandError> {
        if new_id == 0 {
            return Err(WaylandError::ObjectIdZero);
        }
        let global = *self
            .globals
            .get(&global_name)
            .ok_or(WaylandError::GlobalNotFound(global_name))?;
        if requested_version == 0 || requested_version > global.version {
            return Err(WaylandError::VersionMismatch {
                interface: global.interface.as_str().to_string(),
                requested: requested_version,
                max: global.version,
            });
        }
        self.insert_inner(
            new_id,
            global.interface,
            requested_version,
            Some(global_name),
        )
    }

    /// Register a client-allocated object (e.g. `wl_surface`, `xdg_toplevel`).
    pub fn insert_object(
        &mut self,
        id: u32,
        interface: WlInterface,
        version: u32,
    ) -> Result<ObjectEntry, WaylandError> {
        if id == 0 {
            return Err(WaylandError::ObjectIdZero);
        }
        if version == 0 || version > interface.default_max_version() {
            return Err(WaylandError::VersionMismatch {
                interface: interface.as_str().to_string(),
                requested: version,
                max: interface.default_max_version(),
            });
        }
        self.insert_inner(id, interface, version, None)
    }

    /// Allocate and insert a new server-side object ID in `0xFF00_0000..=u32::MAX`.
    pub fn allocate_server_id(
        &mut self,
        interface: WlInterface,
        version: u32,
    ) -> Result<ObjectEntry, WaylandError> {
        if self.objects.len() >= MAX_WL_OBJECTS {
            return Err(WaylandError::RegistryFull {
                limit: MAX_WL_OBJECTS,
            });
        }
        if version == 0 || version > interface.default_max_version() {
            return Err(WaylandError::VersionMismatch {
                interface: interface.as_str().to_string(),
                requested: version,
                max: interface.default_max_version(),
            });
        }
        let mut candidate = self.next_server_id;
        let mut attempts = 0usize;
        while self.objects.contains_key(&candidate) && attempts < MAX_WL_OBJECTS {
            candidate = if candidate == u32::MAX {
                MIN_SERVER_OBJECT_ID
            } else {
                candidate + 1
            };
            attempts = attempts.saturating_add(1);
        }
        if self.objects.contains_key(&candidate) {
            return Err(WaylandError::RegistryFull {
                limit: MAX_WL_OBJECTS,
            });
        }
        self.next_server_id = if candidate == u32::MAX {
            MIN_SERVER_OBJECT_ID
        } else {
            candidate + 1
        };
        self.insert_inner(candidate, interface, version, None)
    }

    /// Destroy a live object ID (refuses destroying `wl_display` ID `1` or ID `0`).
    pub fn destroy(&mut self, id: u32) -> Result<ObjectEntry, WaylandError> {
        if id == 0 {
            return Err(WaylandError::ObjectIdZero);
        }
        if id == WL_DISPLAY_ID {
            return Err(WaylandError::UnknownObject(id));
        }
        self.objects
            .remove(&id)
            .ok_or(WaylandError::UnknownObject(id))
    }

    fn insert_inner(
        &mut self,
        id: u32,
        interface: WlInterface,
        version: u32,
        owner_global: Option<u32>,
    ) -> Result<ObjectEntry, WaylandError> {
        if self.objects.contains_key(&id) {
            return Err(WaylandError::ObjectAlreadyExists(id));
        }
        if self.objects.len() >= MAX_WL_OBJECTS {
            return Err(WaylandError::RegistryFull {
                limit: MAX_WL_OBJECTS,
            });
        }
        let entry = ObjectEntry {
            id,
            interface,
            version,
            owner_global,
        };
        self.objects.insert(id, entry);
        Ok(entry)
    }
}

impl Default for ObjectRegistry {
    fn default() -> Self {
        Self::new()
    }
}

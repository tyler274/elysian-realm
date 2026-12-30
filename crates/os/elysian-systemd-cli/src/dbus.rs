//! Clean-room D-Bus object-tree registry and dispatcher covering
//! `org.freedesktop.systemd1`, `login1`, `hostname1`, `timedate1`, and `resolve1`.

use elysian_sysdaemons::{is_valid_hostname, is_valid_timezone};
use elysian_systemd_client::{
    is_valid_bus_name, is_valid_interface, is_valid_member, is_valid_object_path,
};

use crate::cli::SystemState;

/// Canonical D-Bus interface for `systemd1`.
pub const SYSTEMD1_IFACE: &str = "org.freedesktop.systemd1.Manager";
/// Canonical D-Bus object path for `systemd1`.
pub const SYSTEMD1_PATH: &str = "/org/freedesktop/systemd1";
/// Canonical D-Bus interface for `login1`.
pub const LOGIN1_IFACE: &str = "org.freedesktop.login1.Manager";
/// Canonical D-Bus object path for `login1`.
pub const LOGIN1_PATH: &str = "/org/freedesktop/login1";
/// Canonical D-Bus interface for `hostname1`.
pub const HOSTNAMED_IFACE: &str = "org.freedesktop.hostname1";
/// Canonical D-Bus object path for `hostname1`.
pub const HOSTNAMED_PATH: &str = "/org/freedesktop/hostname1";
/// Canonical D-Bus interface for `timedate1`.
pub const TIMEDATE1_IFACE: &str = "org.freedesktop.timedate1";
/// Canonical D-Bus object path for `timedate1`.
pub const TIMEDATE1_PATH: &str = "/org/freedesktop/timedate1";
/// Canonical D-Bus interface for `resolve1`.
pub const RESOLVE1_IFACE: &str = "org.freedesktop.resolve1.Manager";
/// Canonical D-Bus object path for `resolve1`.
pub const RESOLVE1_PATH: &str = "/org/freedesktop/resolve1";

/// Standard D-Bus error: unknown object path.
pub const DBUS_ERR_UNKNOWN_OBJECT: &str = "org.freedesktop.DBus.Error.UnknownObject";
/// Standard D-Bus error: unknown interface.
pub const DBUS_ERR_UNKNOWN_INTERFACE: &str = "org.freedesktop.DBus.Error.UnknownInterface";
/// Standard D-Bus error: unknown method.
pub const DBUS_ERR_UNKNOWN_METHOD: &str = "org.freedesktop.DBus.Error.UnknownMethod";
/// Standard D-Bus error: invalid arguments.
pub const DBUS_ERR_INVALID_ARGS: &str = "org.freedesktop.DBus.Error.InvalidArgs";
/// Standard D-Bus error: access denied.
pub const DBUS_ERR_ACCESS_DENIED: &str = "org.freedesktop.DBus.Error.AccessDenied";

/// One validated D-Bus method invocation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DbusCall<'a> {
    /// Destination well-known bus name.
    pub destination: &'a str,
    /// Target object path.
    pub path: &'a str,
    /// Target interface name.
    pub interface: &'a str,
    /// Target member/method name.
    pub member: &'a str,
    /// Positional string arguments.
    pub args: &'a [&'a str],
}

/// D-Bus method reply or structured error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DbusReply {
    /// Method succeeded with string payload.
    Ok(String),
    /// Method failed with D-Bus error name and message.
    Err {
        /// Standard D-Bus error name.
        name: &'static str,
        /// Human-readable error detail.
        message: String,
    },
}

/// Pure-safe D-Bus object-tree dispatcher.
#[derive(Clone, Copy, Debug, Default)]
pub struct DbusDispatcher;

impl DbusDispatcher {
    /// Construct a new dispatcher.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// Dispatch a single validated [`DbusCall`] against `state`.
    pub fn call(&self, req: &DbusCall<'_>, state: &mut SystemState) -> DbusReply {
        if !is_valid_bus_name(req.destination)
            || !is_valid_object_path(req.path)
            || !is_valid_interface(req.interface)
            || !is_valid_member(req.member)
        {
            return DbusReply::Err {
                name: DBUS_ERR_INVALID_ARGS,
                message: "malformed D-Bus routing identifier".to_string(),
            };
        }
        let expected_dest = match req.path {
            SYSTEMD1_PATH => Some("org.freedesktop.systemd1"),
            LOGIN1_PATH => Some("org.freedesktop.login1"),
            HOSTNAMED_PATH => Some("org.freedesktop.hostname1"),
            TIMEDATE1_PATH => Some("org.freedesktop.timedate1"),
            RESOLVE1_PATH => Some("org.freedesktop.resolve1"),
            _ => None,
        };
        if let Some(owner) = expected_dest
            && req.destination != owner
        {
            return DbusReply::Err {
                name: DBUS_ERR_INVALID_ARGS,
                message: "destination does not match object path owner".to_string(),
            };
        }
        match req.path {
            SYSTEMD1_PATH => {
                if req.interface != SYSTEMD1_IFACE {
                    return unknown_iface();
                }
                match req.member {
                    "StartUnit" | "StopUnit" | "Reload" => {
                        if !state.caller_privileged {
                            return access_denied("privileged caller required");
                        }
                        if req.member == "Reload" {
                            state.daemon_generation = state.daemon_generation.saturating_add(1);
                            return DbusReply::Ok(state.daemon_generation.to_string());
                        }
                        let Some(&unit_name) = req.args.first() else {
                            return invalid_args("missing unit name");
                        };
                        let Some(u) = state.units.get_mut(unit_name) else {
                            return invalid_args("unknown unit");
                        };
                        u.active_state = if req.member == "StartUnit" {
                            "active"
                        } else {
                            "inactive"
                        };
                        DbusReply::Ok(format!("/org/freedesktop/systemd1/job/{}", u.reloads + 1))
                    }
                    "ListUnits" => {
                        let names: Vec<&str> = state.units.keys().map(String::as_str).collect();
                        DbusReply::Ok(names.join(","))
                    }
                    _ => unknown_method(),
                }
            }
            LOGIN1_PATH => {
                if req.interface != LOGIN1_IFACE {
                    return unknown_iface();
                }
                match req.member {
                    "ListSeats" => DbusReply::Ok("seat0".to_string()),
                    "TerminateSession" => {
                        let Some(id) = req.args.first().and_then(|s| s.parse::<u64>().ok()) else {
                            return invalid_args("invalid session id");
                        };
                        match state.logind.terminate_session(
                            id,
                            state.caller_uid,
                            state.caller_privileged,
                        ) {
                            Ok(()) => DbusReply::Ok("ok".to_string()),
                            Err(_) => DbusReply::Err {
                                name: DBUS_ERR_ACCESS_DENIED,
                                message: "terminate session denied or invalid".to_string(),
                            },
                        }
                    }
                    _ => unknown_method(),
                }
            }
            HOSTNAMED_PATH => {
                if req.interface != HOSTNAMED_IFACE {
                    return unknown_iface();
                }
                match req.member {
                    "GetHostname" => DbusReply::Ok(state.hostname.static_name.clone()),
                    "SetStaticHostname" => {
                        if !state.caller_privileged {
                            return access_denied("privileged caller required");
                        }
                        let Some(&name) = req.args.first() else {
                            return invalid_args("missing hostname");
                        };
                        if !is_valid_hostname(name) {
                            return invalid_args("invalid hostname");
                        }
                        state.hostname.static_name = name.to_string();
                        state.hostname.transient_name = name.to_string();
                        DbusReply::Ok("ok".to_string())
                    }
                    _ => unknown_method(),
                }
            }
            TIMEDATE1_PATH => {
                if req.interface != TIMEDATE1_IFACE {
                    return unknown_iface();
                }
                match req.member {
                    "GetTimezone" => DbusReply::Ok(state.timedate.timezone.clone()),
                    "SetTimezone" => {
                        if !state.caller_privileged {
                            return access_denied("privileged caller required");
                        }
                        let Some(&tz) = req.args.first() else {
                            return invalid_args("missing timezone");
                        };
                        if !is_valid_timezone(tz) {
                            return invalid_args("invalid timezone");
                        }
                        state.timedate.timezone = tz.to_string();
                        DbusReply::Ok("ok".to_string())
                    }
                    _ => unknown_method(),
                }
            }
            RESOLVE1_PATH => {
                if req.interface != RESOLVE1_IFACE {
                    return unknown_iface();
                }
                match req.member {
                    "ResolveHostname" => {
                        let Some(&name) = req.args.first() else {
                            return invalid_args("missing hostname");
                        };
                        if !is_valid_hostname(name) {
                            return invalid_args("invalid hostname");
                        }
                        match state.dns_cache.get(name, state.now_ms) {
                            Some(ip) => DbusReply::Ok(ip.to_string()),
                            None => invalid_args("not cached"),
                        }
                    }
                    "FlushCaches" => {
                        if !state.caller_privileged {
                            return access_denied("privileged caller required");
                        }
                        state.dns_cache = elysian_sysdaemons::DnsCache::new();
                        DbusReply::Ok("ok".to_string())
                    }
                    _ => unknown_method(),
                }
            }
            _ => DbusReply::Err {
                name: DBUS_ERR_UNKNOWN_OBJECT,
                message: format!("unknown object path: {}", req.path),
            },
        }
    }
}

fn unknown_iface() -> DbusReply {
    DbusReply::Err {
        name: DBUS_ERR_UNKNOWN_INTERFACE,
        message: "unknown interface".to_string(),
    }
}

fn unknown_method() -> DbusReply {
    DbusReply::Err {
        name: DBUS_ERR_UNKNOWN_METHOD,
        message: "unknown method".to_string(),
    }
}

fn invalid_args(msg: &str) -> DbusReply {
    DbusReply::Err {
        name: DBUS_ERR_INVALID_ARGS,
        message: msg.to_string(),
    }
}

fn access_denied(msg: &str) -> DbusReply {
    DbusReply::Err {
        name: DBUS_ERR_ACCESS_DENIED,
        message: msg.to_string(),
    }
}

//! Built-in hardware profiles for Elysian-Realm.

use crate::json::Value;
use std::collections::BTreeMap;

/// Summary metadata for a built-in hardware profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HardwareProfile {
    pub name: &'static str,
    pub description: &'static str,
    pub boot_topology: &'static str,
    pub swap_tier: &'static str,
    pub host_id: &'static str,
}

/// Available built-in profiles.
pub const PROFILES: &[HardwareProfile] = &[HardwareProfile {
    name: "cyrene",
    description: "AMD Zen 5 workstation: mirrored NVMe rpool (aes-256-gcm), separate agents pool, mirrored FAT32 Stage-1 ESPs, zswap + encrypted swap/scratch",
    boot_topology: "mirror (2x NVMe)",
    swap_tier: "zswap (zstd/zsmalloc, 25%) + dm-crypt partition swap + encrypted XFS build scratch",
    host_id: "69e5e3ea",
}];

/// Look up a built-in hardware profile by name.
pub fn find_profile(name: &str) -> Option<&'static HardwareProfile> {
    PROFILES.iter().find(|p| p.name == name)
}

/// Optional overrides when materializing the `cyrene` storage specification.
#[derive(Debug, Default, Clone)]
pub struct CyreneProfileOptions {
    pub boot_disks: Option<Vec<String>>,
    pub rpool_topology: Option<String>,
    pub include_bpool: bool,
    pub include_agents: Option<bool>,
    pub agents_disk: Option<String>,
    pub swap_disk: Option<String>,
    pub swap_backend: Option<String>,
    pub swap_encryption: Option<String>,
    pub key_file: Option<String>,
    pub root_key_location: Option<String>,
}

fn dataset(
    name: &str,
    mountpoint: &str,
    canmount: &str,
    props: &[(&str, &str)],
    legacy_mountpoint: Option<&str>,
    encryption: Option<Value>,
) -> Value {
    let mut map = BTreeMap::new();
    map.insert("name".into(), Value::str(name));
    map.insert("mountpoint".into(), Value::str(mountpoint));
    map.insert("canmount".into(), Value::str(canmount));
    if let Some(lmp) = legacy_mountpoint {
        map.insert("legacy_mountpoint".into(), Value::str(lmp));
    }
    if !props.is_empty() {
        let mut pmap = BTreeMap::new();
        for (k, v) in props {
            pmap.insert((*k).to_string(), Value::str(*v));
        }
        map.insert("properties".into(), Value::Object(pmap));
    }
    if let Some(enc) = encryption {
        map.insert("encryption".into(), enc);
    }
    Value::Object(map)
}

/// Build the reference `cyrene` declarative storage specification.
pub fn build_cyrene_spec(opts: &CyreneProfileOptions) -> Value {
    let topology = opts.rpool_topology.as_deref().unwrap_or("mirror");
    let default_disk_count = match topology {
        "single" => 1,
        "raidz1" => 3,
        "raidz2" => 4,
        "raidz3" => 5,
        _ => 2,
    };
    let rpool_disks = opts.boot_disks.clone().unwrap_or_else(|| {
        if default_disk_count == 2 {
            vec![
                "/dev/disk/by-id/nvme-CT4000P310SSD8-LEG1".into(),
                "/dev/disk/by-id/nvme-CT4000P310SSD8-LEG2".into(),
            ]
        } else {
            (1..=default_disk_count)
                .map(|i| format!("/dev/disk/by-id/nvme-CT4000P310SSD8-LEG{i}"))
                .collect()
        }
    });
    let resolved_topology = if opts.rpool_topology.is_some() {
        topology
    } else if rpool_disks.len() >= 2 {
        "mirror"
    } else {
        "single"
    };
    let include_agents = opts.include_agents.unwrap_or(true);
    let agents_dev = opts
        .agents_disk
        .clone()
        .unwrap_or_else(|| "/dev/disk/by-id/nvme-Samsung_SSD_980_PRO_2TB_S6B0NL0TA08502B".into());
    let swap_dev = opts
        .swap_disk
        .clone()
        .unwrap_or_else(|| "/dev/disk/by-id/nvme-Samsung_SSD_990_PRO_2TB_S73WNJ0TA08364H".into());
    let coda_key = opts
        .key_file
        .clone()
        .unwrap_or_else(|| "/etc/zfs/keys/agents-coda.key".into());
    let root_key_loc = opts
        .root_key_location
        .clone()
        .unwrap_or_else(|| "prompt".into());
    let root_keyformat = if root_key_loc.starts_with("file:///") {
        "raw"
    } else {
        "passphrase"
    };
    let backend = opts.swap_backend.as_deref().unwrap_or("partition");
    let enc_mode = opts.swap_encryption.as_deref().unwrap_or("dm-crypt");

    let esp_labels: Vec<Value> = (0..rpool_disks.len())
        .map(|i| {
            if i == 0 {
                Value::str("EFI")
            } else {
                Value::str(format!("EFI{}", i + 1))
            }
        })
        .collect();

    let swap_device = Value::obj([
        ("name", Value::str("swap")),
        ("backend", Value::str(backend)),
        ("encryption", Value::str(enc_mode)),
        (
            "device",
            if backend == "partition" {
                Value::str(swap_dev.clone())
            } else {
                Value::Null
            },
        ),
        (
            "disks",
            if backend == "mdadm-raid1" {
                Value::Array(rpool_disks.iter().map(Value::str).collect())
            } else {
                Value::Null
            },
        ),
        (
            "size_gib",
            Value::Int(if backend == "partition" { 512 } else { 64 }),
        ),
        ("sector_size", Value::Int(4096)),
        ("cipher", Value::str("aes-xts-plain64")),
        ("key_size", Value::Int(512)),
        ("discard", Value::Bool(true)),
        (
            "keylocation",
            Value::str(if enc_mode == "luks2" {
                "prompt"
            } else {
                "/dev/urandom"
            }),
        ),
    ]);

    let scratch = if backend == "partition" {
        Value::obj([
            ("name", Value::str("scratch")),
            ("device", Value::str(swap_dev)),
            ("mountpoint", Value::str("/nix/var/nix/builds")),
            ("fs_type", Value::str("xfs")),
            ("cipher", Value::str("aes-xts-plain64")),
            ("key_size", Value::Int(512)),
            ("sector_size", Value::Int(4096)),
            ("discard", Value::Bool(true)),
            (
                "mount_options",
                Value::Array(
                    [
                        "noatime",
                        "nodev",
                        "nosuid",
                        "logbsize=256k",
                        "x-systemd.requires=systemd-cryptsetup@scratch.service",
                        "X-mount.mkdir",
                    ]
                    .into_iter()
                    .map(Value::str)
                    .collect(),
                ),
            ),
        ])
    } else {
        Value::Null
    };

    let rpool_props = Value::obj([
        ("compression", Value::str("zstd")),
        ("atime", Value::str("off")),
        ("xattr", Value::str("sa")),
        ("acltype", Value::str("posix")),
    ]);

    let rpool = Value::obj([
        ("name", Value::str("rpool")),
        ("topology", Value::str(resolved_topology)),
        (
            "disks",
            Value::Array(rpool_disks.iter().map(Value::str).collect()),
        ),
        ("boot", Value::Bool(true)),
        ("post_boot_import", Value::Bool(false)),
        ("ashift", Value::Int(12)),
        ("autotrim", Value::str("on")),
        ("cachefile", Value::Null),
        ("properties", rpool_props.clone()),
        (
            "encryption",
            Value::obj([
                ("algorithm", Value::str("aes-256-gcm")),
                ("keyformat", Value::str(root_keyformat)),
                ("keylocation", Value::str(root_key_loc)),
            ]),
        ),
        (
            "datasets",
            Value::Array(vec![
                dataset("rpool/nixos", "none", "off", &[], None, None),
                dataset("rpool/nixos/root", "/", "noauto", &[], None, None),
                dataset("rpool/nixos/home", "/home", "off", &[], None, None),
                dataset(
                    "rpool/nixos/home/luluco",
                    "/home/luluco",
                    "noauto",
                    &[],
                    None,
                    None,
                ),
                dataset("rpool/nixos/var", "/var", "off", &[], None, None),
                dataset("rpool/nixos/var/lib", "/var/lib", "noauto", &[], None, None),
                dataset("rpool/nixos/var/log", "/var/log", "noauto", &[], None, None),
                dataset(
                    "rpool/nixos/tmp",
                    "legacy",
                    "on",
                    &[("com.sun:auto-snapshot", "false"), ("sync", "disabled")],
                    Some("/tmp"),
                    None,
                ),
                dataset(
                    "rpool/docker",
                    "legacy",
                    "on",
                    &[("com.sun:auto-snapshot", "false")],
                    Some("/var/lib/docker"),
                    None,
                ),
            ]),
        ),
    ]);

    let agents = Value::obj([
        ("name", Value::str("agents")),
        ("topology", Value::str("single")),
        ("disks", Value::Array(vec![Value::str(agents_dev)])),
        ("boot", Value::Bool(false)),
        ("post_boot_import", Value::Bool(true)),
        ("ashift", Value::Int(12)),
        ("autotrim", Value::str("on")),
        ("cachefile", Value::str("none")),
        ("properties", rpool_props),
        ("encryption", Value::Null),
        (
            "datasets",
            Value::Array(vec![
                dataset("agents/ccache", "/var/cache/ccache", "on", &[], None, None),
                dataset(
                    "agents/coda",
                    "none",
                    "off",
                    &[],
                    None,
                    Some(Value::obj([
                        ("algorithm", Value::str("aes-256-gcm")),
                        ("keyformat", Value::str("raw")),
                        ("keylocation", Value::str(format!("file://{coda_key}"))),
                    ])),
                ),
                dataset("agents/coda/src", "/agents/coda/src", "on", &[], None, None),
                dataset(
                    "agents/coda/build",
                    "/agents/coda/build",
                    "on",
                    &[],
                    None,
                    None,
                ),
                dataset("agents/coda/ci", "/agents/coda/ci", "on", &[], None, None),
                dataset(
                    "agents/coda/host",
                    "/agents/coda/host",
                    "on",
                    &[],
                    None,
                    None,
                ),
            ]),
        ),
    ]);

    let mut pools = Vec::new();
    if opts.include_bpool {
        // Optional unencrypted Boot-on-ZFS pool sharing the boot disks (role = "bpool").
        let bpool_topology = if rpool_disks.len() >= 2 {
            "mirror"
        } else {
            "single"
        };
        let bpool = Value::obj([
            ("name", Value::str("bpool")),
            ("role", Value::str("bpool")),
            ("topology", Value::str(bpool_topology)),
            (
                "disks",
                Value::Array(rpool_disks.iter().map(Value::str).collect()),
            ),
            ("boot", Value::Bool(false)),
            ("post_boot_import", Value::Bool(false)),
            ("ashift", Value::Int(12)),
            ("autotrim", Value::str("on")),
            ("cachefile", Value::Null),
            (
                "properties",
                Value::obj([
                    ("compression", Value::str("lz4")),
                    ("atime", Value::str("off")),
                    ("normalization", Value::str("formD")),
                ]),
            ),
            ("encryption", Value::Null),
            (
                "datasets",
                Value::Array(vec![dataset("bpool/BOOT", "none", "off", &[], None, None)]),
            ),
        ]);
        pools.push(bpool);
    }
    pools.push(rpool);
    if include_agents {
        pools.push(agents);
    }

    Value::obj([
        ("schema_version", Value::Int(1)),
        ("profile", Value::str("cyrene")),
        ("host_id", Value::str("69e5e3ea")),
        (
            "esp",
            Value::obj([
                ("size_mib", Value::Int(1024)),
                ("mountpoint", Value::str("/boot")),
                ("labels", Value::Array(esp_labels)),
                ("sprout_stage1", Value::Bool(true)),
            ]),
        ),
        ("pools", Value::Array(pools)),
        (
            "swap",
            Value::obj([
                (
                    "zswap",
                    Value::obj([
                        ("enable", Value::Bool(true)),
                        ("compressor", Value::str("zstd")),
                        ("zpool", Value::str("zsmalloc")),
                        ("maxPoolPercent", Value::Int(25)),
                    ]),
                ),
                (
                    "sysctl",
                    Value::obj([
                        ("vm.swappiness", Value::Int(10)),
                        ("vm.min_free_kbytes", Value::Int(2_097_152)),
                    ]),
                ),
                ("zfs_arc_max_bytes", Value::Int(17_179_869_184)),
                ("devices", Value::Array(vec![swap_device])),
            ]),
        ),
        ("scratch", scratch),
    ])
}

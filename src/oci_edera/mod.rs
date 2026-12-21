//! Edera-inspired pure-safe OCI layer streaming, runtime hooks, `virtiofsd`,
//! and GPU CDI injection modules (`Apache-2.0` design patterns).
//!
//! Zero `unsafe` code, zero external dependencies, zero temp-disk layer staging.

pub mod cdi;
pub mod hooks;
#[cfg(kani)]
pub mod kani_proofs;
pub mod stream;

#[cfg(test)]
mod tests {
    use crate::live_usb::Sha256;
    use crate::oci_edera::cdi::{
        CdiContainerInjection, CdiDeviceEntry, CdiDeviceKind, VirtiofsdCachePolicy,
        VirtiofsdConfig, VirtiofsdSandbox, is_allowed_cdi_host_path,
    };
    use crate::oci_edera::hooks::{HookStage, OciHook, plan_stage_hooks};
    use crate::oci_edera::stream::{
        LayerOutputTarget, LayerStreamBudget, SquashfsCompression, stream_oci_tar_layer,
        validate_link_target,
    };
    use std::io::Cursor;

    fn tar_header(name: &str, size: u64, typeflag: u8, linkname: &str) -> [u8; 512] {
        let mut h = [0u8; 512];
        h[..name.len()].copy_from_slice(name.as_bytes());
        let size_str = format!("{size:011o}\0");
        h[124..136].copy_from_slice(size_str.as_bytes());
        h[156] = typeflag;
        h[157..157 + linkname.len()].copy_from_slice(linkname.as_bytes());
        h[257..263].copy_from_slice(b"ustar\0");
        h
    }

    fn build_sample_tar() -> (Vec<u8>, String) {
        let mut buf = Vec::new();
        buf.extend_from_slice(&tar_header("usr/", 0, b'5', ""));
        let data = b"hello-elysia-oci";
        buf.extend_from_slice(&tar_header("usr/hello.txt", data.len() as u64, b'0', ""));
        buf.extend_from_slice(data);
        buf.resize(buf.len() + (512 - data.len()), 0);
        buf.extend_from_slice(&tar_header("usr/link", 0, b'2', "hello.txt"));
        buf.extend_from_slice(&tar_header("usr/.wh.old", 0, b'0', ""));
        buf.extend_from_slice(&tar_header("usr/.wh..wh..opq", 0, b'0', ""));
        buf.extend_from_slice(&[0u8; 1024]);
        let mut hasher = Sha256::new();
        hasher.update(&buf);
        (buf, format!("sha256:{}", hasher.finalize_hex()))
    }

    #[test]
    fn streams_tar_layer_verifies_digest_and_tracks_whiteouts() {
        let (tar, digest) = build_sample_tar();
        let target = LayerOutputTarget::ZfsSnapshot {
            pool: "tank".into(),
            dataset: "tank/oci/layer1".into(),
            snapshot_name: "v1".into(),
        };
        let manifest = stream_oci_tar_layer(
            &mut Cursor::new(&tar),
            &digest,
            &target,
            LayerStreamBudget::default(),
        )
        .expect("valid tar stream must pass");
        assert_eq!(manifest.temp_disk_bytes, 0);
        assert_eq!(manifest.entries, 5);
        assert_eq!(manifest.regular_files, 3);
        assert_eq!(manifest.directories, 1);
        assert_eq!(manifest.symlinks, 1);
        assert_eq!(manifest.whiteouts, 1);
        assert_eq!(manifest.opaque_dirs, 1);
        assert_eq!(manifest.digest, digest);

        // Wrong digest must fail closed.
        let bad_digest = format!("sha256:{}", "0".repeat(64));
        assert!(
            stream_oci_tar_layer(
                &mut Cursor::new(&tar),
                &bad_digest,
                &target,
                LayerStreamBudget::default()
            )
            .is_err()
        );

        // SquashFS output target validates extension.
        let sqsh = LayerOutputTarget::Squashfs {
            image_path: "/run/elysia/layer.sqsh".into(),
            compression: SquashfsCompression::Zstd,
        };
        assert!(sqsh.validate().is_ok());
        let bad_sqsh = LayerOutputTarget::Squashfs {
            image_path: "/run/elysia/layer.tar".into(),
            compression: SquashfsCompression::Zstd,
        };
        assert!(bad_sqsh.validate().is_err());
    }

    #[test]
    fn rejects_traversal_escaping_links_and_zip_bombs() {
        let mut bad_tar = Vec::new();
        bad_tar.extend_from_slice(&tar_header("../escape", 0, b'0', ""));
        bad_tar.extend_from_slice(&[0u8; 1024]);
        let mut h = Sha256::new();
        h.update(&bad_tar);
        let d = format!("sha256:{}", h.finalize_hex());
        let target = LayerOutputTarget::Squashfs {
            image_path: "/run/elysia/bad.sqsh".into(),
            compression: SquashfsCompression::Lz4,
        };
        assert!(
            stream_oci_tar_layer(
                &mut Cursor::new(&bad_tar),
                &d,
                &target,
                LayerStreamBudget::default()
            )
            .is_err()
        );

        assert!(validate_link_target("a/b/c", "../d", false).is_ok());
        assert!(validate_link_target("a/b", "../../../etc/shadow", false).is_err());
        assert!(validate_link_target("a/b", "/etc/shadow", false).is_err());
        assert!(validate_link_target("a/b", "../x", true).is_err());

        let (tar, digest) = build_sample_tar();
        let tiny_budget = LayerStreamBudget {
            max_compressed_bytes: 128,
            ..LayerStreamBudget::default()
        };
        assert!(
            stream_oci_tar_layer(&mut Cursor::new(&tar), &digest, &target, tiny_budget).is_err()
        );
    }

    #[test]
    fn styrolite_hooks_enforce_non_shell_scrubbed_env_and_timeout() {
        let ok = OciHook {
            stage: HookStage::CreateRuntime,
            path: "/nix/store/abc-elysia/bin/net-setup".into(),
            args: vec!["--ns".into(), "self".into()],
            env_keys: vec!["ELY_LOG".into()],
            timeout_secs: 10,
        };
        let plan = plan_stage_hooks(HookStage::CreateRuntime, std::slice::from_ref(&ok)).unwrap();
        assert_eq!(plan.len(), 1);
        assert!(plan[0].env_clear);
        assert_eq!(plan[0].argv[0], ok.path);

        let shell = OciHook {
            path: "/bin/sh".into(),
            ..ok.clone()
        };
        assert!(plan_stage_hooks(HookStage::CreateRuntime, &[shell]).is_err());

        let secret_env = OciHook {
            env_keys: vec!["PASSWORD".into()],
            ..ok.clone()
        };
        assert!(plan_stage_hooks(HookStage::CreateRuntime, &[secret_env]).is_err());

        let bad_timeout = OciHook {
            timeout_secs: 0,
            ..ok
        };
        assert!(plan_stage_hooks(HookStage::CreateRuntime, &[bad_timeout]).is_err());
    }

    #[test]
    fn virtiofsd_and_cdi_enforce_root_denylist_and_p2p_quarantine() {
        let cfg = VirtiofsdConfig {
            shared_dir: "/var/lib/elysia/ctr/c1/root".into(),
            socket_path: "/run/elysia/ctr/c1.virtiofs.sock".into(),
            sandbox: VirtiofsdSandbox::Namespace,
            cache: VirtiofsdCachePolicy::Auto,
            xattr: true,
            rlimit_nofile: 65_536,
            thread_pool_size: 4,
        };
        let argv = cfg.build_argv("/nix/store/v/bin/virtiofsd").unwrap();
        assert!(argv.iter().any(|a| a == "--sandbox=namespace"));
        assert!(argv.iter().any(|a| a == "--xattr"));

        let root_export = VirtiofsdConfig {
            shared_dir: "/".into(),
            ..cfg
        };
        assert!(root_export.validate().is_err());

        assert!(is_allowed_cdi_host_path("/dev/nvidia0"));
        assert!(is_allowed_cdi_host_path("/dev/dri/renderD128"));
        assert!(is_allowed_cdi_host_path("/dev/dma_heap/system"));
        assert!(!is_allowed_cdi_host_path("/dev/mem"));

        let inj = CdiContainerInjection {
            qualified_name: "nvidia.com/gpu=0".into(),
            bdf: "0000:01:00.0".into(),
            vram_cap_mib: 22_528,
            require_p2p: true,
            acs_enabled: true,
            iommu_strict: true,
            devices: vec![CdiDeviceEntry {
                kind: CdiDeviceKind::NvidiaGpu,
                host_path: "/dev/nvidia0".into(),
                container_path: "/dev/nvidia0".into(),
                read_only: false,
            }],
        };
        assert!(inj.to_json().is_ok());

        let unsafe_p2p = CdiContainerInjection {
            acs_enabled: false,
            ..inj.clone()
        };
        assert!(unsafe_p2p.validate().is_err());

        let bad_dev = CdiContainerInjection {
            devices: vec![CdiDeviceEntry {
                kind: CdiDeviceKind::NvidiaGpu,
                host_path: "/dev/kmem".into(),
                container_path: "/dev/kmem".into(),
                read_only: true,
            }],
            ..inj
        };
        assert!(bad_dev.validate().is_err());
    }
}

//! Live host zero-`libc` direct-syscall smoke tests (`DAB-3410`, M49.3).
//!
//! Invokes real Linux syscalls (`getpid`, `gettid`, `clock_gettime`,
//! `getrandom`, `openat2`, `pipe2`, `read`, `write`, `close`) through
//! `elysian_sys::arch` without linking `libc` syscall wrappers.

#[cfg(all(target_os = "linux", not(miri), not(kani)))]
mod linux_live {
    use elysian_sys::arch::{
        host_clock_gettime, host_getpid, host_getrandom, host_gettid, host_openat2, host_pipe2,
        host_read, host_write,
    };
    use elysian_sys::{
        AT_FDCWD, ClockId, ElysiaError, NSEC_PER_SEC, O_CLOEXEC, O_RDONLY, OpenHow, RESOLVE_BENEATH,
    };

    #[test]
    fn live_getpid_gettid_and_monotonic_clock() {
        let pid = host_getpid().expect("getpid");
        let tid = host_gettid().expect("gettid");
        assert!(pid > 0);
        assert!(tid > 0);
        assert_eq!(pid, std::process::id());

        let t1 = host_clock_gettime(ClockId::Monotonic).expect("clock_gettime 1");
        let t2 = host_clock_gettime(ClockId::Monotonic).expect("clock_gettime 2");
        assert!(t1.tv_sec >= 0 && (0..NSEC_PER_SEC).contains(&t1.tv_nsec));
        assert!(t2.tv_sec >= 0 && (0..NSEC_PER_SEC).contains(&t2.tv_nsec));
        assert!((t2.tv_sec, t2.tv_nsec) >= (t1.tv_sec, t1.tv_nsec));
    }

    #[test]
    fn live_getrandom_fills_entropy() {
        let mut buf = [0u8; 32];
        let n = host_getrandom(&mut buf, 0).expect("getrandom");
        assert_eq!(n, buf.len());
        assert!(buf.iter().any(|&b| b != 0));
    }

    #[test]
    fn live_pipe2_read_write_and_openat2_dev_null() {
        let (r, w) = host_pipe2(O_CLOEXEC as u32).expect("pipe2");
        let msg = b"elysian-zero-libc";
        assert_eq!(host_write(&w, msg).expect("write"), msg.len());
        let mut out = [0u8; 32];
        let n = host_read(&r, &mut out).expect("read");
        assert_eq!(&out[..n], msg);
        drop(w);
        drop(r);

        let how = OpenHow {
            flags: O_RDONLY | O_CLOEXEC,
            mode: 0,
            resolve: 0,
        };
        let null_fd = host_openat2(AT_FDCWD, "/dev/null", &how).expect("openat2 /dev/null");
        assert_eq!(host_read(&null_fd, &mut out).expect("read /dev/null"), 0);
        drop(null_fd);

        assert_eq!(
            host_openat2(AT_FDCWD, "/dev/nu\0ll", &how),
            Err(ElysiaError::einval())
        );
        let beneath = OpenHow {
            flags: O_RDONLY | O_CLOEXEC,
            mode: 0,
            resolve: RESOLVE_BENEATH,
        };
        assert!(host_openat2(AT_FDCWD, "/dev/null", &beneath).is_err());
    }
}

#[test]
fn pure_safe_validators_and_raii_fd_under_all_targets() {
    use elysian_sys::{
        EPOLL_CLOEXEC, ElysiaError, ElysiaNtsyncDesc, ElysiaVehDesc, Fd, MFD_CLOEXEC, O_CLOEXEC,
        O_RDONLY, OpenHow, RESOLVE_BENEATH, encode_cstr_path, errno_name,
        is_supported_netlink_proto, validate_epoll_flags, validate_getrandom_flags,
        validate_memfd_flags, validate_open_how, validate_pipe2_flags,
    };

    assert!(Fd::new(-1).is_err());
    let fd = Fd::new(7).unwrap();
    assert_eq!(fd.as_raw(), 7);
    let mut closed = None;
    fd.close_with(|raw| {
        closed = Some(raw);
        Ok::<(), ElysiaError>(())
    })
    .unwrap();
    assert_eq!(closed, Some(7));

    assert!(
        validate_open_how(&OpenHow {
            flags: O_RDONLY | O_CLOEXEC,
            mode: 0,
            resolve: RESOLVE_BENEATH,
        })
        .is_ok()
    );
    assert!(
        validate_open_how(&OpenHow {
            flags: u64::MAX,
            mode: 0,
            resolve: 0,
        })
        .is_err()
    );
    assert!(validate_pipe2_flags(O_CLOEXEC as u32).is_ok());
    assert!(validate_epoll_flags(EPOLL_CLOEXEC).is_ok());
    assert!(validate_memfd_flags(MFD_CLOEXEC).is_ok());
    assert!(validate_getrandom_flags(0).is_ok());
    assert!(validate_getrandom_flags(u32::MAX).is_err());
    assert!(is_supported_netlink_proto(0));
    assert!(is_supported_netlink_proto(15));
    assert!(!is_supported_netlink_proto(999));
    assert_eq!(errno_name(22), "EINVAL");
    assert!(ElysiaVehDesc::new(8, 0x1000, 0x2000).is_ok());
    assert!(ElysiaVehDesc::new(0, 0, 0).is_err());
    assert!(ElysiaNtsyncDesc::new(16, 1000, false).is_ok());
    assert!(ElysiaNtsyncDesc::new(65, 1000, false).is_err());

    let mut buf = [0u8; 16];
    let c = encode_cstr_path("/dev/null", &mut buf).unwrap();
    assert_eq!(c, b"/dev/null\0");
    assert!(encode_cstr_path("", &mut buf).is_err());
    assert!(encode_cstr_path("a\0b", &mut buf).is_err());
}

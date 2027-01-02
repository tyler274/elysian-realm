//! Hardened `elysian-udevd` daemon and offline coldplug/rules CLI.
//!
//! Wires `/sys` coldplug enumeration, declarative `.rules` evaluation, HWDB
//! modalias lookup, symlink-safe `/dev` symlink materialization, a hardened
//! Unix control socket (`PING`, `SETTLE`, `TRIGGER`, `INFO`, `SHUTDOWN`), and
//! bounded live Unix monitor fan-out emitting `libudev\0`-framed uevents.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(unix)]
mod unix_daemon {
    use std::collections::BTreeMap;
    use std::fs;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::os::unix::fs::{DirBuilderExt, FileTypeExt, PermissionsExt};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc::{self, SyncSender, TrySendError};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::Duration;

    use elysian_udevd::uevent::validate_devpath;
    use elysian_udevd::{
        AtomicUdevLatch, ColdplugEnumerator, DevnodePlan, HwdbStore, MAX_SUBSCRIBER_QUEUE,
        MAX_SUBSCRIBERS, MonitorFilter, RuleSet, UdevError, UdevMonitorHub, Uevent,
        apply_symlinks_under, load_hwdb_file, load_rules_dir, scan_sysfs_tree,
    };

    const MAX_UNIX_SOCKET_PATH_BYTES: usize = 107;
    const MAX_CTRL_LINE_BYTES: usize = 4_096;
    const SOCKET_IO_TIMEOUT: Duration = Duration::from_secs(2);
    const MONITOR_FILTER_TIMEOUT: Duration = Duration::from_millis(120);
    const ACCEPT_POLL_INTERVAL: Duration = Duration::from_millis(20);

    #[derive(Clone, Debug)]
    struct Config {
        sys_root: PathBuf,
        dev_root: PathBuf,
        rules_dir: Option<PathBuf>,
        hwdb_path: Option<PathBuf>,
        subsystem_hint: String,
        control_socket: PathBuf,
        monitor_socket: PathBuf,
        coldplug_once: bool,
        check_rules: bool,
        max_requests: Option<u64>,
    }

    impl Default for Config {
        fn default() -> Self {
            Self {
                sys_root: PathBuf::from("/sys"),
                dev_root: PathBuf::from("/dev"),
                rules_dir: None,
                hwdb_path: None,
                subsystem_hint: "device".to_string(),
                control_socket: PathBuf::from("/run/elysian-udevd/control.sock"),
                monitor_socket: PathBuf::from("/run/elysian-udevd/monitor.sock"),
                coldplug_once: false,
                check_rules: false,
                max_requests: None,
            }
        }
    }

    struct SocketGuard(PathBuf);

    impl Drop for SocketGuard {
        fn drop(&mut self) {
            if let Ok(meta) = fs::symlink_metadata(&self.0)
                && meta.file_type().is_socket()
            {
                let _ = fs::remove_file(&self.0);
            }
        }
    }

    struct ColdplugSummary {
        devices: usize,
        symlinks_planned: usize,
        symlinks_applied: usize,
        events: Vec<Uevent>,
        enumerator: ColdplugEnumerator,
    }

    struct DaemonState {
        enumerator: ColdplugEnumerator,
        rules: RuleSet,
        hwdb: HwdbStore,
        symlinks_planned: usize,
        hub: UdevMonitorHub,
        monitor_sinks: BTreeMap<u64, (MonitorFilter, SyncSender<Vec<u8>>)>,
        dropped_total: u64,
    }

    impl DaemonState {
        fn new(rules: RuleSet, hwdb: HwdbStore) -> Self {
            Self {
                enumerator: ColdplugEnumerator::new(),
                rules,
                hwdb,
                symlinks_planned: 0,
                hub: UdevMonitorHub::new(),
                monitor_sinks: BTreeMap::new(),
                dropped_total: 0,
            }
        }

        fn register_monitor(
            &mut self,
            filter: MonitorFilter,
        ) -> Result<(u64, mpsc::Receiver<Vec<u8>>), UdevError> {
            if self.monitor_sinks.len() >= MAX_SUBSCRIBERS {
                return Err(UdevError::LimitExceeded("too many monitor subscribers"));
            }
            let id = self.hub.subscribe(filter.clone())?;
            let (tx, rx) = mpsc::sync_channel(MAX_SUBSCRIBER_QUEUE);
            self.monitor_sinks.insert(id, (filter, tx));
            Ok((id, rx))
        }

        fn unregister_monitor(&mut self, id: u64) {
            self.monitor_sinks.remove(&id);
            let _ = self.hub.unsubscribe(id);
        }

        fn fanout_events(&mut self, events: &[Uevent]) -> (usize, usize) {
            let mut delivered = 0usize;
            let mut dropped = 0usize;
            let mut dead = Vec::new();
            for ev in events {
                let Ok(frame) = ev.encode_monitor() else {
                    continue;
                };
                for (&id, (filter, tx)) in &self.monitor_sinks {
                    if !filter.matches(ev) {
                        continue;
                    }
                    match tx.try_send(frame.clone()) {
                        Ok(()) => delivered += 1,
                        Err(TrySendError::Full(_)) => {
                            dropped += 1;
                            self.dropped_total = self.dropped_total.saturating_add(1);
                        }
                        Err(TrySendError::Disconnected(_)) => dead.push(id),
                    }
                }
            }
            for id in dead {
                self.unregister_monitor(id);
            }
            (delivered, dropped)
        }
    }

    fn print_usage() {
        eprintln!(
            "usage: elysian-udevd [options]\n\
             options:\n\
               --sys-root <path>        sysfs root directory (default: /sys)\n\
               --dev-root <path>        devtmpfs root directory (default: /dev)\n\
               --rules-dir <path>       directory of declarative .rules files\n\
               --hwdb <path>            declarative HWDB text file\n\
               --subsystem-hint <name>  fallback subsystem for sysfs scan (default: device)\n\
               --control-socket <path>  Unix control socket path\n\
               --monitor-socket <path>  Unix monitor fan-out socket path\n\
               --coldplug-once          enumerate, apply rules/HWDB/symlinks, exit\n\
               --check-rules            validate rules and optional HWDB, exit\n\
               --max-requests <N>       stop control loop after N handled requests\n\
               -h, --help               show this help text"
        );
    }

    fn next_arg(args: &[String], idx: &mut usize, flag: &str) -> Result<String, UdevError> {
        *idx += 1;
        let val = args
            .get(*idx)
            .ok_or(UdevError::InvalidRule("missing value for CLI flag"))?;
        if val.is_empty() || val.bytes().any(|b| b < 0x20 || b == 0x7f) {
            eprintln!("error: invalid value for {flag}");
            return Err(UdevError::InvalidPath("CLI flag value rejected"));
        }
        Ok(val.clone())
    }

    fn parse_args() -> Result<Option<Config>, UdevError> {
        let args: Vec<String> = std::env::args().skip(1).collect();
        let mut cfg = Config::default();
        let mut i = 0usize;
        while i < args.len() {
            match args[i].as_str() {
                "-h" | "--help" => {
                    print_usage();
                    return Ok(None);
                }
                "--sys-root" => {
                    cfg.sys_root = PathBuf::from(next_arg(&args, &mut i, "--sys-root")?)
                }
                "--dev-root" => {
                    cfg.dev_root = PathBuf::from(next_arg(&args, &mut i, "--dev-root")?)
                }
                "--rules-dir" => {
                    cfg.rules_dir = Some(PathBuf::from(next_arg(&args, &mut i, "--rules-dir")?));
                }
                "--hwdb" => {
                    cfg.hwdb_path = Some(PathBuf::from(next_arg(&args, &mut i, "--hwdb")?));
                }
                "--subsystem-hint" => {
                    cfg.subsystem_hint = next_arg(&args, &mut i, "--subsystem-hint")?;
                }
                "--control-socket" => {
                    cfg.control_socket =
                        PathBuf::from(next_arg(&args, &mut i, "--control-socket")?);
                }
                "--monitor-socket" => {
                    cfg.monitor_socket =
                        PathBuf::from(next_arg(&args, &mut i, "--monitor-socket")?);
                }
                "--coldplug-once" => cfg.coldplug_once = true,
                "--check-rules" => cfg.check_rules = true,
                "--max-requests" => {
                    let raw = next_arg(&args, &mut i, "--max-requests")?;
                    let parsed = raw
                        .parse::<u64>()
                        .map_err(|_| UdevError::InvalidRule("invalid --max-requests value"))?;
                    cfg.max_requests = Some(parsed);
                }
                other => {
                    eprintln!("error: unknown argument: {other}");
                    return Err(UdevError::InvalidRule("unknown CLI flag"));
                }
            }
            i += 1;
        }
        Ok(Some(cfg))
    }

    fn validate_unix_socket_path(path: &Path) -> Result<(), UdevError> {
        let raw = path
            .to_str()
            .ok_or(UdevError::InvalidPath("socket path must be valid UTF-8"))?;
        if raw.is_empty() || raw.len() > MAX_UNIX_SOCKET_PATH_BYTES {
            return Err(UdevError::InvalidPath("socket path exceeds sun_path limit"));
        }
        if !raw.starts_with('/') || raw.ends_with('/') {
            return Err(UdevError::InvalidPath(
                "socket path must be absolute without trailing '/'",
            ));
        }
        if raw.bytes().any(|b| b < 0x20 || b == 0x7f || b == b'\\') {
            return Err(UdevError::InvalidPath(
                "socket path contains forbidden byte",
            ));
        }
        for seg in raw[1..].split('/') {
            if seg.is_empty() || seg == "." || seg == ".." {
                return Err(UdevError::InvalidPath(
                    "socket path contains traversal segment",
                ));
            }
        }
        Ok(())
    }

    fn ensure_ancestors_not_symlink(path: &Path) -> Result<(), UdevError> {
        let mut cur = PathBuf::new();
        for comp in path.components() {
            cur.push(comp);
            match fs::symlink_metadata(&cur) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                        return Err(UdevError::InvalidPath(
                            "socket ancestor must be a real directory",
                        ));
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => break,
                Err(err) => return Err(UdevError::Io(err.to_string())),
            }
        }
        Ok(())
    }

    fn ensure_socket_parent_dir(parent: &Path) -> Result<(), UdevError> {
        ensure_ancestors_not_symlink(parent)?;
        match fs::symlink_metadata(parent) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(UdevError::InvalidPath(
                        "socket parent must be a real directory",
                    ));
                }
                let mode = meta.permissions().mode();
                if (mode & 0o007) != 0 {
                    return Err(UdevError::InvalidMode(mode & 0o7777));
                }
                Ok(())
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                if let Some(grandparent) = parent.parent()
                    && !grandparent.as_os_str().is_empty()
                    && fs::symlink_metadata(grandparent).is_err()
                {
                    ensure_socket_parent_dir(grandparent)?;
                }
                fs::DirBuilder::new()
                    .mode(0o700)
                    .create(parent)
                    .map_err(|e| UdevError::Io(e.to_string()))
            }
            Err(err) => Err(UdevError::Io(err.to_string())),
        }
    }

    fn bind_hardened_unix_socket(path: &Path) -> Result<(UnixListener, SocketGuard), UdevError> {
        validate_unix_socket_path(path)?;
        let parent = path
            .parent()
            .ok_or(UdevError::InvalidPath("socket path missing parent"))?;
        ensure_socket_parent_dir(parent)?;

        if let Ok(meta) = fs::symlink_metadata(path) {
            if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
                return Err(UdevError::Conflict(
                    "refusing to replace symlink or non-socket at socket path",
                ));
            }
            fs::remove_file(path).map_err(|e| UdevError::Io(e.to_string()))?;
        }

        let listener = UnixListener::bind(path).map_err(|e| UdevError::Io(e.to_string()))?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .map_err(|e| UdevError::Io(e.to_string()))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| UdevError::Io(e.to_string()))?;
        Ok((listener, SocketGuard(path.to_path_buf())))
    }

    fn load_rules_and_hwdb(cfg: &Config) -> Result<(RuleSet, HwdbStore), UdevError> {
        let rules = match &cfg.rules_dir {
            Some(dir) => load_rules_dir(dir)?,
            None => RuleSet::default(),
        };
        let hwdb = match &cfg.hwdb_path {
            Some(file) => load_hwdb_file(file)?,
            None => HwdbStore::new(),
        };
        Ok((rules, hwdb))
    }

    fn run_coldplug_pass(
        sys_root: &Path,
        dev_root: &Path,
        subsystem_hint: &str,
        rules: &RuleSet,
        hwdb: &HwdbStore,
        start_seq: u64,
        subsystem_filter: Option<&str>,
    ) -> Result<ColdplugSummary, UdevError> {
        let scanned = scan_sysfs_tree(sys_root, subsystem_hint)?;
        let mut enriched = ColdplugEnumerator::new();
        let mut plan = DevnodePlan::new();
        let mut events = Vec::new();
        let mut seq = start_seq;
        let mut matched_devices = 0usize;

        for mut dev in scanned.devices().cloned() {
            if let Some(want) = subsystem_filter
                && dev.subsystem != want
            {
                enriched.insert(dev)?;
                continue;
            }
            matched_devices += 1;
            let mut ev = dev.to_add_uevent(seq)?;
            seq = seq.saturating_add(1);

            if let Some(modalias) = dev
                .properties
                .get("MODALIAS")
                .or_else(|| dev.sysattrs.get("modalias"))
                .cloned()
            {
                let props = hwdb.lookup(&modalias)?;
                for (k, v) in props {
                    ev.set_property(k.clone(), v.clone())?;
                    dev.properties.insert(k, v);
                }
            }

            let outcome = rules.evaluate(&dev, &ev)?;
            for (k, v) in outcome.env {
                ev.set_property(k.clone(), v.clone())?;
                dev.properties.insert(k, v);
            }
            for tag in outcome.tags {
                ev.add_tag(&tag)?;
                if !dev.tags.iter().any(|t| t == &tag) {
                    dev.tags.push(tag);
                }
            }
            let target_rel = outcome
                .name
                .clone()
                .or_else(|| dev.devnode.clone())
                .map(|n| n.strip_prefix("/dev/").unwrap_or(&n).to_string());
            if let Some(target) = target_rel {
                dev.devnode = Some(target.clone());
                for link in outcome.symlinks {
                    plan.add_symlink(link.clone(), target.clone())?;
                    if !dev.devlinks.iter().any(|l| l == &link) {
                        dev.devlinks.push(link);
                    }
                }
                if let Some(label) = ev.properties.get("ID_FS_LABEL").cloned() {
                    let link = plan.add_disk_by_label(&label, &target)?;
                    if !dev.devlinks.iter().any(|l| l == &link) {
                        dev.devlinks.push(link);
                    }
                }
                if let Some(uuid) = ev.properties.get("ID_FS_UUID").cloned() {
                    let link = plan.add_disk_by_uuid(&uuid, &target)?;
                    if !dev.devlinks.iter().any(|l| l == &link) {
                        dev.devlinks.push(link);
                    }
                }
            }
            dev.initialized = true;
            enriched.insert(dev)?;
            events.push(ev);
        }

        let symlinks_planned = plan.symlink_count();
        let symlinks_applied = apply_symlinks_under(&plan, dev_root)?;
        Ok(ColdplugSummary {
            devices: matched_devices,
            symlinks_planned,
            symlinks_applied,
            events,
            enumerator: enriched,
        })
    }

    fn read_bounded_line(stream: &mut UnixStream, max_bytes: usize) -> Result<String, UdevError> {
        let mut line = String::new();
        let limit = (max_bytes as u64).saturating_add(1);
        let mut reader = BufReader::new(stream.by_ref().take(limit));
        let n = reader
            .read_line(&mut line)
            .map_err(|e| UdevError::Io(e.to_string()))?;
        if n == 0 {
            return Ok(String::new());
        }
        if line.len() > max_bytes {
            return Err(UdevError::LimitExceeded("control line too long"));
        }
        while line.ends_with(['\n', '\r']) {
            line.pop();
        }
        if line.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(UdevError::MalformedFrame(
                "control line contains control byte",
            ));
        }
        Ok(line)
    }

    fn parse_monitor_filter(line: &str) -> MonitorFilter {
        let mut filter = MonitorFilter::default();
        if let Some(rest) = line.strip_prefix("FILTER ") {
            let spec = rest.trim();
            if !spec.is_empty() {
                if let Some((sub, dt)) = spec.split_once(':') {
                    filter
                        .subsystem_devtype
                        .push((sub.to_string(), Some(dt.to_string())));
                } else {
                    filter.subsystem_devtype.push((spec.to_string(), None));
                }
            }
        } else if let Some(rest) = line.strip_prefix("FILTER_TAG ") {
            let tag = rest.trim();
            if !tag.is_empty() {
                filter.tags.push(tag.to_string());
            }
        }
        filter
    }

    fn handle_monitor_client(
        mut stream: UnixStream,
        state: Arc<Mutex<DaemonState>>,
        shutdown: Arc<AtomicBool>,
    ) {
        let _ = stream.set_nonblocking(false);
        let _ = stream.set_write_timeout(Some(SOCKET_IO_TIMEOUT));
        let _ = stream.set_read_timeout(Some(MONITOR_FILTER_TIMEOUT));
        let filter = match read_bounded_line(&mut stream, MAX_CTRL_LINE_BYTES) {
            Ok(line) if !line.is_empty() => parse_monitor_filter(&line),
            _ => MonitorFilter::default(),
        };
        let _ = stream.set_read_timeout(Some(SOCKET_IO_TIMEOUT));

        let reg = state
            .lock()
            .ok()
            .and_then(|mut s| s.register_monitor(filter).ok());
        let Some((sub_id, rx)) = reg else {
            return;
        };

        while !shutdown.load(Ordering::Acquire) {
            match rx.recv_timeout(ACCEPT_POLL_INTERVAL) {
                Ok(frame) => {
                    if stream.write_all(&frame).is_err() || stream.flush().is_err() {
                        break;
                    }
                }
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }

        if let Ok(mut s) = state.lock() {
            s.unregister_monitor(sub_id);
        }
    }

    fn handle_control_line(
        line: &str,
        cfg: &Config,
        state: &Arc<Mutex<DaemonState>>,
        latch: &Arc<AtomicUdevLatch>,
        shutdown: &Arc<AtomicBool>,
    ) -> String {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return "ERR EMPTY_COMMAND\n".to_string();
        }
        if trimmed == "PING" {
            return "OK PONG\n".to_string();
        }
        if trimmed == "SHUTDOWN" {
            shutdown.store(true, Ordering::Release);
            return "OK SHUTTING_DOWN\n".to_string();
        }
        if trimmed == "SETTLE" {
            let (seq, _running, faulted) = latch.snapshot();
            let Ok(guard) = state.lock() else {
                return "ERR LOCK_POISONED\n".to_string();
            };
            return format!(
                "OK SETTLED seq={seq} devices={} symlinks={} faulted={faulted}\n",
                guard.enumerator.len(),
                guard.symlinks_planned
            );
        }
        if trimmed == "INFO" {
            let (seq, _running, faulted) = latch.snapshot();
            let Ok(guard) = state.lock() else {
                return "ERR LOCK_POISONED\n".to_string();
            };
            return format!(
                "OK INFO devices={} rules={} hwdb={} symlinks={} subscribers={} dropped={} seq={seq} faulted={faulted}\n",
                guard.enumerator.len(),
                guard.rules.len(),
                guard.hwdb.len(),
                guard.symlinks_planned,
                guard.monitor_sinks.len(),
                guard.dropped_total
            );
        }
        if let Some(devpath) = trimmed.strip_prefix("INFO ") {
            let devpath = devpath.trim();
            if validate_devpath(devpath).is_err() {
                return "ERR INVALID_DEVPATH\n".to_string();
            }
            let Ok(guard) = state.lock() else {
                return "ERR LOCK_POISONED\n".to_string();
            };
            let Some(dev) = guard.enumerator.get(devpath) else {
                return "ERR NOT_FOUND\n".to_string();
            };
            let node = dev.devnode.as_deref().unwrap_or("-");
            let tags = if dev.tags.is_empty() {
                "-".to_string()
            } else {
                dev.tags.join(",")
            };
            return format!(
                "OK DEV devpath={} subsystem={} devnode={node} tags={tags}\n",
                dev.devpath, dev.subsystem
            );
        }
        if trimmed == "TRIGGER" || trimmed.starts_with("TRIGGER ") {
            let sub_filter = trimmed
                .strip_prefix("TRIGGER ")
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let start_seq = match latch.advance_seq() {
                Ok(seq) => seq,
                Err(_) => return "ERR FAULTED\n".to_string(),
            };
            let Ok(mut guard) = state.lock() else {
                return "ERR LOCK_POISONED\n".to_string();
            };
            let summary = match run_coldplug_pass(
                &cfg.sys_root,
                &cfg.dev_root,
                &cfg.subsystem_hint,
                &guard.rules,
                &guard.hwdb,
                start_seq,
                sub_filter,
            ) {
                Ok(s) => s,
                Err(err) => return format!("ERR {err}\n"),
            };
            guard.enumerator = summary.enumerator;
            guard.symlinks_planned = summary.symlinks_planned;
            let (delivered, dropped) = guard.fanout_events(&summary.events);
            return format!(
                "OK TRIGGERED count={} symlinks={} delivered={delivered} dropped={dropped}\n",
                summary.devices, summary.symlinks_applied
            );
        }
        "ERR UNKNOWN_COMMAND\n".to_string()
    }

    pub fn run() -> Result<(), UdevError> {
        let Some(cfg) = parse_args()? else {
            return Ok(());
        };
        let (rules, hwdb) = load_rules_and_hwdb(&cfg)?;

        if cfg.check_rules {
            println!("OK CHECK_RULES rules={} hwdb={}", rules.len(), hwdb.len());
            return Ok(());
        }

        if cfg.coldplug_once {
            let summary = run_coldplug_pass(
                &cfg.sys_root,
                &cfg.dev_root,
                &cfg.subsystem_hint,
                &rules,
                &hwdb,
                1,
                None,
            )?;
            println!(
                "OK COLDPLUG devices={} symlinks_planned={} symlinks_applied={}",
                summary.devices, summary.symlinks_planned, summary.symlinks_applied
            );
            return Ok(());
        }

        let latch = Arc::new(AtomicUdevLatch::new());
        let start_seq = latch.start()?;
        let initial = run_coldplug_pass(
            &cfg.sys_root,
            &cfg.dev_root,
            &cfg.subsystem_hint,
            &rules,
            &hwdb,
            start_seq,
            None,
        )?;

        let (ctrl_listener, _ctrl_guard) = bind_hardened_unix_socket(&cfg.control_socket)?;
        let (mon_listener, _mon_guard) = bind_hardened_unix_socket(&cfg.monitor_socket)?;

        let mut init_state = DaemonState::new(rules, hwdb);
        init_state.enumerator = initial.enumerator;
        init_state.symlinks_planned = initial.symlinks_planned;
        let state = Arc::new(Mutex::new(init_state));
        let shutdown = Arc::new(AtomicBool::new(false));

        let mon_state = Arc::clone(&state);
        let mon_shutdown = Arc::clone(&shutdown);
        let mon_thread = thread::spawn(move || {
            while !mon_shutdown.load(Ordering::Acquire) {
                match mon_listener.accept() {
                    Ok((stream, _)) => {
                        let st = Arc::clone(&mon_state);
                        let sd = Arc::clone(&mon_shutdown);
                        thread::spawn(move || handle_monitor_client(stream, st, sd));
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(ACCEPT_POLL_INTERVAL);
                    }
                    Err(_) => {
                        if mon_shutdown.load(Ordering::Acquire) {
                            break;
                        }
                        thread::sleep(ACCEPT_POLL_INTERVAL);
                    }
                }
            }
        });

        let mut handled = 0u64;
        while !shutdown.load(Ordering::Acquire) {
            if let Some(limit) = cfg.max_requests
                && handled >= limit
            {
                break;
            }
            match ctrl_listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(SOCKET_IO_TIMEOUT));
                    let _ = stream.set_write_timeout(Some(SOCKET_IO_TIMEOUT));
                    let reply = match read_bounded_line(&mut stream, MAX_CTRL_LINE_BYTES) {
                        Ok(line) => handle_control_line(&line, &cfg, &state, &latch, &shutdown),
                        Err(err) => format!("ERR {err}\n"),
                    };
                    let _ = stream.write_all(reply.as_bytes());
                    let _ = stream.flush();
                    handled = handled.saturating_add(1);
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(ACCEPT_POLL_INTERVAL);
                }
                Err(_) => {
                    if shutdown.load(Ordering::Acquire) {
                        break;
                    }
                    thread::sleep(ACCEPT_POLL_INTERVAL);
                }
            }
        }

        shutdown.store(true, Ordering::Release);
        let _ = mon_thread.join();
        Ok(())
    }
}

#[cfg(unix)]
fn main() -> std::process::ExitCode {
    match unix_daemon::run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("elysian-udevd: {err}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(not(unix))]
fn main() -> std::process::ExitCode {
    eprintln!("elysian-udevd: unix platform required");
    std::process::ExitCode::FAILURE
}

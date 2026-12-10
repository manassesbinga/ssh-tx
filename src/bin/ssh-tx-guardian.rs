#[cfg(target_os = "linux")]
mod unix_guardian {
    use ssh_tx::engine::{GuardianEngine, SystemOps};
    use ssh_tx::protocol::{
        parse_and_validate_request, read_framed_line_deadline, write_framed_line, Response,
        TxState, BRIDGE_EXE_PATH, MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES, SOCKET_DIR,
        SOCKET_IO_TIMEOUT_MS, SOCKET_PATH, STATE_DIR,
    };
    use ssh_tx::sshd::{
        authenticate_peer, ensure_dir_mode, lookup_user_ids, resolve_socket_target,
        set_path_mode_owner, LinuxSystemOps,
    };
    use ssh_tx::state::TargetRoots;
    use std::fs;
    use std::io;
    use std::os::unix::net::UnixListener;
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    fn init_state_dirs(state_dir: &Path) -> io::Result<()> {
        ensure_dir_mode(state_dir, 0o700, Some((0, 0)))?;
        ensure_dir_mode(&state_dir.join("tx"), 0o700, Some((0, 0)))?;
        ensure_dir_mode(&state_dir.join("history"), 0o700, Some((0, 0)))?;
        ensure_dir_mode(&state_dir.join("recovery"), 0o700, Some((0, 0)))?;
        Ok(())
    }

    fn apply_fault_injection_flags(engine: &mut GuardianEngine<LinuxSystemOps>) {
        #[cfg(feature = "fault-injection")]
        {
            if std::env::var("SSH_TX_FAULT_CORRUPT_SNAPSHOT").as_deref() == Ok("1") {
                engine.fault_corrupt_snapshot = true;
            }
            if let Ok(ms_str) = std::env::var("SSH_TX_FAULT_COMMIT_DELAY_MS") {
                if let Ok(ms) = ms_str.parse::<u64>() {
                    engine.fault_commit_delay_ms = Some(ms);
                }
            }
        }
        #[cfg(not(feature = "fault-injection"))]
        {
            let _ = engine;
        }
    }

    pub fn run_recover_on_boot() -> i32 {
        let state_dir = PathBuf::from(STATE_DIR);
        if !Path::new("/run/sshd").exists() {
            let _ = ensure_dir_mode(Path::new("/run/sshd"), 0o755, Some((0, 0)));
        }
        if let Err(e) = init_state_dirs(&state_dir) {
            eprintln!("init state dirs failed: {e}");
            return 1;
        }
        let ops = LinuxSystemOps;
        let lock = match ops.try_acquire_lock(&state_dir.join("lock")) {
            Ok(l) => l,
            Err(_) => {
                eprintln!("failed to acquire lock on boot");
                return 1;
            }
        };
        let mut engine = GuardianEngine::new_with_roots(state_dir, TargetRoots::production(), ops);
        engine.active_lock = Some(lock);
        match engine.recover_existing_state(true) {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("boot recovery failed: {e}");
                1
            }
        }
    }

    pub fn run_serve() -> i32 {
        unsafe {
            libc::umask(0o077);
        }
        let state_dir = PathBuf::from(STATE_DIR);
        let bridge_user = {
            #[cfg(feature = "fault-injection")]
            {
                std::env::var("SSH_TX_BRIDGE_USER").unwrap_or_else(|_| "sshtx".to_string())
            }
            #[cfg(not(feature = "fault-injection"))]
            {
                "sshtx".to_string()
            }
        };
        let (bridge_uid, bridge_gid) = match lookup_user_ids(&bridge_user) {
            Ok(ids) => ids,
            Err(_) => {
                eprintln!("bridge user '{bridge_user}' not found");
                return 1;
            }
        };

        if let Err(e) = init_state_dirs(&state_dir) {
            eprintln!("failed to initialize {STATE_DIR}: {e}");
            return 1;
        }
        if let Err(e) = ensure_dir_mode(Path::new(SOCKET_DIR), 0o710, Some((0, bridge_gid))) {
            eprintln!("failed to initialize {SOCKET_DIR}: {e}");
            return 1;
        }

        let mut engine =
            GuardianEngine::new_with_roots(state_dir, TargetRoots::production(), LinuxSystemOps);
        apply_fault_injection_flags(&mut engine);
        if let Err(e) = engine.recover_existing_state(false) {
            eprintln!("startup recovery note: {e}");
        }

        let shared = Arc::new(Mutex::new(engine));
        GuardianEngine::attach_watchdog(&shared);

        let sock_path = resolve_socket_target(SOCKET_PATH);
        let _ = fs::remove_file(&sock_path);
        let old_umask = unsafe { libc::umask(0o117) };
        let listener = UnixListener::bind(&sock_path);
        unsafe {
            libc::umask(old_umask);
        }
        let listener = match listener {
            Ok(l) => l,
            Err(e) => {
                eprintln!("failed to bind {SOCKET_PATH}: {e}");
                return 1;
            }
        };
        if let Err(e) = set_path_mode_owner(&sock_path, 0o660, (0, bridge_gid)) {
            eprintln!("failed to set socket permissions: {e}");
            return 1;
        }

        let expected_bridge_exe = {
            #[cfg(feature = "fault-injection")]
            {
                PathBuf::from(
                    std::env::var("SSH_TX_BRIDGE_EXE")
                        .unwrap_or_else(|_| BRIDGE_EXE_PATH.to_string()),
                )
            }
            #[cfg(not(feature = "fault-injection"))]
            {
                PathBuf::from(BRIDGE_EXE_PATH)
            }
        };
        let io_timeout = Some(Duration::from_millis(SOCKET_IO_TIMEOUT_MS));

        for incoming in listener.incoming() {
            let mut stream = match incoming {
                Ok(s) => s,
                Err(_) => continue,
            };
            let _ = stream.set_read_timeout(io_timeout);
            let _ = stream.set_write_timeout(io_timeout);

            let peer_session_id =
                match authenticate_peer(&stream, bridge_uid, bridge_gid, &expected_bridge_exe) {
                    Ok(id) => id,
                    Err(code) => {
                        let r = Response::err(
                            None,
                            None,
                            TxState::Idle,
                            false,
                            code,
                            "peer authentication failed.",
                        );
                        let _ =
                            write_framed_line(&mut stream, &r.to_json_line(), MAX_RESPONSE_BYTES);
                        continue;
                    }
                };

            let deadline = Instant::now() + Duration::from_millis(SOCKET_IO_TIMEOUT_MS);
            let line = match read_framed_line_deadline(&mut stream, MAX_REQUEST_BYTES, deadline) {
                Ok(l) => l,
                Err(code) => {
                    let r = Response::err(
                        None,
                        None,
                        TxState::Idle,
                        false,
                        code,
                        "invalid framed request.",
                    );
                    let _ = write_framed_line(&mut stream, &r.to_json_line(), MAX_RESPONSE_BYTES);
                    continue;
                }
            };

            let req = match parse_and_validate_request(&line) {
                Ok(r) => r,
                Err(code) => {
                    let r = Response::err(
                        None,
                        None,
                        TxState::Idle,
                        false,
                        code,
                        "JSON protocol validation failed.",
                    );
                    let _ = write_framed_line(&mut stream, &r.to_json_line(), MAX_RESPONSE_BYTES);
                    continue;
                }
            };

            let resp = GuardianEngine::handle_request(&shared, req, &peer_session_id);
            let _ = write_framed_line(&mut stream, &resp.to_json_line(), MAX_RESPONSE_BYTES);
        }
        0
    }

    /// Operator command for `RECOVERY_REQUIRED`: restores the preserved snapshot from
    /// `/var/lib/ssh-tx/recovery/<tx_id>/`, reloads the affected service, records the outcome
    /// and clears the fail-closed state. `--force` clears even without a usable snapshot.
    /// The guardian must be stopped first (it may still hold the transaction lock).
    pub fn run_resolve_recovery(force: bool) -> i32 {
        use ssh_tx::policy::validate_firewall_path_lexical;
        use ssh_tx::protocol::{ErrorCode, Resource};
        use ssh_tx::sshd::{reload_and_verify, run_sshd_test};
        use ssh_tx::state::{
            append_audit, archive_to_history, now_unix_ms, read_active_tx, read_runtime_snapshot,
            remove_active_tx, restore_from_manifest, verify_manifest_integrity, AuditRecord,
            HistoryRecord,
        };

        let state_dir = PathBuf::from(STATE_DIR);
        let ops = LinuxSystemOps;
        let _lock = match ops.try_acquire_lock(&state_dir.join("lock")) {
            Ok(l) => l,
            Err(_) => {
                eprintln!("transaction lock is held: run `systemctl stop ssh-tx-guardian` first.");
                return 1;
            }
        };
        let active = match read_active_tx(&state_dir) {
            Ok(Some(a)) => a,
            Ok(None) => {
                println!("nothing to recover: no active transaction.");
                return 0;
            }
            Err(e) => {
                if !force {
                    eprintln!("active.tx is unreadable ({e}); inspect {STATE_DIR} or re-run with --force.");
                    return 1;
                }
                let _ = remove_active_tx(&state_dir);
                println!("removed unreadable active.tx (--force).");
                return 0;
            }
        };
        if !matches!(
            active.state,
            TxState::RecoveryRequired | TxState::RollbackFailed
        ) {
            eprintln!(
                "transaction {} is in state {}; not a recovery case (start the guardian to let it resolve).",
                active.tx_id,
                active.state.as_str()
            );
            return 1;
        }

        let rec_dir = state_dir.join("recovery").join(&active.tx_id);
        let roots = TargetRoots::production();
        let restored = match verify_manifest_integrity(&rec_dir) {
            Ok(manifest) => match restore_from_manifest(&rec_dir, &roots, false) {
                Ok(()) => {
                    for f in &manifest.files {
                        println!("restored {}", f.path);
                    }
                    let service_ok = match active.resource {
                        Resource::Firewall => manifest
                            .files
                            .iter()
                            .find_map(|f| validate_firewall_path_lexical(&f.path).ok())
                            .is_none_or(|b| {
                                ssh_tx::firewall::restore(
                                    b,
                                    read_runtime_snapshot(&rec_dir).as_deref(),
                                )
                            }),
                        Resource::Sshd => {
                            run_sshd_test()
                                && reload_and_verify(
                                    active.activation_mode,
                                    &active.service_unit,
                                    active.socket_dropin_touched,
                                    true,
                                )
                        }
                        Resource::AuthorizedKeys => true,
                    };
                    if !service_ok {
                        eprintln!("files restored, but reloading the {} service failed; check it manually.", active.resource.as_str());
                    }
                    true
                }
                Err(code) => {
                    eprintln!("restore failed: {code}");
                    false
                }
            },
            Err(code) => {
                eprintln!("snapshot in {} is unusable: {code}", rec_dir.display());
                false
            }
        };
        if !restored && !force {
            eprintln!("nothing was cleared. Fix the files by hand, then re-run with --force.");
            return 1;
        }

        let _ = archive_to_history(
            &state_dir,
            HistoryRecord {
                seq: 0,
                tx_id: active.tx_id.clone(),
                state: TxState::RolledBack,
                service_health_ok: restored,
                ssh_access_verified: false,
                error_code: Some(ErrorCode::RecoveryRequired),
                finished_unix_ms: now_unix_ms(),
            },
        );
        let _ = append_audit(
            &state_dir,
            &AuditRecord {
                ts_unix_ms: now_unix_ms(),
                event: if restored {
                    "manual_recovery".into()
                } else {
                    "manual_recovery_forced".into()
                },
                tx_id: Some(active.tx_id.clone()),
                resource: Some(active.resource.as_str().into()),
                paths: Vec::new(),
                dry_run: false,
                initiator: Some("operator".into()),
                peer: None,
                ok: restored,
                state: TxState::RolledBack,
                error_code: Some(ErrorCode::RecoveryRequired),
            },
        );
        if let Err(e) = remove_active_tx(&state_dir) {
            eprintln!("failed to clear active.tx: {e}");
            return 1;
        }
        println!(
            "recovery resolved for tx {} (snapshot kept in {}). Start the guardian: systemctl start ssh-tx-guardian",
            active.tx_id,
            rec_dir.display()
        );
        0
    }

    /// Adds a client public key to `/home/sshtx/.ssh/authorized_keys` with the mandatory
    /// `restrict,command="/usr/local/bin/ssh-tx-bridge"` guard (used after .deb/.rpm install).
    pub fn run_authorize_key(pubkey_path: &str) -> i32 {
        use ssh_tx::policy::validate_authorized_keys_content;
        use ssh_tx::state::atomic_write_durable;

        let raw = match fs::read_to_string(pubkey_path) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("cannot read {pubkey_path}: {e}");
                return 1;
            }
        };
        let key = raw.trim();
        if key.lines().count() != 1 {
            eprintln!("{pubkey_path} must contain exactly one public key line.");
            return 1;
        }
        let line = format!("restrict,command=\"{BRIDGE_EXE_PATH}\" {key}\n");
        if validate_authorized_keys_content(&line, true).is_err() {
            eprintln!("{pubkey_path} is not a supported OpenSSH public key.");
            return 1;
        }
        let (uid, gid) = match lookup_user_ids("sshtx") {
            Ok(ids) => ids,
            Err(_) => {
                eprintln!(
                    "user 'sshtx' not found; install the package or run install-server.sh first."
                );
                return 1;
            }
        };
        let dot_ssh = Path::new("/home/sshtx/.ssh");
        if let Err(e) = ensure_dir_mode(dot_ssh, 0o700, Some((uid, gid))) {
            eprintln!("cannot prepare {}: {e}", dot_ssh.display());
            return 1;
        }
        let ak = dot_ssh.join("authorized_keys");
        let mut current = fs::read_to_string(&ak).unwrap_or_default();
        if current.lines().any(|l| l.trim() == line.trim()) {
            println!("key already authorized for sshtx.");
            return 0;
        }
        if !current.is_empty() && !current.ends_with('\n') {
            current.push('\n');
        }
        current.push_str(&line);
        if let Err(e) = atomic_write_durable(&ak, current.as_bytes(), Some(0o600), Some((uid, gid)))
        {
            eprintln!("cannot write {}: {e}", ak.display());
            return 1;
        }
        ssh_tx::firewall::selinux_relabel(&ak);
        println!("authorized key for sshtx (restricted to {BRIDGE_EXE_PATH}).");
        0
    }
}

fn main() {
    #[cfg(target_os = "linux")]
    {
        let args: Vec<String> = std::env::args().collect();
        let code = match args.get(1).map(String::as_str) {
            Some("--serve") if args.len() == 2 => unix_guardian::run_serve(),
            Some("--recover-on-boot") if args.len() == 2 => unix_guardian::run_recover_on_boot(),
            Some("--authorize-key") if args.len() == 3 => {
                unix_guardian::run_authorize_key(&args[2])
            }
            Some("--resolve-recovery") if args.len() == 2 => {
                unix_guardian::run_resolve_recovery(false)
            }
            Some("--resolve-recovery") if args.len() == 3 && args[2] == "--force" => {
                unix_guardian::run_resolve_recovery(true)
            }
            Some("--version") => {
                println!("ssh-tx-guardian {}", env!("CARGO_PKG_VERSION"));
                0
            }
            _ => {
                eprintln!(
                    "Usage: ssh-tx-guardian <--serve | --recover-on-boot | --authorize-key <pubkey.pub> | --resolve-recovery [--force] | --version>"
                );
                2
            }
        };
        std::process::exit(code);
    }

    #[cfg(not(target_os = "linux"))]
    {
        eprintln!("ssh-tx-guardian only runs on Linux.");
        std::process::exit(1);
    }
}

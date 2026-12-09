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
}

fn main() {
    #[cfg(target_os = "linux")]
    {
        let args: Vec<String> = std::env::args().collect();
        let code = match args.get(1).map(String::as_str) {
            Some("--serve") if args.len() == 2 => unix_guardian::run_serve(),
            Some("--recover-on-boot") if args.len() == 2 => unix_guardian::run_recover_on_boot(),
            _ => {
                eprintln!("Usage: ssh-tx-guardian <--serve | --recover-on-boot>");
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

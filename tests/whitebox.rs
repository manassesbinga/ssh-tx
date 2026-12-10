use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use serde_json::json;
use ssh_tx::engine::{GuardianEngine, LockGuard, SystemOps};
use ssh_tx::policy::{
    extract_port_directives, line_diff, lint_nft_content, lint_sshd_content,
    parse_proc_net_tcp_listening_ports, parse_proc_stat, parse_sshd_effective_ports,
    render_socket_port_dropin, validate_authorized_keys_content,
    validate_authorized_keys_path_lexical, validate_firewall_path_lexical,
    validate_sshd_path_lexical, FirewallBackend,
};
use ssh_tx::protocol::{
    constant_time_eq, decode_change_content, parse_and_validate_request, random_hex,
    read_framed_line, read_framed_line_deadline, sha256_hex, write_framed_line, ActivationMode,
    Change, ChangeAction, ErrorCode, InspectData, InspectFile, Request, Resource, TxState,
    MAX_DECODED_CONTENT_BYTES, MAX_HISTORY_FILES, MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES,
};
use ssh_tx::ssh_client::{
    build_ssh_args, build_ssh_args_with_alias, classify_ssh_stderr, HostProfile,
};
use ssh_tx::state::{
    archive_to_history, atomic_write_durable, collect_sshd_files, create_and_verify_snapshot,
    find_history, move_to_recovery, read_active_tx, resolve_target_path, restore_from_manifest,
    verify_manifest_integrity, ActiveTx, HistoryRecord, TargetRoots, WatchdogCoordinator,
};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

struct TempSandbox {
    root: PathBuf,
}

impl TempSandbox {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("ssh_tx_wb_{tag}_{}_{nanos}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        Self { root }
    }
}

impl Drop for TempSandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

struct MockLock(Arc<AtomicBool>);
impl LockGuard for MockLock {}
impl Drop for MockLock {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

#[derive(Clone)]
struct MockState {
    lock_held: Arc<AtomicBool>,
    lock_busy: Arc<AtomicBool>,
    path_fs_err: Arc<Mutex<Option<ErrorCode>>>,
    disk_space_ok: Arc<AtomicBool>,
    mode: Arc<Mutex<ActivationMode>>,
    sshd_test_results: Arc<Mutex<Vec<bool>>>,
    sshd_test_default: Arc<AtomicBool>,
    reload_results: Arc<Mutex<Vec<bool>>>,
    reload_default: Arc<AtomicBool>,
    reload_calls: Arc<AtomicUsize>,
    socket_dropin_reloads: Arc<AtomicUsize>,
    inspect_ok: Arc<AtomicBool>,
    etc_ssh_dir: Arc<Mutex<Option<PathBuf>>>,
    fw_validate_ok: Arc<AtomicBool>,
    fw_apply_ok: Arc<AtomicBool>,
    fw_conflict: Arc<Mutex<Option<String>>>,
    fw_restores: Arc<Mutex<Vec<Option<Vec<u8>>>>>,
    fw_applies: Arc<AtomicUsize>,
}

impl Default for MockState {
    fn default() -> Self {
        Self {
            lock_held: Arc::new(AtomicBool::new(false)),
            lock_busy: Arc::new(AtomicBool::new(false)),
            path_fs_err: Arc::new(Mutex::new(None)),
            disk_space_ok: Arc::new(AtomicBool::new(true)),
            mode: Arc::new(Mutex::new(ActivationMode::Socket)),
            sshd_test_results: Arc::new(Mutex::new(Vec::new())),
            sshd_test_default: Arc::new(AtomicBool::new(true)),
            reload_results: Arc::new(Mutex::new(Vec::new())),
            reload_default: Arc::new(AtomicBool::new(true)),
            reload_calls: Arc::new(AtomicUsize::new(0)),
            socket_dropin_reloads: Arc::new(AtomicUsize::new(0)),
            inspect_ok: Arc::new(AtomicBool::new(true)),
            etc_ssh_dir: Arc::new(Mutex::new(None)),
            fw_validate_ok: Arc::new(AtomicBool::new(true)),
            fw_apply_ok: Arc::new(AtomicBool::new(true)),
            fw_conflict: Arc::new(Mutex::new(None)),
            fw_restores: Arc::new(Mutex::new(Vec::new())),
            fw_applies: Arc::new(AtomicUsize::new(0)),
        }
    }
}

const MOCK_LIVE_RULESET: &[u8] = b"table inet filter {\n\tchain input { type filter hook input priority 0; policy accept; }\n}\n";

struct MockSystemOps {
    st: MockState,
}

impl SystemOps for MockSystemOps {
    fn try_acquire_lock(&self, _lock_path: &Path) -> Result<Box<dyn LockGuard>, ErrorCode> {
        if self.st.lock_busy.load(Ordering::SeqCst)
            || self
                .st
                .lock_held
                .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                .is_err()
        {
            return Err(ErrorCode::TxLocked);
        }
        Ok(Box::new(MockLock(Arc::clone(&self.st.lock_held))))
    }

    fn validate_path_fs(&self, roots: &TargetRoots, logical_path: &str) -> Result<(), ErrorCode> {
        if let Some(err) = *self.st.path_fs_err.lock().unwrap() {
            return Err(err);
        }
        let target = resolve_target_path(roots, logical_path)?;
        if let Ok(meta) = fs::symlink_metadata(&target) {
            if meta.file_type().is_symlink() {
                return Err(ErrorCode::SymlinkDetected);
            }
            if !meta.file_type().is_file() {
                return Err(ErrorCode::PathForbidden);
            }
        }
        Ok(())
    }

    fn lookup_user_owner(&self, username: &str) -> Result<(u32, u32), ErrorCode> {
        match username {
            "root" => Ok((0, 0)),
            "sshtx" => Ok((999, 999)),
            "linux" | "ops" => Ok((1000, 1000)),
            _ => Err(ErrorCode::PathForbidden),
        }
    }

    fn check_disk_space(&self, _state_dir: &Path, _snapshot_bytes: u64) -> Result<(), ErrorCode> {
        if self.st.disk_space_ok.load(Ordering::SeqCst) {
            Ok(())
        } else {
            Err(ErrorCode::InsufficientDiskSpace)
        }
    }

    fn detect_activation_mode(&self) -> (ActivationMode, String) {
        let mode = *self.st.mode.lock().unwrap();
        let unit = match mode {
            ActivationMode::Socket => "ssh.socket",
            ActivationMode::Service => "ssh.service",
        };
        (mode, unit.to_string())
    }

    fn effective_ports(&self) -> Vec<u16> {
        let Some(ref dir) = *self.st.etc_ssh_dir.lock().unwrap() else {
            return vec![22];
        };
        let mut ports = Vec::new();
        if let Ok(files) = collect_sshd_files(dir) {
            // In OpenSSH, drop-ins are included first, then main sshd_config; test non-22 override precedence simply.
            for (logical, path) in files.iter().rev() {
                let _ = logical;
                if let Ok(text) = fs::read_to_string(path) {
                    for p_str in extract_port_directives(&text) {
                        if let Ok(p) = p_str.parse::<u16>() {
                            if p != 22 && !ports.contains(&p) {
                                ports.push(p);
                            }
                        }
                    }
                }
            }
        }
        if ports.is_empty() {
            vec![22]
        } else {
            ports
        }
    }

    fn sshd_test(&self) -> bool {
        let mut q = self.st.sshd_test_results.lock().unwrap();
        if !q.is_empty() {
            q.remove(0)
        } else {
            self.st.sshd_test_default.load(Ordering::SeqCst)
        }
    }

    fn reload_and_verify(
        &self,
        _mode: ActivationMode,
        _unit: &str,
        socket_dropin_changed: bool,
        _allow_restart_fallback: bool,
    ) -> bool {
        self.st.reload_calls.fetch_add(1, Ordering::SeqCst);
        if socket_dropin_changed {
            self.st.socket_dropin_reloads.fetch_add(1, Ordering::SeqCst);
        }
        let mut q = self.st.reload_results.lock().unwrap();
        if !q.is_empty() {
            q.remove(0)
        } else {
            self.st.reload_default.load(Ordering::SeqCst)
        }
    }

    fn inspect_sshd(&self, roots: &TargetRoots) -> io::Result<InspectData> {
        if !self.st.inspect_ok.load(Ordering::SeqCst) {
            return Err(io::Error::other("simulated inspect IO error"));
        }
        let (mode, unit) = self.detect_activation_mode();
        let valid = self.st.sshd_test_default.load(Ordering::SeqCst);
        let main_path = roots.etc_ssh_dir.join("sshd_config");
        let files = vec![InspectFile {
            path: "/etc/ssh/sshd_config".to_string(),
            present: main_path.exists(),
            sha256: fs::read(&main_path).ok().map(|b| sha256_hex(&b)),
            mode: if main_path.exists() {
                Some("0644".to_string())
            } else {
                None
            },
        }];
        Ok(InspectData {
            activation_mode: mode,
            service_unit: unit,
            config_valid: valid,
            effective_ports: Some(self.effective_ports()),
            backend: None,
            files,
        })
    }

    fn firewall_conflict(&self, _backend: FirewallBackend) -> Option<String> {
        self.st.fw_conflict.lock().unwrap().clone()
    }

    fn firewall_runtime_snapshot(
        &self,
        backend: FirewallBackend,
    ) -> Result<Option<Vec<u8>>, ErrorCode> {
        Ok((backend == FirewallBackend::Nftables).then(|| MOCK_LIVE_RULESET.to_vec()))
    }

    fn firewall_validate(&self, _backend: FirewallBackend) -> bool {
        self.st.fw_validate_ok.load(Ordering::SeqCst)
    }

    fn firewall_apply(&self, _backend: FirewallBackend) -> bool {
        self.st.fw_applies.fetch_add(1, Ordering::SeqCst);
        self.st.fw_apply_ok.load(Ordering::SeqCst)
    }

    fn firewall_restore(&self, _backend: FirewallBackend, runtime: Option<&[u8]>) -> bool {
        self.st
            .fw_restores
            .lock()
            .unwrap()
            .push(runtime.map(<[u8]>::to_vec));
        true
    }

    fn inspect_authorized_keys(
        &self,
        roots: &TargetRoots,
        target_user: &str,
    ) -> Result<InspectData, ErrorCode> {
        let logical = if target_user == "root" {
            "/root/.ssh/authorized_keys".to_string()
        } else {
            format!("/home/{target_user}/.ssh/authorized_keys")
        };
        let target = resolve_target_path(roots, &logical)?;
        let (mode, unit) = self.detect_activation_mode();
        let bytes = fs::read(&target).ok();
        let valid = bytes
            .as_deref()
            .and_then(|b| std::str::from_utf8(b).ok())
            .is_some_and(|s| validate_authorized_keys_content(s, target_user == "sshtx").is_ok());
        Ok(InspectData {
            activation_mode: mode,
            service_unit: unit,
            config_valid: valid,
            effective_ports: None,
            backend: None,
            files: vec![InspectFile {
                path: logical,
                present: bytes.is_some(),
                sha256: bytes.as_deref().map(sha256_hex),
                mode: if bytes.is_some() {
                    Some("0600".to_string())
                } else {
                    None
                },
            }],
        })
    }
}

fn new_test_engine(sb: &TempSandbox) -> (Arc<Mutex<GuardianEngine<MockSystemOps>>>, MockState) {
    let state_dir = sb.root.join("state");
    let etc_ssh = sb.root.join("etc_ssh");
    fs::create_dir_all(state_dir.join("tx")).unwrap();
    fs::create_dir_all(state_dir.join("history")).unwrap();
    fs::create_dir_all(state_dir.join("recovery")).unwrap();
    fs::create_dir_all(etc_ssh.join("sshd_config.d")).unwrap();
    fs::create_dir_all(sb.root.join("systemd_socket_d")).unwrap();
    fs::create_dir_all(sb.root.join("fs_root/home/sshtx/.ssh")).unwrap();
    fs::write(
        etc_ssh.join("sshd_config"),
        b"Port 22\nPasswordAuthentication no\n",
    )
    .unwrap();

    let st = MockState::default();
    *st.etc_ssh_dir.lock().unwrap() = Some(etc_ssh.clone());
    let engine = GuardianEngine::new(state_dir, etc_ssh, MockSystemOps { st: st.clone() });
    let shared = Arc::new(Mutex::new(engine));
    (shared, st)
}

fn make_write_apply(tx_id: &str, path: &str, content: &[u8], expected: Option<String>) -> Request {
    Request::Apply {
        version: 1,
        resource: ssh_tx::protocol::Resource::Sshd,
        tx_id: tx_id.to_string(),
        timeout_seconds: 30,
        reload_service: true,
        dry_run: false,
        initiator: None,
        changes: vec![Change {
            path: path.to_string(),
            action: ChangeAction::Write,
            content_base64: Some(BASE64.encode(content)),
            expected_sha256: expected,
        }],
    }
}

#[test]
fn wb_protocol_framing_and_schema() {
    // Boundary frames: 0, 1, 65535, 65536, 65537.
    assert_eq!(
        read_framed_line(b"".as_slice(), MAX_REQUEST_BYTES),
        Err(ErrorCode::ProtocolInvalid)
    );
    assert_eq!(
        read_framed_line(b"\n".as_slice(), MAX_REQUEST_BYTES).unwrap(),
        ""
    );
    assert_eq!(
        read_framed_line(b"{}\r\n".as_slice(), MAX_REQUEST_BYTES).unwrap(),
        "{}"
    );

    let prefix = r#"{"version":1,"op":"status","tx_id":"0123456789abcdef0123456789abcdef"#;
    let suffix = "\"}\n";
    let pad_65536 = MAX_REQUEST_BYTES - prefix.len() - suffix.len();
    let exact_65536 = format!("{prefix}{}{suffix}", "a".repeat(pad_65536));
    assert_eq!(exact_65536.len(), 65536);
    assert!(read_framed_line(exact_65536.as_bytes(), MAX_REQUEST_BYTES).is_ok());

    let exact_65535 = format!("{}{suffix}", &exact_65536[..65535 - suffix.len()]);
    assert_eq!(exact_65535.len(), 65535);
    assert!(read_framed_line(exact_65535.as_bytes(), MAX_REQUEST_BYTES).is_ok());

    let over_65537 = format!("{}a", exact_65536);
    assert_eq!(over_65537.len(), 65537);
    assert_eq!(
        read_framed_line(over_65537.as_bytes(), MAX_REQUEST_BYTES),
        Err(ErrorCode::PayloadTooLarge)
    );

    assert_eq!(
        read_framed_line(b"{}".as_slice(), MAX_REQUEST_BYTES),
        Err(ErrorCode::ProtocolInvalid)
    );
    assert_eq!(
        read_framed_line(b"{}\n{}\n".as_slice(), MAX_REQUEST_BYTES),
        Err(ErrorCode::ProtocolInvalid)
    );
    assert_eq!(
        read_framed_line(b"{\0}\n".as_slice(), MAX_REQUEST_BYTES),
        Err(ErrorCode::ProtocolInvalid)
    );
    assert_eq!(
        read_framed_line([0xff, 0x80, b'\n'].as_slice(), MAX_REQUEST_BYTES),
        Err(ErrorCode::ProtocolInvalid)
    );

    let mut out = Vec::new();
    assert!(write_framed_line(&mut out, "{}", MAX_RESPONSE_BYTES).is_ok());
    assert!(write_framed_line(&mut out, "{}\n", MAX_RESPONSE_BYTES).is_err());
    assert!(write_framed_line(&mut out, "{\0}", MAX_RESPONSE_BYTES).is_err());
    assert!(write_framed_line(
        &mut out,
        &"x".repeat(MAX_RESPONSE_BYTES),
        MAX_RESPONSE_BYTES
    )
    .is_err());

    // Strict schema rejection matrix.
    let valid_b64 = BASE64.encode(b"LoginGraceTime 30\n");
    let tx = "0123456789abcdef0123456789abcdef";
    let tok = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let invalid_jsons = [
        r#"{"version":1,"op":"inspect","resource":"sshd","extra":1}"#.to_string(),
        format!(r#"{{"version":1,"op":"status","tx_id":"{tx}","extra":1}}"#),
        format!(r#"{{"version":1,"op":"commit","tx_id":"{tx}","commit_token":"{tok}","x":1}}"#),
        format!(r#"{{"version":1,"op":"rollback","tx_id":"{tx}","commit_token":"{tok}","x":1}}"#),
        format!(
            r#"{{"version":1,"op":"apply","resource":"sshd","tx_id":"{tx}","timeout_seconds":30,"reload_service":true,"changes":[{{"path":"/etc/ssh/sshd_config","action":"write","content_base64":"{valid_b64}","expected_sha256":null,"unknown":1}}]}}"#
        ),
        r#"{"version":2,"op":"inspect","resource":"sshd"}"#.to_string(),
        format!(
            r#"{{"version":1,"op":"status","tx_id":"{}"}}"#,
            tx.to_ascii_uppercase()
        ),
        format!(
            r#"{{"version":1,"op":"apply","resource":"sshd","tx_id":"{tx}","timeout_seconds":14,"reload_service":true,"changes":[{{"path":"/etc/ssh/sshd_config","action":"write","content_base64":"{valid_b64}","expected_sha256":null}}]}}"#
        ),
        format!(
            r#"{{"version":1,"op":"apply","resource":"sshd","tx_id":"{tx}","timeout_seconds":121,"reload_service":true,"changes":[{{"path":"/etc/ssh/sshd_config","action":"write","content_base64":"{valid_b64}","expected_sha256":null}}]}}"#
        ),
        format!(
            r#"{{"version":1,"op":"apply","resource":"sshd","tx_id":"{tx}","timeout_seconds":30,"reload_service":false,"changes":[{{"path":"/etc/ssh/sshd_config","action":"write","content_base64":"{valid_b64}","expected_sha256":null}}]}}"#
        ),
        format!(
            r#"{{"version":1,"op":"apply","resource":"sshd","tx_id":"{tx}","timeout_seconds":30,"reload_service":true,"changes":[]}}"#
        ),
        format!(
            r#"{{"version":1,"op":"apply","resource":"sshd","tx_id":"{tx}","timeout_seconds":30,"reload_service":true,"changes":[{{"path":"/etc/ssh/sshd_config","action":"delete","content_base64":"{valid_b64}","expected_sha256":null}}]}}"#
        ),
        format!(
            r#"{{"version":1,"op":"apply","resource":"sshd","tx_id":"{tx}","timeout_seconds":30,"reload_service":true,"changes":[{{"path":"/etc/ssh/sshd_config","action":"write","content_base64":"","expected_sha256":null}}]}}"#
        ),
        // Duplicate path in changes.
        format!(
            r#"{{"version":1,"op":"apply","resource":"sshd","tx_id":"{tx}","timeout_seconds":30,"reload_service":true,"changes":[{{"path":"/etc/ssh/sshd_config","action":"write","content_base64":"{valid_b64}","expected_sha256":null}},{{"path":"/etc/ssh/sshd_config","action":"write","content_base64":"{valid_b64}","expected_sha256":null}}]}}"#
        ),
        // Decoded base64 > 32 KiB.
        format!(
            r#"{{"version":1,"op":"apply","resource":"sshd","tx_id":"{tx}","timeout_seconds":30,"reload_service":true,"changes":[{{"path":"/etc/ssh/sshd_config","action":"write","content_base64":"{}","expected_sha256":null}}]}}"#,
            BASE64.encode(vec![b'a'; MAX_DECODED_CONTENT_BYTES + 1])
        ),
        // Decoded base64 contains NUL.
        format!(
            r#"{{"version":1,"op":"apply","resource":"sshd","tx_id":"{tx}","timeout_seconds":30,"reload_service":true,"changes":[{{"path":"/etc/ssh/sshd_config","action":"write","content_base64":"{}","expected_sha256":null}}]}}"#,
            BASE64.encode(b"a\0b")
        ),
    ];
    for j in &invalid_jsons {
        assert_eq!(
            parse_and_validate_request(j),
            Err(ErrorCode::ProtocolInvalid),
            "case: {j}"
        );
    }

    // Decoded exact 32768 bytes and 16 changes boundary succeed.
    let exact_32k = Change {
        path: "/etc/ssh/sshd_config".to_string(),
        action: ChangeAction::Write,
        content_base64: Some(BASE64.encode(vec![b'x'; MAX_DECODED_CONTENT_BYTES])),
        expected_sha256: None,
    };
    assert_eq!(
        decode_change_content(&exact_32k).unwrap().unwrap().len(),
        32768
    );

    // NIST SHA-256 vector & crypto helpers.
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert!(constant_time_eq(b"secret", b"secret"));
    assert!(!constant_time_eq(b"secret", b"secreu"));
    assert!(!constant_time_eq(b"secret", b"sec"));
    let r1 = random_hex(32).unwrap();
    let r2 = random_hex(32).unwrap();
    assert_eq!(r1.len(), 64);
    assert_ne!(r1, r2);

    // Round-trip all 18 ErrorCodes and 10 TxStates.
    let all_codes = [
        ErrorCode::OriginalCommandForbidden,
        ErrorCode::PayloadTooLarge,
        ErrorCode::ProtocolInvalid,
        ErrorCode::UnauthorizedPeer,
        ErrorCode::PathForbidden,
        ErrorCode::SymlinkDetected,
        ErrorCode::TxLocked,
        ErrorCode::PreconditionFailed,
        ErrorCode::InsufficientDiskSpace,
        ErrorCode::SnapshotCorrupted,
        ErrorCode::ValidationFailed,
        ErrorCode::HealthcheckFailed,
        ErrorCode::CanarySameSession,
        ErrorCode::InvalidCommitToken,
        ErrorCode::TxNotPending,
        ErrorCode::RecoveryRequired,
        ErrorCode::HostKeyMismatch,
        ErrorCode::SocketActivatedPortUnsupported,
    ];
    for c in all_codes {
        let s = serde_json::to_string(&c).unwrap();
        assert_eq!(s, format!("\"{}\"", c.as_str()));
        assert_eq!(serde_json::from_str::<ErrorCode>(&s).unwrap(), c);
    }

    // Measurement: 10,000 JSON request validations.
    let sample = format!(
        r#"{{"version":1,"op":"apply","resource":"sshd","tx_id":"{tx}","timeout_seconds":45,"reload_service":true,"changes":[{{"path":"/etc/ssh/sshd_config.d/99-ok.conf","action":"write","content_base64":"{valid_b64}","expected_sha256":null}}]}}"#
    );
    let t0 = Instant::now();
    for _ in 0..10_000 {
        assert!(parse_and_validate_request(&sample).is_ok());
    }
    let elapsed = t0.elapsed();
    println!(
        "[MEASUREMENT] wb_protocol_parse_10k: total_ms={:.2} avg_us={:.2}",
        elapsed.as_secs_f64() * 1000.0,
        elapsed.as_secs_f64() * 1_000_000.0 / 10_000.0
    );
}

#[test]
fn wb_policy_paths_ports_and_proc_parsers() {
    let len64 = format!("/etc/ssh/sshd_config.d/{}.conf", "a".repeat(64));
    let len65 = format!("/etc/ssh/sshd_config.d/{}.conf", "a".repeat(65));
    assert_eq!(validate_sshd_path_lexical("/etc/ssh/sshd_config"), Ok(()));
    assert_eq!(
        validate_sshd_path_lexical("/etc/ssh/sshd_config.d/1.conf"),
        Ok(())
    );
    assert_eq!(validate_sshd_path_lexical(&len64), Ok(()));
    assert_eq!(
        validate_sshd_path_lexical(&len65),
        Err(ErrorCode::PathForbidden)
    );

    // Lexical dotdot rejection includes `a..b.conf` per PROTOCOL.md §5.2.
    for bad in [
        "/etc/ssh/sshd_config.d/a..b.conf",
        "/etc/ssh/sshd_config.d/../../etc/passwd",
        "/etc/ssh/sshd_config.d/.hidden.conf",
        "/etc/ssh/sshd_config.d/-dash.conf",
        "/home/sshtx/.ssh/authorized_keys",
        "/etc/ssh/ssh_host_ed25519_key",
        "etc/ssh/sshd_config",
    ] {
        assert_eq!(
            validate_sshd_path_lexical(bad),
            Err(ErrorCode::PathForbidden),
            "path={bad}"
        );
    }
    assert_eq!(
        validate_sshd_path_lexical("/etc/ssh/sshd_config\0"),
        Err(ErrorCode::ProtocolInvalid)
    );

    // Inline comment normalization & v0.2 socket port drop-in rendering + authorized_keys validation.
    assert_eq!(
        extract_port_directives("  Port 22 # default SSH port\n"),
        vec!["22"]
    );
    assert_eq!(extract_port_directives("port=22\n"), vec!["22"]);
    assert_eq!(render_socket_port_dropin(&[22]), None);
    assert_eq!(
        render_socket_port_dropin(&[2222]).as_deref(),
        Some("# Managed by ssh-tx\n[Socket]\nListenStream=\nListenStream=2222\n")
    );
    assert_eq!(
        render_socket_port_dropin(&[22, 2222]).as_deref(),
        Some("# Managed by ssh-tx\n[Socket]\nListenStream=\nListenStream=22\nListenStream=2222\n")
    );

    assert_eq!(
        validate_authorized_keys_path_lexical("/home/linux/.ssh/authorized_keys"),
        Ok("linux".to_string())
    );
    assert_eq!(
        validate_authorized_keys_path_lexical("/root/.ssh/authorized_keys"),
        Ok("root".to_string())
    );
    assert_eq!(
        validate_authorized_keys_path_lexical("/home/linux/.ssh/id_ed25519"),
        Err(ErrorCode::PathForbidden)
    );
    assert_eq!(
        validate_authorized_keys_path_lexical("/home/../etc/passwd"),
        Err(ErrorCode::PathForbidden)
    );

    let sample_b64 = BASE64.encode(vec![b'K'; 32]);
    let valid_ak = format!("ssh-ed25519 {sample_b64} ops@laptop\n");
    assert_eq!(validate_authorized_keys_content(&valid_ak, false), Ok(1));
    assert_eq!(
        validate_authorized_keys_content(&valid_ak, true),
        Err(ErrorCode::ValidationFailed)
    );
    let sshtx_valid = format!(
        "restrict,command=\"/usr/local/bin/ssh-tx-bridge\" ssh-ed25519 {sample_b64} sshtx@ctl\n"
    );
    assert_eq!(validate_authorized_keys_content(&sshtx_valid, true), Ok(1));
    let sshtx_no_restrict =
        format!("command=\"/usr/local/bin/ssh-tx-bridge\" ssh-ed25519 {sample_b64}\n");
    assert_eq!(
        validate_authorized_keys_content(&sshtx_no_restrict, true),
        Err(ErrorCode::ValidationFailed)
    );
    assert_eq!(
        validate_authorized_keys_content("# only comments\n\n", false),
        Err(ErrorCode::ValidationFailed)
    );
    assert_eq!(
        validate_authorized_keys_content("ssh-ed25519 not_base64!!!\n", false),
        Err(ErrorCode::ValidationFailed)
    );

    // /proc/pid/stat + /proc/net/tcp + sshd -T parsers.
    let stat_ok =
        "99 (sshd (priv) sep) S 12 12 12 0 -1 4194304 1 0 0 0 1 2 0 0 20 0 1 0 555666 999";
    let p = parse_proc_stat(stat_ok).unwrap();
    assert_eq!(p.comm, "sshd (priv) sep");
    assert_eq!(p.ppid, 12);
    assert_eq!(p.starttime, 555666);
    assert!(parse_proc_stat("broken stat").is_none());

    let tcp6 = "  sl  local_address rem_address st\n   0: 00000000000000000000000000000000:08AE 00000000:0000 0A 0:0 0:0 0 0 0 0\n";
    assert_eq!(parse_proc_net_tcp_listening_ports(tcp6), vec![2222]);
    assert_eq!(
        parse_sshd_effective_ports("port 22\nport 2222\n"),
        vec![22, 2222]
    );

    let t0 = Instant::now();
    for _ in 0..10_000 {
        assert!(validate_sshd_path_lexical("/etc/ssh/sshd_config.d/99-hardening.conf").is_ok());
        assert!(validate_authorized_keys_path_lexical("/home/sshtx/.ssh/authorized_keys").is_ok());
    }
    let elapsed = t0.elapsed();
    println!(
        "[MEASUREMENT] wb_policy_eval_10k: total_ms={:.2} avg_us={:.2}",
        elapsed.as_secs_f64() * 1000.0,
        elapsed.as_secs_f64() * 1_000_000.0 / 10_000.0
    );
}

#[test]
fn wb_state_fsm_snapshot_and_watchdog_race() {
    use TxState::*;
    let allowed = [
        (Idle, Preparing),
        (Preparing, Idle),
        (Preparing, SnapshotReady),
        (SnapshotReady, Applying),
        (SnapshotReady, RollingBack),
        (Applying, PendingCommit),
        (Applying, RollingBack),
        (PendingCommit, Committed),
        (PendingCommit, RollingBack),
        (RollingBack, RolledBack),
        (RollingBack, RollbackFailed),
        (RollbackFailed, RecoveryRequired),
        (Committed, Idle),
        (RolledBack, Idle),
    ];
    let all = [
        Idle,
        Preparing,
        SnapshotReady,
        Applying,
        PendingCommit,
        RollingBack,
        Committed,
        RolledBack,
        RollbackFailed,
        RecoveryRequired,
    ];
    for f in all {
        for t in all {
            assert_eq!(f.can_transition_to(t), allowed.contains(&(f, t)));
        }
    }

    // Bug regression: try_claim_client with wrong tx_id MUST return false and keep active armed!
    let coord = WatchdogCoordinator::start(|_| {});
    let tx_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let tx_b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    coord.arm(tx_a.to_string(), Duration::from_secs(5));
    assert!(!coord.try_claim_client(tx_b));
    assert!(coord.is_armed_for(tx_a));
    assert!(coord.try_claim_client(tx_a));
    assert!(!coord.is_armed_for(tx_a));
    assert!(!coord.try_claim_client(tx_a));
    drop(coord);

    // T05: Deterministic multi-thread barrier race (50 iterations).
    let wd_wins = Arc::new(AtomicUsize::new(0));
    let wd_cb = Arc::clone(&wd_wins);
    let coord = Arc::new(WatchdogCoordinator::start(move |_| {
        wd_cb.fetch_add(1, Ordering::SeqCst);
    }));
    let mut client_wins = 0usize;
    for i in 0..50usize {
        let tx_id = format!("{i:032x}");
        let prev = wd_wins.load(Ordering::SeqCst);
        let barrier = Arc::new(Barrier::new(2));
        let b2 = Arc::clone(&barrier);
        let c2 = Arc::clone(&coord);
        let tx2 = tx_id.clone();
        coord.arm(tx_id, Duration::from_millis(20));

        let racer = thread::spawn(move || {
            b2.wait();
            thread::sleep(Duration::from_millis(20));
            c2.try_claim_client(&tx2)
        });
        barrier.wait();
        let client_won = racer.join().unwrap();
        thread::sleep(Duration::from_millis(15));
        let wd_won = wd_wins.load(Ordering::SeqCst) - prev;
        if client_won {
            client_wins += 1;
            assert_eq!(wd_won, 0);
        } else {
            assert_eq!(wd_won, 1);
        }
    }
    let total_wd = wd_wins.load(Ordering::SeqCst);
    assert_eq!(client_wins + total_wd, 50);
    println!("[MEASUREMENT] wb_t05_race_50: client_wins={client_wins} watchdog_wins={total_wd} double_wins=0");

    // History FIFO cap + snapshot corruption + move_to_recovery checks.
    let sb = TempSandbox::new("state");
    let state_dir = sb.root.join("state");
    let etc_ssh = sb.root.join("etc_ssh");
    fs::create_dir_all(etc_ssh.join("sshd_config.d")).unwrap();
    fs::write(etc_ssh.join("sshd_config"), b"Port 22\n").unwrap();

    for i in 1..=35u64 {
        archive_to_history(
            &state_dir,
            HistoryRecord {
                seq: 0,
                tx_id: format!("{i:032x}"),
                state: TxState::Committed,
                service_health_ok: true,
                ssh_access_verified: true,
                error_code: None,
                finished_unix_ms: i as u128,
            },
        )
        .unwrap();
    }
    assert_eq!(
        fs::read_dir(state_dir.join("history")).unwrap().count(),
        MAX_HISTORY_FILES
    );
    assert!(find_history(&state_dir, &format!("{:032x}", 15)).is_none());
    assert!(find_history(&state_dir, &format!("{:032x}", 16)).is_some());

    let ch = vec![Change {
        path: "/etc/ssh/sshd_config.d/99-ok.conf".to_string(),
        action: ChangeAction::Write,
        content_base64: Some(BASE64.encode(b"LoginGraceTime 20\n")),
        expected_sha256: None,
    }];
    create_and_verify_snapshot(
        &state_dir,
        &TargetRoots::from_etc_ssh_dir(etc_ssh.clone()),
        tx_a,
        Resource::Sshd,
        false,
        &ch,
    )
    .unwrap();
    let tx_dir = state_dir.join("tx").join(tx_a);
    fs::write(tx_dir.join("files").join("sshd_config"), b"tampered").unwrap();
    assert_eq!(
        verify_manifest_integrity(&tx_dir),
        Err(ErrorCode::SnapshotCorrupted)
    );
    move_to_recovery(
        &state_dir,
        &ActiveTx {
            tx_id: tx_a.to_string(),
            state: TxState::RollingBack,
            apply_session_id: "1:1".to_string(),
            commit_token: "a".repeat(64),
            timeout_seconds: 30,
            activation_mode: ActivationMode::Socket,
            service_unit: "ssh.socket".to_string(),
            resource: Resource::Sshd,
            socket_dropin_touched: false,
        },
    );
    assert!(state_dir
        .join("recovery")
        .join(tx_a)
        .join("manifest.json")
        .exists());
    assert_eq!(
        read_active_tx(&state_dir).unwrap().unwrap().state,
        TxState::RecoveryRequired
    );
    assert!(
        restore_from_manifest(&tx_dir, &TargetRoots::from_etc_ssh_dir(etc_ssh), false).is_err()
    );
}

#[test]
fn wb_engine_isolated_flows_f01_to_f16() {
    // F01: inspect in socket & service modes.
    {
        let sb = TempSandbox::new("f01");
        let (eng, st) = new_test_engine(&sb);
        let r1 = GuardianEngine::handle_request(
            &eng,
            Request::Inspect {
                version: 1,
                resource: Resource::Sshd,
                target_user: None,
            },
            "100:1",
        );
        assert!(r1.ok);
        assert_eq!(r1.state, TxState::Idle);
        assert_eq!(r1.data.unwrap()["activation_mode"], json!("socket"));
        *st.mode.lock().unwrap() = ActivationMode::Service;
        let r2 = GuardianEngine::handle_request(
            &eng,
            Request::Inspect {
                version: 1,
                resource: Resource::Sshd,
                target_user: None,
            },
            "100:1",
        );
        assert_eq!(r2.data.unwrap()["activation_mode"], json!("service"));
    }

    // F02: apply -> PENDING_COMMIT -> commit (different session) -> COMMITTED (T01).
    {
        let sb = TempSandbox::new("f02");
        let (eng, st) = new_test_engine(&sb);
        GuardianEngine::attach_watchdog(&eng);
        let orig = fs::read(sb.root.join("etc_ssh/sshd_config")).unwrap();
        let apply = make_write_apply(
            "00000000000000000000000000000f02",
            "/etc/ssh/sshd_config",
            b"Port 22\nLoginGraceTime 30\n",
            Some(sha256_hex(&orig)),
        );
        let r_apply = GuardianEngine::handle_request(&eng, apply, "100:1");
        assert!(
            r_apply.ok
                && r_apply.state == TxState::PendingCommit
                && r_apply.service_health_ok
                && !r_apply.ssh_access_verified
        );
        let tok = r_apply.data.unwrap()["commit_token"]
            .as_str()
            .unwrap()
            .to_string();

        // F07 checks before real commit: SAME SESSION, BAD TOKEN, CONCURRENT APPLY (F08).
        let r_same = GuardianEngine::handle_request(
            &eng,
            Request::Commit {
                version: 1,
                tx_id: "00000000000000000000000000000f02".into(),
                commit_token: tok.clone(),
            },
            "100:1",
        );
        assert_eq!(r_same.error.unwrap().code, ErrorCode::CanarySameSession);
        let r_badtok = GuardianEngine::handle_request(
            &eng,
            Request::Commit {
                version: 1,
                tx_id: "00000000000000000000000000000f02".into(),
                commit_token: "0".repeat(64),
            },
            "200:2",
        );
        assert_eq!(r_badtok.error.unwrap().code, ErrorCode::InvalidCommitToken);
        let r_conc = GuardianEngine::handle_request(
            &eng,
            make_write_apply(
                "00000000000000000000000000000f08",
                "/etc/ssh/sshd_config.d/99-x.conf",
                b"MaxAuthTries 2\n",
                None,
            ),
            "200:2",
        );
        assert_eq!(r_conc.error.unwrap().code, ErrorCode::TxLocked);

        // Distinct Canary session commits cleanly.
        let r_commit = GuardianEngine::handle_request(
            &eng,
            Request::Commit {
                version: 1,
                tx_id: "00000000000000000000000000000f02".into(),
                commit_token: tok.clone(),
            },
            "200:2",
        );
        assert!(
            r_commit.ok && r_commit.state == TxState::Committed && r_commit.ssh_access_verified
        );
        assert!(!st.lock_held.load(Ordering::SeqCst));

        // Replay commit and duplicate tx_id apply both fail with TX_NOT_PENDING.
        let r_replay = GuardianEngine::handle_request(
            &eng,
            Request::Commit {
                version: 1,
                tx_id: "00000000000000000000000000000f02".into(),
                commit_token: tok,
            },
            "300:3",
        );
        assert_eq!(r_replay.error.unwrap().code, ErrorCode::TxNotPending);
        let r_dup = GuardianEngine::handle_request(
            &eng,
            make_write_apply(
                "00000000000000000000000000000f02",
                "/etc/ssh/sshd_config.d/99-a.conf",
                b"MaxAuthTries 2\n",
                None,
            ),
            "300:3",
        );
        assert_eq!(r_dup.error.unwrap().code, ErrorCode::TxNotPending);
    }

    // F03 & F04: sshd -t fail (VALIDATION_FAILED) and reload fail (HEALTHCHECK_FAILED) -> immediate ROLLED_BACK.
    for (tag, sshd_seq, reload_seq, expected_err) in [
        (
            "f03",
            vec![false, true],
            vec![],
            ErrorCode::ValidationFailed,
        ),
        (
            "f04",
            vec![true, true],
            vec![false, true],
            ErrorCode::HealthcheckFailed,
        ),
    ] {
        let sb = TempSandbox::new(tag);
        let (eng, st) = new_test_engine(&sb);
        *st.sshd_test_results.lock().unwrap() = sshd_seq;
        *st.reload_results.lock().unwrap() = reload_seq;
        let orig = fs::read(sb.root.join("etc_ssh/sshd_config")).unwrap();
        let req = make_write_apply(
            "00000000000000000000000000000f03",
            "/etc/ssh/sshd_config",
            b"Port 22\nBrokenDirective xyz\n",
            Some(sha256_hex(&orig)),
        );
        let r = GuardianEngine::handle_request(&eng, req, "100:1");
        assert!(
            !r.ok
                && r.state == TxState::RolledBack
                && r.error.as_ref().unwrap().code == expected_err,
            "case {tag} unexpected response: {r:?}"
        );
        assert_eq!(fs::read(sb.root.join("etc_ssh/sshd_config")).unwrap(), orig);
        assert!(!st.lock_held.load(Ordering::SeqCst));
    }

    // F05: Watchdog expiry auto-rollback + F06 explicit rollback.
    {
        let sb = TempSandbox::new("f05");
        let (eng, st) = new_test_engine(&sb);
        eng.lock().unwrap().timeout_override_ms = Some(60);
        GuardianEngine::attach_watchdog(&eng);
        let r = GuardianEngine::handle_request(
            &eng,
            make_write_apply(
                "00000000000000000000000000000f05",
                "/etc/ssh/sshd_config.d/99-lockout.conf",
                b"AllowUsers nobody\n",
                None,
            ),
            "100:1",
        );
        assert_eq!(r.state, TxState::PendingCommit);
        assert!(sb
            .root
            .join("etc_ssh/sshd_config.d/99-lockout.conf")
            .exists());
        thread::sleep(Duration::from_millis(160));
        let st_r = GuardianEngine::handle_request(
            &eng,
            Request::Status {
                version: 1,
                tx_id: "00000000000000000000000000000f05".into(),
            },
            "100:1",
        );
        assert_eq!(st_r.state, TxState::RolledBack);
        assert!(!sb
            .root
            .join("etc_ssh/sshd_config.d/99-lockout.conf")
            .exists());
        assert!(!st.lock_held.load(Ordering::SeqCst));

        // F06 explicit rollback even from original session.
        eng.lock().unwrap().timeout_override_ms = Some(5000);
        let r2 = GuardianEngine::handle_request(
            &eng,
            make_write_apply(
                "00000000000000000000000000000f06",
                "/etc/ssh/sshd_config.d/99-exp.conf",
                b"LoginGraceTime 20\n",
                None,
            ),
            "100:1",
        );
        let tok2 = r2.data.unwrap()["commit_token"]
            .as_str()
            .unwrap()
            .to_string();
        let rb = GuardianEngine::handle_request(
            &eng,
            Request::Rollback {
                version: 1,
                tx_id: "00000000000000000000000000000f06".into(),
                commit_token: tok2,
            },
            "100:1",
        );
        assert!(rb.ok && rb.state == TxState::RolledBack);
        assert!(!sb.root.join("etc_ssh/sshd_config.d/99-exp.conf").exists());
    }

    // F09 (T12 disk), F10 (T08 drift without clobbering), F11 (T10.6 socket port), F12 (path/symlink), F13 (recovery_required), F14 (corrupt active.tx).
    {
        let sb = TempSandbox::new("f09_f14");
        let (eng, st) = new_test_engine(&sb);

        // F09 disk full -> 0 bytes changed.
        st.disk_space_ok.store(false, Ordering::SeqCst);
        let r9 = GuardianEngine::handle_request(
            &eng,
            make_write_apply(
                "00000000000000000000000000000f09",
                "/etc/ssh/sshd_config.d/99-a.conf",
                b"MaxAuthTries 2\n",
                None,
            ),
            "100:1",
        );
        assert_eq!(r9.error.unwrap().code, ErrorCode::InsufficientDiskSpace);
        st.disk_space_ok.store(true, Ordering::SeqCst);

        // F10 external drift -> PRECONDITION_FAILED & external edit preserved!
        fs::write(sb.root.join("etc_ssh/sshd_config"), b"ExternalEdit yes\n").unwrap();
        let r10 = GuardianEngine::handle_request(
            &eng,
            make_write_apply(
                "00000000000000000000000000000f10",
                "/etc/ssh/sshd_config",
                b"Attempt\n",
                Some("0".repeat(64)),
            ),
            "100:1",
        );
        assert_eq!(r10.error.unwrap().code, ErrorCode::PreconditionFailed);
        assert_eq!(
            fs::read(sb.root.join("etc_ssh/sshd_config")).unwrap(),
            b"ExternalEdit yes\n"
        );

        // F11 Port under ssh.socket (v0.2 drop-in + rollback) and under service.
        let r11 = GuardianEngine::handle_request(
            &eng,
            make_write_apply(
                "00000000000000000000000000000f11",
                "/etc/ssh/sshd_config.d/99-port.conf",
                b"Port 2222\n",
                None,
            ),
            "100:1",
        );
        assert_eq!(r11.state, TxState::PendingCommit);
        let dropin = sb.root.join("systemd_socket_d/99-ssh-tx-port.conf");
        assert!(
            dropin.exists(),
            "socket drop-in must be created on Port 2222"
        );
        assert_eq!(
            fs::read_to_string(&dropin).unwrap(),
            "# Managed by ssh-tx\n[Socket]\nListenStream=\nListenStream=2222\n"
        );
        assert_eq!(st.socket_dropin_reloads.load(Ordering::SeqCst), 1);
        let tok_sock = r11.data.unwrap()["commit_token"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(
            GuardianEngine::handle_request(
                &eng,
                Request::Rollback {
                    version: 1,
                    tx_id: "00000000000000000000000000000f11".into(),
                    commit_token: tok_sock
                },
                "100:1",
            )
            .ok
        );
        assert!(
            !dropin.exists(),
            "rollback must remove newly created socket drop-in"
        );
        assert!(!sb.root.join("etc_ssh/sshd_config.d/99-port.conf").exists());

        *st.mode.lock().unwrap() = ActivationMode::Service;
        let r11_svc = GuardianEngine::handle_request(
            &eng,
            make_write_apply(
                "0000000000000000000000000000f11b",
                "/etc/ssh/sshd_config.d/99-port.conf",
                b"Port 2222\n",
                None,
            ),
            "100:1",
        );
        assert_eq!(r11_svc.state, TxState::PendingCommit);
        let tok_svc = r11_svc.data.unwrap()["commit_token"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(
            GuardianEngine::handle_request(
                &eng,
                Request::Rollback {
                    version: 1,
                    tx_id: "0000000000000000000000000000f11b".into(),
                    commit_token: tok_svc
                },
                "100:1"
            )
            .ok
        );

        // F12 Symlink / path forbidden.
        *st.path_fs_err.lock().unwrap() = Some(ErrorCode::SymlinkDetected);
        let r12 = GuardianEngine::handle_request(
            &eng,
            make_write_apply(
                "00000000000000000000000000000f12",
                "/etc/ssh/sshd_config.d/99-evil.conf",
                b"x\n",
                None,
            ),
            "100:1",
        );
        assert_eq!(r12.error.unwrap().code, ErrorCode::SymlinkDetected);
        *st.path_fs_err.lock().unwrap() = None;

        // F13 Rollback failure enters RECOVERY_REQUIRED and blocks subsequent apply.
        *st.sshd_test_results.lock().unwrap() = vec![false, false];
        let r13 = GuardianEngine::handle_request(
            &eng,
            make_write_apply(
                "00000000000000000000000000000f13",
                "/etc/ssh/sshd_config.d/99-rec.conf",
                b"bad\n",
                None,
            ),
            "100:1",
        );
        assert_eq!(r13.state, TxState::RecoveryRequired);
        let r13_next = GuardianEngine::handle_request(
            &eng,
            make_write_apply(
                "0000000000000000000000000000f13b",
                "/etc/ssh/sshd_config.d/99-ok.conf",
                b"LoginGraceTime 30\n",
                None,
            ),
            "100:1",
        );
        assert_eq!(r13_next.error.unwrap().code, ErrorCode::RecoveryRequired);

        // F14 Corrupted active.tx fails closed as RECOVERY_REQUIRED.
        fs::write(sb.root.join("state/active.tx"), b"{corrupt json").unwrap();
        let r14 = GuardianEngine::handle_request(
            &eng,
            make_write_apply(
                "00000000000000000000000000000f14",
                "/etc/ssh/sshd_config.d/99-ok.conf",
                b"LoginGraceTime 30\n",
                None,
            ),
            "100:1",
        );
        assert_eq!(r14.error.unwrap().code, ErrorCode::RecoveryRequired);
        assert_eq!(r14.state, TxState::RecoveryRequired);
    }

    // F15: Boot recovery across every state proves is_boot NEVER calls reload_and_verify & never duplicates history.
    for boot_state in [
        TxState::Idle,
        TxState::Preparing,
        TxState::SnapshotReady,
        TxState::Applying,
        TxState::PendingCommit,
        TxState::RollingBack,
        TxState::Committed,
        TxState::RolledBack,
        TxState::RollbackFailed,
        TxState::RecoveryRequired,
    ] {
        let sb = TempSandbox::new("f15");
        let (eng, st) = new_test_engine(&sb);
        let tx_id = "00000000000000000000000000000f15";
        let state_dir = sb.root.join("state");
        let etc_ssh = sb.root.join("etc_ssh");
        create_and_verify_snapshot(
            &state_dir,
            &TargetRoots::from_etc_ssh_dir(etc_ssh.clone()),
            tx_id,
            Resource::Sshd,
            false,
            &[Change {
                path: "/etc/ssh/sshd_config.d/99-boot.conf".into(),
                action: ChangeAction::Write,
                content_base64: Some(BASE64.encode(b"AllowUsers nobody\n")),
                expected_sha256: None,
            }],
        )
        .unwrap();
        // Simulate mutated disk during active tx.
        fs::write(
            etc_ssh.join("sshd_config.d/99-boot.conf"),
            b"AllowUsers nobody\n",
        )
        .unwrap();
        fs::write(etc_ssh.join("sshd_config"), b"ModifiedDuringTx yes\n").unwrap();

        atomic_write_durable(
            &state_dir.join("active.tx"),
            &serde_json::to_vec(&ActiveTx {
                tx_id: tx_id.into(),
                state: boot_state,
                apply_session_id: "10:1".into(),
                commit_token: "b".repeat(64),
                timeout_seconds: 30,
                activation_mode: ActivationMode::Socket,
                service_unit: "ssh.socket".into(),
                resource: Resource::Sshd,
                socket_dropin_touched: false,
            })
            .unwrap(),
            None,
            None,
        )
        .unwrap();

        let res = eng.lock().unwrap().recover_existing_state(true);
        assert_eq!(
            st.reload_calls.load(Ordering::SeqCst),
            0,
            "boot must NEVER reload systemd ({boot_state:?})"
        );
        match boot_state {
            TxState::RecoveryRequired | TxState::RollbackFailed => assert!(res.is_err()),
            TxState::SnapshotReady
            | TxState::Applying
            | TxState::PendingCommit
            | TxState::RollingBack => {
                assert!(res.is_ok());
                assert!(!etc_ssh.join("sshd_config.d/99-boot.conf").exists());
                assert_eq!(
                    fs::read(etc_ssh.join("sshd_config")).unwrap(),
                    b"Port 22\nPasswordAuthentication no\n"
                );
                assert_eq!(
                    find_history(&state_dir, tx_id).unwrap().state,
                    TxState::RolledBack
                );
            }
            TxState::Idle => {
                assert!(res.is_ok());
                assert!(find_history(&state_dir, tx_id).is_none());
            }
            TxState::Preparing | TxState::Committed | TxState::RolledBack => assert!(res.is_ok()),
        }
    }

    // F16: Multi-file write + delete + rollback restores deleted file & cleans created file.
    {
        let sb = TempSandbox::new("f16");
        let (eng, _) = new_test_engine(&sb);
        let del_target = sb.root.join("etc_ssh/sshd_config.d/50-old.conf");
        fs::write(&del_target, b"PermitRootLogin no\n").unwrap();
        let req = Request::Apply {
            version: 1,
            resource: ssh_tx::protocol::Resource::Sshd,
            tx_id: "00000000000000000000000000000f16".into(),
            timeout_seconds: 30,
            reload_service: true,
            dry_run: false,
            initiator: None,
            changes: vec![
                Change {
                    path: "/etc/ssh/sshd_config.d/50-old.conf".into(),
                    action: ChangeAction::Delete,
                    content_base64: None,
                    expected_sha256: Some(sha256_hex(b"PermitRootLogin no\n")),
                },
                Change {
                    path: "/etc/ssh/sshd_config.d/99-new.conf".into(),
                    action: ChangeAction::Write,
                    content_base64: Some(BASE64.encode(b"MaxAuthTries 4\n")),
                    expected_sha256: None,
                },
            ],
        };
        let r = GuardianEngine::handle_request(&eng, req, "100:1");
        assert_eq!(r.state, TxState::PendingCommit);
        assert!(!del_target.exists());
        assert!(sb.root.join("etc_ssh/sshd_config.d/99-new.conf").exists());
        let tok = r.data.unwrap()["commit_token"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(
            GuardianEngine::handle_request(
                &eng,
                Request::Rollback {
                    version: 1,
                    tx_id: "00000000000000000000000000000f16".into(),
                    commit_token: tok
                },
                "100:1"
            )
            .ok
        );
        assert_eq!(fs::read(&del_target).unwrap(), b"PermitRootLogin no\n");
        assert!(!sb.root.join("etc_ssh/sshd_config.d/99-new.conf").exists());
    }
}

#[test]
fn wb_engine_soak_100_cycles_measurement() {
    let sb = TempSandbox::new("soak100");
    let (eng, st) = new_test_engine(&sb);
    GuardianEngine::attach_watchdog(&eng);
    let mut cycle_us = Vec::with_capacity(100);
    let t_total = Instant::now();

    for i in 1..=100u64 {
        let tx_id = format!("{i:032x}");
        let req = make_write_apply(
            &tx_id,
            "/etc/ssh/sshd_config.d/99-soak.conf",
            format!("LoginGraceTime {}\n", 15 + (i % 45)).as_bytes(),
            if i == 1 || (i - 1) % 2 == 0 {
                None
            } else {
                fs::read(sb.root.join("etc_ssh/sshd_config.d/99-soak.conf"))
                    .ok()
                    .map(|b| sha256_hex(&b))
            },
        );
        let t0 = Instant::now();
        let app = GuardianEngine::handle_request(&eng, req, "100:1");
        assert!(app.ok, "cycle {i} failed apply: {:?}", app.error);
        let tok = app.data.unwrap()["commit_token"]
            .as_str()
            .unwrap()
            .to_string();
        if i % 2 == 1 {
            let com = GuardianEngine::handle_request(
                &eng,
                Request::Commit {
                    version: 1,
                    tx_id,
                    commit_token: tok,
                },
                "200:2",
            );
            assert!(com.ok && com.state == TxState::Committed);
        } else {
            let rb = GuardianEngine::handle_request(
                &eng,
                Request::Rollback {
                    version: 1,
                    tx_id,
                    commit_token: tok,
                },
                "100:1",
            );
            assert!(rb.ok && rb.state == TxState::RolledBack);
            let _ = fs::remove_file(sb.root.join("etc_ssh/sshd_config.d/99-soak.conf"));
        }
        cycle_us.push(t0.elapsed().as_micros());
    }

    let total_ms = t_total.elapsed().as_secs_f64() * 1000.0;
    cycle_us.sort_unstable();
    let mean_us = cycle_us.iter().sum::<u128>() as f64 / cycle_us.len() as f64;
    let p95_us = cycle_us[94];
    let max_us = *cycle_us.last().unwrap();

    assert_eq!(
        fs::read_dir(sb.root.join("state/history")).unwrap().count(),
        MAX_HISTORY_FILES
    );
    assert_eq!(fs::read_dir(sb.root.join("state/tx")).unwrap().count(), 0);
    assert!(!st.lock_held.load(Ordering::SeqCst));
    println!(
        "[MEASUREMENT] wb_soak_100_cycles: total_ms={total_ms:.2} mean_us={mean_us:.1} p95_us={p95_us} max_us={max_us} history=20 tx_dir=0"
    );
}

#[test]
fn wb_ssh_client_flags_and_rsa_pinning() {
    let sb = TempSandbox::new("ssh_client");
    let kh = sb.root.join("known_hosts");
    fs::write(
        &kh,
        "10.0.0.5 ssh-rsa AAAAB3NzaC1yc2EAAAADAQAB\n[10.0.0.6]:2222 ssh-ed25519 AAAAC3Test\n",
    )
    .unwrap();

    let p_rsa = HostProfile {
        target: "sshtx@10.0.0.5".into(),
        port: None,
        identity_file: Some("/tmp/id".into()),
        known_hosts_file: kh.to_string_lossy().into_owned(),
    };
    let args = build_ssh_args(&p_rsa, false);
    assert!(args
        .iter()
        .any(|a| a == "HostKeyAlgorithms=rsa-sha2-512,rsa-sha2-256,ssh-rsa"));
    assert!(!args.iter().any(|a| a == "ControlMaster=no"));

    let p_ed = HostProfile {
        target: "sshtx@10.0.0.6".into(),
        port: Some(2222),
        identity_file: None,
        known_hosts_file: kh.to_string_lossy().into_owned(),
    };
    let canary_args = build_ssh_args(&p_ed, true);
    assert!(canary_args
        .iter()
        .any(|a| a == "HostKeyAlgorithms=ssh-ed25519"));
    assert!(canary_args.iter().any(|a| a == "ControlMaster=no"));
    assert!(canary_args.iter().any(|a| a == "ControlPath=none"));
    assert!(canary_args.iter().any(|a| a == "ConnectTimeout=8"));

    assert_eq!(
        classify_ssh_stderr("no matching host key type found"),
        Some(ErrorCode::HostKeyMismatch)
    );
}

#[test]
fn wb_redteam_regressions() {
    // Regression 1: status(tx1) must return COMMITTED while tx2 is PENDING_COMMIT.
    let sb = TempSandbox::new("rt_reg");
    let (eng, _) = new_test_engine(&sb);
    let tx1 = "1111111111111111111111111111aaaa";
    let tx2 = "2222222222222222222222222222bbbb";
    let r1 = GuardianEngine::handle_request(
        &eng,
        make_write_apply(
            tx1,
            "/etc/ssh/sshd_config.d/99-r1.conf",
            b"LoginGraceTime 20\n",
            None,
        ),
        "100:1",
    );
    let tok1 = r1.data.unwrap()["commit_token"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        GuardianEngine::handle_request(
            &eng,
            Request::Commit {
                version: 1,
                tx_id: tx1.into(),
                commit_token: tok1
            },
            "200:2",
        )
        .ok
    );

    let r2 = GuardianEngine::handle_request(
        &eng,
        make_write_apply(
            tx2,
            "/etc/ssh/sshd_config.d/99-r2.conf",
            b"LoginGraceTime 25\n",
            None,
        ),
        "100:1",
    );
    assert_eq!(r2.state, TxState::PendingCommit);

    let st1 = GuardianEngine::handle_request(
        &eng,
        Request::Status {
            version: 1,
            tx_id: tx1.into(),
        },
        "100:1",
    );
    assert_eq!(st1.state, TxState::Committed);
    assert!(st1.ssh_access_verified);

    // Clean up tx2 via rollback.
    let tok2 = r2.data.unwrap()["commit_token"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        GuardianEngine::handle_request(
            &eng,
            Request::Rollback {
                version: 1,
                tx_id: tx2.into(),
                commit_token: tok2
            },
            "100:1",
        )
        .ok
    );

    // Regression 2: Stale terminal active.tx left on disk does not deadlock next apply.
    let state_dir = sb.root.join("state");
    let tx_stale = "3333333333333333333333333333cccc";
    atomic_write_durable(
        &state_dir.join("active.tx"),
        &serde_json::to_vec(&ActiveTx {
            tx_id: tx_stale.into(),
            state: TxState::Committed,
            apply_session_id: "100:1".into(),
            commit_token: "a".repeat(64),
            timeout_seconds: 30,
            activation_mode: ActivationMode::Socket,
            service_unit: "ssh.socket".into(),
            resource: Resource::Sshd,
            socket_dropin_touched: false,
        })
        .unwrap(),
        None,
        None,
    )
    .unwrap();
    let tx3 = "4444444444444444444444444444dddd";
    let r3 = GuardianEngine::handle_request(
        &eng,
        make_write_apply(
            tx3,
            "/etc/ssh/sshd_config.d/99-r3.conf",
            b"LoginGraceTime 21\n",
            None,
        ),
        "100:1",
    );
    assert_eq!(r3.state, TxState::PendingCommit);
    assert!(find_history(&state_dir, tx_stale).is_some());

    // Regression 3: read_framed_line_deadline rejects expired slow-drip stream.
    struct SlowReader;
    impl io::Read for SlowReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            thread::sleep(Duration::from_millis(30));
            buf[0] = b'{';
            Ok(1)
        }
    }
    let expired = read_framed_line_deadline(
        SlowReader,
        MAX_REQUEST_BYTES,
        Instant::now() + Duration::from_millis(10),
    );
    assert_eq!(expired, Err(ErrorCode::ProtocolInvalid));
}

#[test]
fn wb_v02_authorized_keys_fsm_and_verify_port_args() {
    // 1. AuthorizedKeys inspect, apply + commit, and apply + watchdog rollback.
    let sb = TempSandbox::new("ak_fsm");
    let (eng, _st) = new_test_engine(&sb);
    GuardianEngine::attach_watchdog(&eng);
    let ak_disk = sb.root.join("fs_root/home/sshtx/.ssh/authorized_keys");
    let k1_b64 = BASE64.encode(vec![b'A'; 32]);
    let k2_b64 = BASE64.encode(vec![b'B'; 32]);
    let initial_ak =
        format!("restrict,command=\"/usr/local/bin/ssh-tx-bridge\" ssh-ed25519 {k1_b64} k1\n");
    fs::write(&ak_disk, &initial_ak).unwrap();

    let ins = GuardianEngine::handle_request(
        &eng,
        Request::Inspect {
            version: 1,
            resource: Resource::AuthorizedKeys,
            target_user: Some("sshtx".into()),
        },
        "200:1",
    );
    assert!(ins.ok);
    let sha1 = ins.data.unwrap()["files"][0]["sha256"]
        .as_str()
        .unwrap()
        .to_string();

    // Missing restrict/command on sshtx rejected cleanly without mutating disk.
    let bad_ak = format!("ssh-ed25519 {k2_b64} bad\n");
    let r_bad = GuardianEngine::handle_request(
        &eng,
        Request::Apply {
            version: 1,
            resource: Resource::AuthorizedKeys,
            tx_id: "0000000000000000000000000000a001".into(),
            timeout_seconds: 20,
            reload_service: false,
            dry_run: false,
            initiator: None,
            changes: vec![Change {
                path: "/home/sshtx/.ssh/authorized_keys".into(),
                action: ChangeAction::Write,
                content_base64: Some(BASE64.encode(&bad_ak)),
                expected_sha256: Some(sha1.clone()),
            }],
        },
        "200:1",
    );
    assert_eq!(r_bad.error.unwrap().code, ErrorCode::ValidationFailed);
    assert_eq!(fs::read_to_string(&ak_disk).unwrap(), initial_ak);

    // Valid rotation + Canary commit succeeds.
    let rotated_ak =
        format!("restrict,command=\"/usr/local/bin/ssh-tx-bridge\" ssh-ed25519 {k2_b64} k2\n");
    let r_ok = GuardianEngine::handle_request(
        &eng,
        Request::Apply {
            version: 1,
            resource: Resource::AuthorizedKeys,
            tx_id: "0000000000000000000000000000a002".into(),
            timeout_seconds: 20,
            reload_service: false,
            dry_run: false,
            initiator: None,
            changes: vec![Change {
                path: "/home/sshtx/.ssh/authorized_keys".into(),
                action: ChangeAction::Write,
                content_base64: Some(BASE64.encode(&rotated_ak)),
                expected_sha256: Some(sha1),
            }],
        },
        "200:1",
    );
    assert_eq!(r_ok.state, TxState::PendingCommit);
    let tok_ok = r_ok.data.unwrap()["commit_token"]
        .as_str()
        .unwrap()
        .to_string();
    let r_com = GuardianEngine::handle_request(
        &eng,
        Request::Commit {
            version: 1,
            tx_id: "0000000000000000000000000000a002".into(),
            commit_token: tok_ok,
        },
        "200:2",
    );
    assert_eq!(r_com.state, TxState::Committed);
    assert_eq!(fs::read_to_string(&ak_disk).unwrap(), rotated_ak);

    // Rollback on authorized_keys restores k2 after broken k1/k3 update.
    eng.lock().unwrap().timeout_override_ms = Some(60);
    let sha2 = sha256_hex(rotated_ak.as_bytes());
    let k3_b64 = BASE64.encode(vec![b'C'; 32]);
    let lock_ak =
        format!("restrict,command=\"/usr/local/bin/ssh-tx-bridge\" ssh-ed25519 {k3_b64} k3\n");
    let r_wd = GuardianEngine::handle_request(
        &eng,
        Request::Apply {
            version: 1,
            resource: Resource::AuthorizedKeys,
            tx_id: "0000000000000000000000000000a003".into(),
            timeout_seconds: 15,
            reload_service: false,
            dry_run: false,
            initiator: None,
            changes: vec![Change {
                path: "/home/sshtx/.ssh/authorized_keys".into(),
                action: ChangeAction::Write,
                content_base64: Some(BASE64.encode(&lock_ak)),
                expected_sha256: Some(sha2),
            }],
        },
        "200:3",
    );
    assert_eq!(r_wd.state, TxState::PendingCommit);
    thread::sleep(Duration::from_millis(200));
    assert_eq!(fs::read_to_string(&ak_disk).unwrap(), rotated_ak);

    // 2. HostKeyAlias pinned SSH arguments for --verify-port.
    let kh = sb.root.join("kh");
    fs::write(
        &kh,
        "192.0.2.10 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey\n",
    )
    .unwrap();
    let prof = HostProfile {
        target: "sshtx@192.0.2.10".into(),
        port: Some(2222),
        identity_file: Some("/id_new".into()),
        known_hosts_file: kh.to_str().unwrap().to_string(),
    };
    let args = build_ssh_args_with_alias(&prof, true, Some("192.0.2.10"));
    assert!(args.contains(&"HostKeyAlias=192.0.2.10".to_string()));
    assert!(!args.contains(&"CheckHostIP=yes".to_string()));
    assert!(args.windows(2).any(|w| w == ["-p", "2222"]));
    assert!(args.windows(2).any(|w| w == ["-i", "/id_new"]));
}

#[cfg(target_os = "linux")]
#[test]
fn wb_linux_kernel_primitives() {
    use ssh_tx::sshd::{check_disk_space, validate_sshd_path_fs, TxLock};
    use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};

    let sb = TempSandbox::new("unix_kern");
    let lock_path = sb.root.join("lock");
    let l1 = TxLock::try_acquire(&lock_path).unwrap();
    assert!(matches!(
        TxLock::try_acquire(&lock_path),
        Err(ErrorCode::TxLocked)
    ));
    drop(l1);
    assert!(TxLock::try_acquire(&lock_path).is_ok());

    let etc_ssh = sb.root.join("etc_ssh");
    fs::create_dir_all(etc_ssh.join("sshd_config.d")).unwrap();
    symlink("/tmp/evil", etc_ssh.join("sshd_config.d/99-sym.conf")).unwrap();
    assert_eq!(
        validate_sshd_path_fs(&etc_ssh, "/etc/ssh/sshd_config.d/99-sym.conf"),
        Err(ErrorCode::SymlinkDetected)
    );

    fs::set_permissions(
        etc_ssh.join("sshd_config.d"),
        fs::Permissions::from_mode(0o777),
    )
    .unwrap();
    assert_eq!(
        validate_sshd_path_fs(&etc_ssh, "/etc/ssh/sshd_config.d/99-ok.conf"),
        Err(ErrorCode::SymlinkDetected)
    );
    fs::set_permissions(
        etc_ssh.join("sshd_config.d"),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap();

    assert!(check_disk_space(&sb.root, 4096).is_ok());

    let sec = sb.root.join("secret.tx");
    atomic_write_durable(&sec, b"token", Some(0o600), None).unwrap();
    let mode = fs::metadata(&sec).unwrap().mode() & 0o777;
    assert_eq!(mode, 0o600);
}

// ---------------------------------------------------------------------------
// v0.3: firewall transactions, dry-run, audit log
// ---------------------------------------------------------------------------

const NFT_BASE: &[u8] = b"#!/usr/sbin/nft -f\nflush ruleset\ntable inet filter {\n  chain input { type filter hook input priority 0; policy accept; }\n}\n";

fn fw_apply(tx_id: &str, path: &str, content: &[u8], expected: Option<String>) -> Request {
    Request::Apply {
        version: 1,
        resource: Resource::Firewall,
        tx_id: tx_id.to_string(),
        timeout_seconds: 30,
        reload_service: true,
        dry_run: false,
        initiator: Some("test".into()),
        changes: vec![Change {
            path: path.to_string(),
            action: ChangeAction::Write,
            content_base64: Some(BASE64.encode(content)),
            expected_sha256: expected,
        }],
    }
}

fn nft_sandbox(sb: &TempSandbox) -> PathBuf {
    let p = sb.root.join("fs_root/etc/nftables.conf");
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(&p, NFT_BASE).unwrap();
    p
}

fn wait_for_idle(eng: &Arc<Mutex<GuardianEngine<MockSystemOps>>>) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        let dir = eng.lock().unwrap().state_dir.clone();
        if read_active_tx(&dir).unwrap().is_none() {
            return;
        }
        thread::sleep(Duration::from_millis(20));
    }
    panic!("transaction did not resolve");
}

#[test]
fn wb_firewall_path_policy() {
    use FirewallBackend::*;
    for (p, b) in [
        ("/etc/nftables.conf", Nftables),
        ("/etc/nftables.d/10-web.nft", Nftables),
        ("/etc/ufw/user.rules", Ufw),
        ("/etc/ufw/before6.rules", Ufw),
        ("/etc/firewalld/firewalld.conf", Firewalld),
        ("/etc/firewalld/zones/public.xml", Firewalld),
    ] {
        assert_eq!(validate_firewall_path_lexical(p), Ok(b), "{p}");
    }
    for p in [
        "/etc/nftables.d/../shadow",
        "/etc/nftables.d/.hidden.nft",
        "/etc/nftables.d/web.conf",
        "/etc/nftables.d/sub/x.nft",
        "/etc/ufw/ufw.conf",
        "/etc/firewalld/zones/public.txt",
        "etc/nftables.conf",
        "/etc/nftables.conf/",
    ] {
        assert!(validate_firewall_path_lexical(p).is_err(), "{p}");
    }
    let roots = TargetRoots::production();
    assert_eq!(
        resolve_target_path(&roots, "/etc/nftables.d/10-web.nft").unwrap(),
        PathBuf::from("/etc/nftables.d/10-web.nft")
    );
    // Firewall requires reload_service and rejects target_user on inspect.
    assert!(parse_and_validate_request(
        r#"{"op":"inspect","version":1,"resource":"firewall","target_user":"root"}"#
    )
    .is_err());
    let mut req = serde_json::to_value(fw_apply(
        "00000000000000000000000000000fa0",
        "/etc/nftables.conf",
        b"x",
        None,
    ))
    .unwrap();
    req["reload_service"] = json!(false);
    assert!(parse_and_validate_request(&req.to_string()).is_err());
}

#[test]
fn wb_protocol_audit_and_initiator_validation() {
    assert!(parse_and_validate_request(r#"{"op":"audit","version":1,"limit":20}"#).is_ok());
    assert!(parse_and_validate_request(r#"{"op":"audit","version":1}"#).is_ok());
    assert!(parse_and_validate_request(r#"{"op":"audit","version":1,"limit":0}"#).is_err());
    assert!(parse_and_validate_request(r#"{"op":"audit","version":1,"limit":51}"#).is_err());
    let mut req = serde_json::to_value(fw_apply(
        "00000000000000000000000000000fa1",
        "/etc/nftables.conf",
        b"x",
        None,
    ))
    .unwrap();
    assert!(parse_and_validate_request(&req.to_string()).is_ok());
    req["initiator"] = json!("Bad Initiator!");
    assert!(parse_and_validate_request(&req.to_string()).is_err());
    // Old clients (no dry_run / initiator fields) remain wire compatible.
    req.as_object_mut().unwrap().remove("initiator");
    assert!(parse_and_validate_request(&req.to_string()).is_ok());
}

#[test]
fn wb_firewall_commit_and_watchdog_restores_live_ruleset() {
    let sb = TempSandbox::new("fw_commit");
    let (eng, st) = new_test_engine(&sb);
    GuardianEngine::attach_watchdog(&eng);
    let conf = nft_sandbox(&sb);

    // Commit path.
    let new_rules = b"flush ruleset\ntable inet filter {\n  chain input { type filter hook input priority 0; policy drop; tcp dport 22 accept; }\n}\n";
    let r = GuardianEngine::handle_request(
        &eng,
        fw_apply(
            "00000000000000000000000000000fb1",
            "/etc/nftables.conf",
            new_rules,
            Some(sha256_hex(NFT_BASE)),
        ),
        "300:1",
    );
    assert_eq!(r.state, TxState::PendingCommit, "{r:?}");
    assert_eq!(st.fw_applies.load(Ordering::SeqCst), 1);
    let tok = r.data.unwrap()["commit_token"]
        .as_str()
        .unwrap()
        .to_string();
    let c = GuardianEngine::handle_request(
        &eng,
        Request::Commit {
            version: 1,
            tx_id: "00000000000000000000000000000fb1".into(),
            commit_token: tok,
        },
        "300:2",
    );
    assert_eq!(c.state, TxState::Committed);
    assert_eq!(fs::read(&conf).unwrap(), new_rules);
    assert!(st.fw_restores.lock().unwrap().is_empty());

    // Lockout path: Canary never commits -> watchdog restores files and the live ruleset.
    eng.lock().unwrap().timeout_override_ms = Some(80);
    let lockout = b"flush ruleset\ntable inet filter {\n  chain input { type filter hook input priority 0; policy drop; }\n}\n";
    let r2 = GuardianEngine::handle_request(
        &eng,
        fw_apply(
            "00000000000000000000000000000fb2",
            "/etc/nftables.conf",
            lockout,
            Some(sha256_hex(new_rules)),
        ),
        "300:3",
    );
    assert_eq!(r2.state, TxState::PendingCommit);
    assert_eq!(fs::read(&conf).unwrap(), lockout);
    wait_for_idle(&eng);
    assert_eq!(fs::read(&conf).unwrap(), new_rules);
    let restores = st.fw_restores.lock().unwrap().clone();
    assert_eq!(restores, vec![Some(MOCK_LIVE_RULESET.to_vec())]);
    let state_dir = eng.lock().unwrap().state_dir.clone();
    assert_eq!(
        find_history(&state_dir, "00000000000000000000000000000fb2")
            .unwrap()
            .state,
        TxState::RolledBack
    );
}

#[test]
fn wb_firewall_validation_and_load_failures_roll_back() {
    let sb = TempSandbox::new("fw_fail");
    let (eng, st) = new_test_engine(&sb);
    let conf = nft_sandbox(&sb);

    st.fw_validate_ok.store(false, Ordering::SeqCst);
    let r = GuardianEngine::handle_request(
        &eng,
        fw_apply(
            "00000000000000000000000000000fc1",
            "/etc/nftables.conf",
            b"table broken {",
            Some(sha256_hex(NFT_BASE)),
        ),
        "301:1",
    );
    assert_eq!(r.state, TxState::RolledBack);
    assert_eq!(r.error.unwrap().code, ErrorCode::ValidationFailed);
    assert_eq!(fs::read(&conf).unwrap(), NFT_BASE);
    assert_eq!(st.fw_applies.load(Ordering::SeqCst), 0);

    st.fw_validate_ok.store(true, Ordering::SeqCst);
    st.fw_apply_ok.store(false, Ordering::SeqCst);
    let r2 = GuardianEngine::handle_request(
        &eng,
        fw_apply(
            "00000000000000000000000000000fc2",
            "/etc/nftables.d/20-new.nft",
            b"add rule inet filter input tcp dport 80 accept\n",
            None,
        ),
        "301:2",
    );
    assert_eq!(r2.state, TxState::RolledBack);
    assert_eq!(r2.error.unwrap().code, ErrorCode::HealthcheckFailed);
    // Newly created drop-in removed again, runtime restored once.
    assert!(!sb.root.join("fs_root/etc/nftables.d/20-new.nft").exists());
    assert_eq!(st.fw_restores.lock().unwrap().len(), 2);
}

#[test]
fn wb_firewall_conflict_and_mixed_backends_rejected() {
    let sb = TempSandbox::new("fw_conflict");
    let (eng, st) = new_test_engine(&sb);
    let conf = nft_sandbox(&sb);

    *st.fw_conflict.lock().unwrap() = Some("firewalld.service is active".into());
    let r = GuardianEngine::handle_request(
        &eng,
        fw_apply(
            "00000000000000000000000000000fd1",
            "/etc/nftables.conf",
            b"flush ruleset\n",
            Some(sha256_hex(NFT_BASE)),
        ),
        "302:1",
    );
    assert_eq!(r.error.unwrap().code, ErrorCode::FirewallBackendConflict);
    assert_eq!(fs::read(&conf).unwrap(), NFT_BASE);
    *st.fw_conflict.lock().unwrap() = None;

    let mixed = Request::Apply {
        version: 1,
        resource: Resource::Firewall,
        tx_id: "00000000000000000000000000000fd2".into(),
        timeout_seconds: 30,
        reload_service: true,
        dry_run: false,
        initiator: None,
        changes: vec![
            Change {
                path: "/etc/nftables.d/a.nft".into(),
                action: ChangeAction::Write,
                content_base64: Some(BASE64.encode(b"x")),
                expected_sha256: None,
            },
            Change {
                path: "/etc/ufw/user.rules".into(),
                action: ChangeAction::Write,
                content_base64: Some(BASE64.encode(b"y")),
                expected_sha256: None,
            },
        ],
    };
    let r2 = GuardianEngine::handle_request(&eng, mixed, "302:2");
    assert_eq!(r2.error.unwrap().code, ErrorCode::ProtocolInvalid);
    // sshd paths are not firewall paths.
    let r3 = GuardianEngine::handle_request(
        &eng,
        fw_apply(
            "00000000000000000000000000000fd3",
            "/etc/ssh/sshd_config",
            b"x",
            None,
        ),
        "302:3",
    );
    assert_eq!(r3.error.unwrap().code, ErrorCode::PathForbidden);
}

#[test]
fn wb_dry_run_never_mutates_and_reports_lint_and_diff() {
    let sb = TempSandbox::new("dry_run");
    let (eng, st) = new_test_engine(&sb);
    let main = sb.root.join("etc_ssh/sshd_config");
    let orig = fs::read(&main).unwrap();

    let mut req = make_write_apply(
        "00000000000000000000000000000de1",
        "/etc/ssh/sshd_config",
        b"Port 22\nPasswordAuthentication no\nPubkeyAuthentication no\n",
        Some(sha256_hex(&orig)),
    );
    if let Request::Apply { dry_run, .. } = &mut req {
        *dry_run = true;
    }
    let r = GuardianEngine::handle_request(&eng, req, "400:1");
    assert!(r.ok, "{r:?}");
    assert_eq!(r.state, TxState::Idle);
    let data = r.data.unwrap();
    assert_eq!(data["dry_run"], json!(true));
    assert_eq!(data["would_apply"], json!(true));
    let warnings = data["warnings"].to_string();
    assert!(warnings.contains("PubkeyAuthentication no"), "{warnings}");
    let diff = data["files"][0]["diff"].as_str().unwrap();
    assert!(diff.contains("+PubkeyAuthentication no"), "{diff}");
    // Nothing touched: file, active.tx, reloads, history.
    assert_eq!(fs::read(&main).unwrap(), orig);
    let state_dir = eng.lock().unwrap().state_dir.clone();
    assert!(read_active_tx(&state_dir).unwrap().is_none());
    assert_eq!(st.reload_calls.load(Ordering::SeqCst), 0);
    assert!(find_history(&state_dir, "00000000000000000000000000000de1").is_none());
    assert!(!state_dir
        .join("dryrun/00000000000000000000000000000de1")
        .exists());

    // Stale precondition: dry-run reports the failure (with current sha) and still mutates nothing.
    let mut stale = make_write_apply(
        "00000000000000000000000000000de2",
        "/etc/ssh/sshd_config",
        b"Port 22\n",
        Some("0".repeat(64)),
    );
    if let Request::Apply { dry_run, .. } = &mut stale {
        *dry_run = true;
    }
    let r2 = GuardianEngine::handle_request(&eng, stale, "400:2");
    assert!(!r2.ok);
    let err = r2.error.unwrap();
    assert_eq!(err.code, ErrorCode::PreconditionFailed);
    assert!(err.message.contains(&sha256_hex(&orig)));
    assert_eq!(r2.data.unwrap()["would_apply"], json!(false));
    assert_eq!(fs::read(&main).unwrap(), orig);

    // Firewall dry-run lints a default-drop ruleset without an SSH accept.
    let sb2 = TempSandbox::new("dry_run_fw");
    let (eng2, _st2) = new_test_engine(&sb2);
    let conf = nft_sandbox(&sb2);
    let mut fw = fw_apply(
        "00000000000000000000000000000de3",
        "/etc/nftables.conf",
        b"flush ruleset\ntable inet filter { chain input { type filter hook input priority 0; policy drop; } }\n",
        Some(sha256_hex(NFT_BASE)),
    );
    if let Request::Apply { dry_run, .. } = &mut fw {
        *dry_run = true;
    }
    let r3 = GuardianEngine::handle_request(&eng2, fw, "401:1");
    assert!(r3.ok, "{r3:?}");
    let d3 = r3.data.unwrap();
    assert_eq!(d3["backend"], json!("nftables"));
    assert!(d3["warnings"].to_string().contains("lock you out"));
    assert_eq!(fs::read(&conf).unwrap(), NFT_BASE);
}

#[test]
fn wb_audit_log_records_every_transition() {
    let sb = TempSandbox::new("audit");
    let (eng, _st) = new_test_engine(&sb);
    GuardianEngine::attach_watchdog(&eng);
    let orig = fs::read(sb.root.join("etc_ssh/sshd_config")).unwrap();

    let mut dry = make_write_apply(
        "00000000000000000000000000000ab0",
        "/etc/ssh/sshd_config",
        b"Port 22\nLoginGraceTime 20\n",
        Some(sha256_hex(&orig)),
    );
    if let Request::Apply {
        dry_run, initiator, ..
    } = &mut dry
    {
        *dry_run = true;
        *initiator = Some("mcp".into());
    }
    GuardianEngine::handle_request(&eng, dry, "500:1");

    let r = GuardianEngine::handle_request(
        &eng,
        make_write_apply(
            "00000000000000000000000000000ab1",
            "/etc/ssh/sshd_config",
            b"Port 22\nLoginGraceTime 20\n",
            Some(sha256_hex(&orig)),
        ),
        "500:2",
    );
    let tok = r.data.unwrap()["commit_token"]
        .as_str()
        .unwrap()
        .to_string();
    GuardianEngine::handle_request(
        &eng,
        Request::Commit {
            version: 1,
            tx_id: "00000000000000000000000000000ab1".into(),
            commit_token: tok,
        },
        "500:3",
    );
    // Inspect/status are not audited.
    GuardianEngine::handle_request(
        &eng,
        Request::Status {
            version: 1,
            tx_id: "00000000000000000000000000000ab1".into(),
        },
        "500:4",
    );

    let a = GuardianEngine::handle_request(
        &eng,
        Request::Audit {
            version: 1,
            limit: 50,
        },
        "500:5",
    );
    assert!(a.ok);
    let records = a.data.unwrap()["records"].as_array().unwrap().clone();
    let events: Vec<(String, bool)> = records
        .iter()
        .map(|r| {
            (
                r["event"].as_str().unwrap().to_string(),
                r["dry_run"].as_bool().unwrap_or(false),
            )
        })
        .collect();
    assert_eq!(
        events,
        vec![
            ("apply".to_string(), true),
            ("apply".to_string(), false),
            ("commit".to_string(), false)
        ]
    );
    assert_eq!(records[0]["initiator"], json!("mcp"));
    assert_eq!(records[0]["paths"][0], json!("/etc/ssh/sshd_config"));
    assert_eq!(records[2]["state"], json!("COMMITTED"));

    // Watchdog rollbacks are audited too.
    eng.lock().unwrap().timeout_override_ms = Some(60);
    let cur = fs::read(sb.root.join("etc_ssh/sshd_config")).unwrap();
    GuardianEngine::handle_request(
        &eng,
        make_write_apply(
            "00000000000000000000000000000ab2",
            "/etc/ssh/sshd_config",
            b"Port 22\n",
            Some(sha256_hex(&cur)),
        ),
        "500:6",
    );
    wait_for_idle(&eng);
    let a2 = GuardianEngine::handle_request(
        &eng,
        Request::Audit {
            version: 1,
            limit: 1,
        },
        "500:7",
    );
    let last = a2.data.unwrap()["records"][0].clone();
    assert_eq!(last["event"], json!("watchdog_rollback"));
    assert_eq!(last["state"], json!("ROLLED_BACK"));
}

#[test]
fn wb_lint_and_diff_helpers() {
    let w = lint_sshd_content(
        "DenyUsers sshtx\nAllowUsers alice\nAuthenticationMethods publickey,password\nPort 2222\n",
        "sshtx",
    );
    let joined = w.join("\n");
    for needle in [
        "DenyUsers",
        "AllowUsers",
        "AuthenticationMethods",
        "--verify-port 2222",
    ] {
        assert!(joined.contains(needle), "missing {needle} in {joined}");
    }
    assert!(lint_sshd_content("LoginGraceTime 30\nAllowUsers sshtx ops\n", "sshtx").is_empty());

    assert!(
        lint_nft_content("chain input { policy drop; tcp dport 22 accept; }", &[22]).is_empty()
    );
    assert!(!lint_nft_content("chain input { policy drop; }", &[22]).is_empty());
    assert!(lint_nft_content("tcp dport 22 drop", &[22])
        .iter()
        .any(|m| m.contains("blocks the SSH port")));

    let d = line_diff("a\nb\nc\n", "a\nB\nc\nd\n", 4096);
    assert!(d.contains("-b") && d.contains("+B") && d.contains("+d") && d.contains(" a"));
    let truncated = line_diff("", &"x\n".repeat(5000), 64);
    assert!(truncated.ends_with("(diff truncated)\n"));
}

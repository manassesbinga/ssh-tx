use crate::engine::{LockGuard, SystemOps};
use crate::policy::{
    parse_proc_net_tcp_listening_ports, parse_proc_stat, parse_sshd_effective_ports,
    validate_authorized_keys_content, validate_authorized_keys_path_lexical,
    validate_firewall_path_lexical, FirewallBackend, SOCKET_PORT_DROPIN_LOGICAL,
};
use crate::protocol::{sha256_hex, ActivationMode, ErrorCode, InspectData, InspectFile};
use crate::state::{collect_sshd_files, resolve_target_path, TargetRoots};
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::mem;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::io::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

pub struct TxLock {
    file: File,
}

impl TxLock {
    pub fn try_acquire(lock_path: &Path) -> Result<Self, ErrorCode> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(lock_path)
            .map_err(|_| ErrorCode::TxLocked)?;
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc != 0 {
            return Err(ErrorCode::TxLocked);
        }
        Ok(Self { file })
    }
}

impl LockGuard for TxLock {}

pub struct LinuxSystemOps;

impl SystemOps for LinuxSystemOps {
    fn try_acquire_lock(&self, lock_path: &Path) -> Result<Box<dyn LockGuard>, ErrorCode> {
        TxLock::try_acquire(lock_path).map(|l| Box::new(l) as Box<dyn LockGuard>)
    }

    fn validate_path_fs(&self, roots: &TargetRoots, logical_path: &str) -> Result<(), ErrorCode> {
        validate_managed_path_fs(roots, logical_path)
    }

    fn lookup_user_owner(&self, username: &str) -> Result<(u32, u32), ErrorCode> {
        lookup_user_ids(username).map_err(|_| ErrorCode::PathForbidden)
    }

    fn check_disk_space(&self, state_dir: &Path, snapshot_bytes: u64) -> Result<(), ErrorCode> {
        check_disk_space(state_dir, snapshot_bytes)
    }

    fn detect_activation_mode(&self) -> (ActivationMode, String) {
        detect_activation_mode()
    }

    fn effective_ports(&self) -> Vec<u16> {
        get_configured_ports()
    }

    fn sshd_test(&self) -> bool {
        run_sshd_test()
    }

    fn reload_and_verify(
        &self,
        mode: ActivationMode,
        unit: &str,
        socket_dropin_changed: bool,
        allow_restart_fallback: bool,
    ) -> bool {
        reload_and_verify(mode, unit, socket_dropin_changed, allow_restart_fallback)
    }

    fn inspect_sshd(&self, roots: &TargetRoots) -> io::Result<InspectData> {
        inspect_sshd(&roots.etc_ssh_dir)
    }

    fn inspect_authorized_keys(
        &self,
        roots: &TargetRoots,
        target_user: &str,
    ) -> Result<InspectData, ErrorCode> {
        inspect_authorized_keys(roots, target_user)
    }

    fn firewall_conflict(&self, backend: FirewallBackend) -> Option<String> {
        crate::firewall::conflict(backend)
    }

    fn firewall_runtime_snapshot(
        &self,
        backend: FirewallBackend,
    ) -> Result<Option<Vec<u8>>, ErrorCode> {
        crate::firewall::runtime_snapshot(backend)
    }

    fn firewall_validate(&self, backend: FirewallBackend) -> bool {
        crate::firewall::validate(backend)
    }

    fn firewall_apply(&self, backend: FirewallBackend) -> bool {
        crate::firewall::apply(backend)
    }

    fn firewall_restore(&self, backend: FirewallBackend, runtime: Option<&[u8]>) -> bool {
        crate::firewall::restore(backend, runtime)
    }

    fn inspect_firewall(&self, roots: &TargetRoots) -> Result<InspectData, ErrorCode> {
        crate::firewall::inspect(roots)
    }

    fn sshd_test_staged(&self, main_config: &Path) -> Option<(bool, Vec<u16>)> {
        let ok = Command::new("/usr/sbin/sshd")
            .arg("-t")
            .arg("-f")
            .arg(main_config)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .ok()?
            .success();
        if !ok {
            return Some((false, Vec::new()));
        }
        let out = Command::new("/usr/sbin/sshd")
            .arg("-T")
            .arg("-f")
            .arg(main_config)
            .output()
            .ok()?;
        Some((
            true,
            parse_sshd_effective_ports(&String::from_utf8_lossy(&out.stdout)),
        ))
    }

    fn firewall_validate_staged(
        &self,
        backend: FirewallBackend,
        staged_main: &Path,
    ) -> Option<bool> {
        crate::firewall::validate_staged(backend, staged_main)
    }

    fn relabel(&self, path: &Path) {
        crate::firewall::selinux_relabel(path);
    }

    fn selinux_enforcing(&self) -> bool {
        crate::firewall::selinux_enforcing()
    }
}

impl Drop for TxLock {
    fn drop(&mut self) {
        unsafe {
            libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

pub fn lookup_user_ids(username: &str) -> Result<(u32, u32), ErrorCode> {
    let c_user = CString::new(username).map_err(|_| ErrorCode::UnauthorizedPeer)?;
    let pw = unsafe { libc::getpwnam(c_user.as_ptr()) };
    if pw.is_null() {
        return Err(ErrorCode::UnauthorizedPeer);
    }
    let (uid, gid) = unsafe { ((*pw).pw_uid, (*pw).pw_gid) };
    Ok((uid, gid))
}

/// Validates peer identity on the Unix socket: `SO_PEERCRED`, `/proc/<pid>/exe`, and ancestor `sshd-session`/`sshd`.
pub fn authenticate_peer(
    stream: &UnixStream,
    expected_uid: u32,
    expected_gid: u32,
    expected_exe: &Path,
) -> Result<String, ErrorCode> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut libc::ucred as *mut libc::c_void,
            &mut len,
        )
    };
    if rc != 0 || len as usize != mem::size_of::<libc::ucred>() {
        return Err(ErrorCode::UnauthorizedPeer);
    }
    if cred.uid != expected_uid || cred.gid != expected_gid || cred.pid <= 1 {
        return Err(ErrorCode::UnauthorizedPeer);
    }

    let exe_path = format!("/proc/{}/exe", cred.pid);
    let actual_exe = fs::read_link(&exe_path).map_err(|_| ErrorCode::UnauthorizedPeer)?;
    if actual_exe != expected_exe {
        return Err(ErrorCode::UnauthorizedPeer);
    }

    find_sshd_ancestor_session_id(cred.pid)
}

pub fn find_sshd_ancestor_session_id(start_pid: i32) -> Result<String, ErrorCode> {
    let mut cur_pid = start_pid;
    for _ in 0..8 {
        if cur_pid <= 1 {
            return Err(ErrorCode::UnauthorizedPeer);
        }
        let stat_path = format!("/proc/{cur_pid}/stat");
        let stat_content =
            fs::read_to_string(&stat_path).map_err(|_| ErrorCode::UnauthorizedPeer)?;
        let info = parse_proc_stat(&stat_content).ok_or(ErrorCode::UnauthorizedPeer)?;
        if info.state == 'Z' {
            return Err(ErrorCode::UnauthorizedPeer);
        }
        if cur_pid != start_pid && (info.comm == "sshd-session" || info.comm == "sshd") {
            return Ok(format!("{cur_pid}:{}", info.starttime));
        }
        cur_pid = info.ppid;
    }
    Err(ErrorCode::UnauthorizedPeer)
}

pub fn validate_managed_path_fs(roots: &TargetRoots, logical_path: &str) -> Result<(), ErrorCode> {
    if logical_path == SOCKET_PORT_DROPIN_LOGICAL {
        let target = resolve_target_path(roots, logical_path)?;
        if roots.systemd_socket_d_dir == Path::new("/etc/systemd/system/ssh.socket.d") {
            for dir in [
                Path::new("/"),
                Path::new("/etc"),
                Path::new("/etc/systemd"),
                Path::new("/etc/systemd/system"),
                Path::new("/etc/systemd/system/ssh.socket.d"),
            ] {
                check_parent_dir_safe(dir)?;
            }
            return check_target_safe(&target);
        }
        return check_fs_dir_and_target(&roots.systemd_socket_d_dir, None, &target);
    }

    if validate_firewall_path_lexical(logical_path).is_ok() {
        let target = resolve_target_path(roots, logical_path)?;
        if roots.fs_root == Path::new("/") {
            let mut chain: Vec<&Path> = Path::new(logical_path).ancestors().skip(1).collect();
            chain.reverse();
            for dir in chain {
                check_parent_dir_safe(dir)?;
            }
        } else if let Some(parent) = target.parent() {
            check_parent_dir_safe(parent)?;
        }
        return check_target_safe(&target);
    }

    if let Ok(user) = validate_authorized_keys_path_lexical(logical_path) {
        lookup_user_ids(&user).map_err(|_| ErrorCode::PathForbidden)?;
        let target = resolve_target_path(roots, logical_path)?;
        if roots.fs_root == Path::new("/") {
            if user == "root" {
                for dir in [Path::new("/"), Path::new("/root")] {
                    check_parent_dir_safe(dir)?;
                }
                check_ssh_dotdir_safe(Path::new("/root/.ssh"))?;
            } else {
                let user_home = PathBuf::from("/home").join(&user);
                let dot_ssh = user_home.join(".ssh");
                for dir in [Path::new("/"), Path::new("/home"), user_home.as_path()] {
                    check_parent_dir_safe(dir)?;
                }
                check_ssh_dotdir_safe(&dot_ssh)?;
            }
            return check_target_safe(&target);
        }
        if let Some(ssh_dir) = target.parent() {
            if ssh_dir.exists() {
                check_ssh_dotdir_safe(ssh_dir)?;
            }
        }
        return check_target_safe(&target);
    }

    validate_sshd_path_fs(&roots.etc_ssh_dir, logical_path)
}

/// Checks `lstat()` on parent chain (`/` .. target parent) and regular-file invariant on target.
pub fn validate_sshd_path_fs(etc_ssh_dir: &Path, logical_path: &str) -> Result<(), ErrorCode> {
    let target = resolve_target_path(
        &TargetRoots::from_etc_ssh_dir(etc_ssh_dir.to_path_buf()),
        logical_path,
    )?;
    let check_parents: &[&Path] = if etc_ssh_dir == Path::new("/etc/ssh") {
        if logical_path.starts_with("/etc/ssh/sshd_config.d/") {
            &[
                Path::new("/"),
                Path::new("/etc"),
                Path::new("/etc/ssh"),
                Path::new("/etc/ssh/sshd_config.d"),
            ]
        } else {
            &[Path::new("/"), Path::new("/etc"), Path::new("/etc/ssh")]
        }
    } else if logical_path.starts_with("/etc/ssh/sshd_config.d/") {
        return check_fs_dir_and_target(
            etc_ssh_dir,
            Some(&etc_ssh_dir.join("sshd_config.d")),
            &target,
        );
    } else {
        return check_fs_dir_and_target(etc_ssh_dir, None, &target);
    };

    for dir in check_parents {
        check_parent_dir_safe(dir)?;
    }
    check_target_safe(&target)
}

fn check_fs_dir_and_target(
    base: &Path,
    sub: Option<&Path>,
    target: &Path,
) -> Result<(), ErrorCode> {
    check_parent_dir_safe(base)?;
    if let Some(s) = sub {
        if s.exists() {
            check_parent_dir_safe(s)?;
        }
    }
    check_target_safe(target)
}

fn check_parent_dir_safe(dir: &Path) -> Result<(), ErrorCode> {
    let meta = match fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err(ErrorCode::PathForbidden),
    };
    if meta.file_type().is_symlink() {
        return Err(ErrorCode::SymlinkDetected);
    }
    if !meta.file_type().is_dir() {
        return Err(ErrorCode::PathForbidden);
    }
    if (meta.mode() & 0o002) != 0 {
        return Err(ErrorCode::SymlinkDetected);
    }
    Ok(())
}

fn check_ssh_dotdir_safe(dir: &Path) -> Result<(), ErrorCode> {
    let meta = match fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err(ErrorCode::PathForbidden),
    };
    if meta.file_type().is_symlink() {
        return Err(ErrorCode::SymlinkDetected);
    }
    if !meta.file_type().is_dir() {
        return Err(ErrorCode::PathForbidden);
    }
    if (meta.mode() & 0o022) != 0 {
        return Err(ErrorCode::SymlinkDetected);
    }
    Ok(())
}

fn check_target_safe(target: &Path) -> Result<(), ErrorCode> {
    match fs::symlink_metadata(target) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(ErrorCode::SymlinkDetected);
            }
            if !meta.file_type().is_file() {
                return Err(ErrorCode::PathForbidden);
            }
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(ErrorCode::PathForbidden),
    }
}

pub fn check_disk_space(state_dir: &Path, snapshot_bytes: u64) -> Result<(), ErrorCode> {
    let c_path = CString::new(state_dir.to_string_lossy().as_bytes())
        .map_err(|_| ErrorCode::InsufficientDiskSpace)?;
    let mut stat: libc::statvfs = unsafe { mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
    if rc != 0 {
        return Err(ErrorCode::InsufficientDiskSpace);
    }
    let block_size = if stat.f_frsize > 0 {
        stat.f_frsize as u64
    } else {
        stat.f_bsize as u64
    };
    let avail = (stat.f_bavail as u64).saturating_mul(block_size);
    let required = (10 * 1024 * 1024u64).saturating_add(snapshot_bytes.saturating_mul(3));
    if avail < required {
        return Err(ErrorCode::InsufficientDiskSpace);
    }
    Ok(())
}

pub fn detect_activation_mode() -> (ActivationMode, String) {
    if systemctl_is_active("ssh.socket") {
        return (ActivationMode::Socket, "ssh.socket".to_string());
    }
    if systemctl_is_active("ssh.service") {
        return (ActivationMode::Service, "ssh.service".to_string());
    }
    if systemctl_is_active("sshd.service") {
        return (ActivationMode::Service, "sshd.service".to_string());
    }
    // Check unit existence when inactive (e.g., degraded fallback).
    if systemctl_unit_exists("ssh.socket") {
        (ActivationMode::Socket, "ssh.socket".to_string())
    } else if systemctl_unit_exists("sshd.service") {
        (ActivationMode::Service, "sshd.service".to_string())
    } else {
        (ActivationMode::Service, "ssh.service".to_string())
    }
}

fn systemctl_bin() -> &'static str {
    if Path::new("/usr/bin/systemctl").exists() {
        "/usr/bin/systemctl"
    } else {
        "/bin/systemctl"
    }
}

pub(crate) fn systemctl_is_active(unit: &str) -> bool {
    Command::new(systemctl_bin())
        .args(["is-active", "--quiet", unit])
        .status()
        .is_ok_and(|s| s.success())
}

fn systemctl_unit_exists(unit: &str) -> bool {
    Command::new(systemctl_bin())
        .args(["cat", unit])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

pub fn run_sshd_test() -> bool {
    let privsep_dir = Path::new("/run/sshd");
    if !privsep_dir.exists() {
        let _ = ensure_dir_mode(privsep_dir, 0o755, Some((0, 0)));
    }
    Command::new("/usr/sbin/sshd")
        .arg("-t")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

pub fn get_configured_ports() -> Vec<u16> {
    let out = match Command::new("/usr/sbin/sshd").arg("-T").output() {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).into_owned(),
        _ => return vec![22],
    };
    parse_sshd_effective_ports(&out)
}

pub fn check_tcp_listening(ports: &[u16]) -> bool {
    let mut listening = Vec::new();
    for proc_file in ["/proc/net/tcp", "/proc/net/tcp6"] {
        if let Ok(content) = fs::read_to_string(proc_file) {
            listening.extend(parse_proc_net_tcp_listening_ports(&content));
        }
    }
    ports.iter().any(|p| listening.contains(p))
}

fn wait_for_tcp_listening(ports: &[u16], timeout: Duration) -> bool {
    if check_tcp_listening(ports) {
        return true;
    }
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        thread::sleep(Duration::from_millis(50));
        if check_tcp_listening(ports) {
            return true;
        }
    }
    false
}

pub fn reload_and_verify(
    mode: ActivationMode,
    unit: &str,
    socket_dropin_changed: bool,
    allow_restart_fallback: bool,
) -> bool {
    match mode {
        ActivationMode::Socket => {
            if socket_dropin_changed {
                let daemon_ok = Command::new(systemctl_bin())
                    .args(["daemon-reload"])
                    .status()
                    .is_ok_and(|s| s.success());
                if !daemon_ok {
                    return false;
                }
                let sock_ok = Command::new(systemctl_bin())
                    .args(["restart", "ssh.socket"])
                    .status()
                    .is_ok_and(|s| s.success());
                if !sock_ok {
                    return false;
                }
            }
            if systemctl_is_active("ssh.service") {
                let reloaded = Command::new(systemctl_bin())
                    .args(["reload", "ssh.service"])
                    .status()
                    .is_ok_and(|s| s.success());
                if !reloaded && allow_restart_fallback {
                    let _ = Command::new(systemctl_bin())
                        .args(["restart", "ssh.service"])
                        .status();
                } else if !reloaded {
                    return false;
                }
            }
            if !systemctl_is_active("ssh.socket") {
                if !allow_restart_fallback {
                    return false;
                }
                let ok = Command::new(systemctl_bin())
                    .args(["restart", "ssh.socket"])
                    .status()
                    .is_ok_and(|s| s.success());
                if !ok || !systemctl_is_active("ssh.socket") {
                    return false;
                }
            }
            let ports = get_configured_ports();
            wait_for_tcp_listening(&ports, Duration::from_millis(1500))
        }
        ActivationMode::Service => {
            let reloaded = Command::new(systemctl_bin())
                .args(["reload", unit])
                .status()
                .is_ok_and(|s| s.success());
            let ports = get_configured_ports();
            let mut healthy = reloaded
                && wait_for_tcp_listening(&ports, Duration::from_millis(1500))
                && systemctl_is_active(unit);
            if !healthy && allow_restart_fallback {
                let restarted = Command::new(systemctl_bin())
                    .args(["restart", unit])
                    .status()
                    .is_ok_and(|s| s.success());
                if restarted {
                    healthy = systemctl_is_active(unit)
                        && wait_for_tcp_listening(&ports, Duration::from_millis(1500));
                }
            }
            healthy
        }
    }
}

pub fn inspect_sshd(etc_ssh_dir: &Path) -> io::Result<InspectData> {
    let (activation_mode, service_unit) = detect_activation_mode();
    let config_valid = run_sshd_test();
    let mut files = Vec::new();
    for (logical, path) in collect_sshd_files(etc_ssh_dir)? {
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.file_type().is_file() => {
                let bytes = fs::read(&path)?;
                files.push(InspectFile {
                    path: logical,
                    present: true,
                    sha256: Some(sha256_hex(&bytes)),
                    mode: Some(format!("{:04o}", meta.mode() & 0o7777)),
                });
            }
            Ok(_) => {
                files.push(InspectFile {
                    path: logical,
                    present: false,
                    sha256: None,
                    mode: None,
                });
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                files.push(InspectFile {
                    path: logical,
                    present: false,
                    sha256: None,
                    mode: None,
                });
            }
            Err(e) => return Err(e),
        }
    }
    let effective_ports = Some(get_configured_ports());
    Ok(InspectData {
        activation_mode,
        service_unit,
        config_valid,
        effective_ports,
        files,
        backend: None,
    })
}

pub fn inspect_authorized_keys(
    roots: &TargetRoots,
    target_user: &str,
) -> Result<InspectData, ErrorCode> {
    if !crate::policy::is_valid_posix_username(target_user) {
        return Err(ErrorCode::PathForbidden);
    }
    let logical = if target_user == "root" {
        "/root/.ssh/authorized_keys".to_string()
    } else {
        format!("/home/{target_user}/.ssh/authorized_keys")
    };
    validate_managed_path_fs(roots, &logical)?;
    let target = resolve_target_path(roots, &logical)?;
    let (activation_mode, service_unit) = detect_activation_mode();
    let require_forced = target_user == "sshtx";

    let (file_info, config_valid) = match fs::symlink_metadata(&target) {
        Ok(meta) if meta.file_type().is_file() => {
            let bytes = fs::read(&target).map_err(|_| ErrorCode::PathForbidden)?;
            let valid = std::str::from_utf8(&bytes)
                .is_ok_and(|s| validate_authorized_keys_content(s, require_forced).is_ok());
            (
                InspectFile {
                    path: logical,
                    present: true,
                    sha256: Some(sha256_hex(&bytes)),
                    mode: Some(format!("{:04o}", meta.mode() & 0o7777)),
                },
                valid,
            )
        }
        Ok(_) => return Err(ErrorCode::PathForbidden),
        Err(e) if e.kind() == io::ErrorKind::NotFound => (
            InspectFile {
                path: logical,
                present: false,
                sha256: None,
                mode: None,
            },
            false,
        ),
        Err(_) => return Err(ErrorCode::PathForbidden),
    };

    Ok(InspectData {
        activation_mode,
        service_unit,
        config_valid,
        effective_ports: None,
        files: vec![file_info],
        backend: None,
    })
}

pub fn ensure_dir_mode(dir: &Path, mode: u32, owner: Option<(u32, u32)>) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    let c_dir = CString::new(dir.to_string_lossy().as_bytes())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    if let Some((uid, gid)) = owner {
        if unsafe { libc::chown(c_dir.as_ptr(), uid, gid) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    if unsafe { libc::chmod(c_dir.as_ptr(), mode as libc::mode_t) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn set_path_mode_owner(path: &Path, mode: u32, owner: (u32, u32)) -> io::Result<()> {
    let c_path = CString::new(path.to_string_lossy().as_bytes())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    if unsafe { libc::chown(c_path.as_ptr(), owner.0, owner.1) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::chmod(c_path.as_ptr(), mode as libc::mode_t) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn resolve_socket_target(p: &str) -> PathBuf {
    PathBuf::from(p)
}

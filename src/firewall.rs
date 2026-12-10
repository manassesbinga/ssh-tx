//! Linux firewall backends (nftables, ufw, firewalld) and SELinux helpers used by the guardian.
//!
//! Transaction semantics per backend:
//! - nftables: the live ruleset is captured with `nft list ruleset` before mutation; files are
//!   checked with `nft -c -f /etc/nftables.conf` and loaded with `nft -f /etc/nftables.conf`
//!   (same as `systemctl reload nftables`). Rollback restores the files and atomically reloads
//!   the captured ruleset (`flush ruleset` + snapshot, in one `nft -f` transaction).
//! - ufw: rule files are applied with `ufw reload` (only when ufw is active); rollback restores
//!   the files and reloads again.
//! - firewalld: files are checked with `firewall-cmd --check-config` and applied with
//!   `firewall-cmd --reload`; rollback restores the files and reloads again.

use crate::policy::{validate_firewall_path_lexical, FirewallBackend, NFT_MAIN_CONF};
use crate::protocol::{sha256_hex, ActivationMode, ErrorCode, InspectData, InspectFile};
use crate::sshd::systemctl_is_active;
use crate::state::{resolve_target_path, TargetRoots};
use std::fs;
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::{Command, Stdio};

const NFT_BINS: &[&str] = &["/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft"];
const UFW_BINS: &[&str] = &["/usr/sbin/ufw", "/sbin/ufw", "/usr/bin/ufw"];
const FIREWALL_CMD_BINS: &[&str] = &["/usr/bin/firewall-cmd", "/bin/firewall-cmd"];
const RESTORECON_BINS: &[&str] = &["/usr/sbin/restorecon", "/sbin/restorecon"];

fn find_bin(candidates: &[&'static str]) -> Option<&'static str> {
    candidates.iter().copied().find(|p| Path::new(p).exists())
}

/// Runs a firewall tool; on failure its stderr goes to the guardian's journal for operators.
fn run_ok(bin: &str, args: &[&str]) -> bool {
    match Command::new(bin)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
    {
        Ok(out) if out.status.success() => true,
        Ok(out) => {
            let err = String::from_utf8_lossy(&out.stderr);
            let tail: Vec<&str> = err.lines().rev().take(5).collect();
            eprintln!(
                "{bin} {} failed ({}): {}",
                args.join(" "),
                out.status,
                tail.into_iter().rev().collect::<Vec<_>>().join(" | ")
            );
            false
        }
        Err(e) => {
            eprintln!("{bin}: cannot execute: {e}");
            false
        }
    }
}

/// ufw is "active" when `/etc/ufw/ufw.conf` says `ENABLED=yes` (what ufw itself uses at boot).
/// Reading the file avoids `ufw status`, a slow Python start-up on every transaction.
pub fn ufw_active() -> bool {
    if find_bin(UFW_BINS).is_none() {
        return false;
    }
    fs::read_to_string("/etc/ufw/ufw.conf").is_ok_and(|c| {
        c.lines()
            .map(str::trim)
            .any(|l| l.eq_ignore_ascii_case("ENABLED=yes"))
    })
}

fn firewalld_active() -> bool {
    systemctl_is_active("firewalld.service")
}

/// Returns a reason when `backend` must not be managed right now.
pub fn conflict(backend: FirewallBackend) -> Option<String> {
    match backend {
        FirewallBackend::Nftables => {
            if find_bin(NFT_BINS).is_none() {
                return Some("nft binary not found; install the nftables package.".to_string());
            }
            if firewalld_active() {
                return Some(
                    "firewalld.service is active and owns the nftables ruleset; manage it through the firewalld backend (/etc/firewalld/...)."
                        .to_string(),
                );
            }
            if ufw_active() {
                return Some(
                    "ufw is active; manage rules through the ufw backend (/etc/ufw/*.rules)."
                        .to_string(),
                );
            }
            None
        }
        FirewallBackend::Ufw => {
            if find_bin(UFW_BINS).is_none() {
                return Some("ufw binary not found; install the ufw package.".to_string());
            }
            if firewalld_active() {
                return Some(
                    "firewalld.service is active; ufw and firewalld must not manage the same host."
                        .to_string(),
                );
            }
            None
        }
        FirewallBackend::Firewalld => {
            if find_bin(FIREWALL_CMD_BINS).is_none() {
                return Some("firewall-cmd not found; install firewalld.".to_string());
            }
            if !firewalld_active() {
                return Some("firewalld.service is not running.".to_string());
            }
            None
        }
    }
}

pub fn runtime_snapshot(backend: FirewallBackend) -> Result<Option<Vec<u8>>, ErrorCode> {
    match backend {
        FirewallBackend::Nftables => {
            let nft = find_bin(NFT_BINS).ok_or(ErrorCode::HealthcheckFailed)?;
            let out = Command::new(nft)
                .args(["list", "ruleset"])
                .stdin(Stdio::null())
                .stderr(Stdio::null())
                .output()
                .map_err(|_| ErrorCode::HealthcheckFailed)?;
            if !out.status.success() {
                return Err(ErrorCode::HealthcheckFailed);
            }
            Ok(Some(out.stdout))
        }
        FirewallBackend::Ufw | FirewallBackend::Firewalld => Ok(None),
    }
}

pub fn validate(backend: FirewallBackend) -> bool {
    match backend {
        FirewallBackend::Nftables => {
            find_bin(NFT_BINS).is_some_and(|nft| run_ok(nft, &["-c", "-f", NFT_MAIN_CONF]))
        }
        // ufw validates while reloading; a failed reload rolls the transaction back.
        FirewallBackend::Ufw => true,
        FirewallBackend::Firewalld => {
            find_bin(FIREWALL_CMD_BINS).is_some_and(|fw| run_ok(fw, &["--check-config"]))
        }
    }
}

pub fn apply(backend: FirewallBackend) -> bool {
    match backend {
        FirewallBackend::Nftables => {
            find_bin(NFT_BINS).is_some_and(|nft| run_ok(nft, &["-f", NFT_MAIN_CONF]))
        }
        FirewallBackend::Ufw => {
            if !ufw_active() {
                return true;
            }
            find_bin(UFW_BINS).is_some_and(|ufw| run_ok(ufw, &["reload"]))
        }
        FirewallBackend::Firewalld => {
            find_bin(FIREWALL_CMD_BINS).is_some_and(|fw| run_ok(fw, &["--reload"]))
        }
    }
}

/// Builds the atomic nft script that replaces the whole ruleset with a captured snapshot.
pub fn nft_restore_script(runtime: &[u8]) -> Vec<u8> {
    let mut script = b"flush ruleset\n".to_vec();
    script.extend_from_slice(runtime);
    if !script.ends_with(b"\n") {
        script.push(b'\n');
    }
    script
}

pub fn restore(backend: FirewallBackend, runtime: Option<&[u8]>) -> bool {
    match backend {
        FirewallBackend::Nftables => {
            let Some(nft) = find_bin(NFT_BINS) else {
                return false;
            };
            let Some(snapshot) = runtime else {
                // No captured ruleset: fall back to reloading the restored files.
                return run_ok(nft, &["-f", NFT_MAIN_CONF]);
            };
            let Ok(mut child) = Command::new(nft)
                .args(["-f", "-"])
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
            else {
                return false;
            };
            if let Some(mut stdin) = child.stdin.take() {
                if stdin.write_all(&nft_restore_script(snapshot)).is_err() {
                    let _ = child.kill();
                    let _ = child.wait();
                    return false;
                }
            }
            child.wait().is_ok_and(|s| s.success())
        }
        FirewallBackend::Ufw | FirewallBackend::Firewalld => apply(backend),
    }
}

pub fn validate_staged(backend: FirewallBackend, staged_main: &Path) -> Option<bool> {
    match backend {
        FirewallBackend::Nftables => {
            let nft = find_bin(NFT_BINS)?;
            let path = staged_main.to_str()?;
            Some(run_ok(nft, &["-c", "-f", path]))
        }
        FirewallBackend::Ufw | FirewallBackend::Firewalld => None,
    }
}

fn detect_backend() -> FirewallBackend {
    if firewalld_active() {
        FirewallBackend::Firewalld
    } else if ufw_active() {
        FirewallBackend::Ufw
    } else {
        FirewallBackend::Nftables
    }
}

fn managed_logical_paths(roots: &TargetRoots, backend: FirewallBackend) -> Vec<String> {
    let mut paths: Vec<String> = backend
        .fixed_paths()
        .iter()
        .map(|s| s.to_string())
        .collect();
    if let Some((dir, _)) = backend.dropin_dir() {
        let real = roots.fs_root.join(dir.trim_start_matches('/'));
        if let Ok(entries) = fs::read_dir(real) {
            let mut extra: Vec<String> = entries
                .flatten()
                .filter_map(|e| e.file_name().to_str().map(|n| format!("{dir}/{n}")))
                .filter(|l| validate_firewall_path_lexical(l).is_ok())
                .collect();
            extra.sort();
            paths.extend(extra);
        }
    }
    paths
}

pub fn inspect(roots: &TargetRoots) -> Result<InspectData, ErrorCode> {
    let backend = detect_backend();
    let mut files = Vec::new();
    for logical in managed_logical_paths(roots, backend) {
        let target = resolve_target_path(roots, &logical)?;
        match fs::symlink_metadata(&target) {
            Ok(meta) if meta.file_type().is_file() => {
                let bytes = fs::read(&target).map_err(|_| ErrorCode::PathForbidden)?;
                files.push(InspectFile {
                    path: logical,
                    present: true,
                    sha256: Some(sha256_hex(&bytes)),
                    mode: Some(format!("{:04o}", meta.mode() & 0o7777)),
                });
            }
            _ => files.push(InspectFile {
                path: logical,
                present: false,
                sha256: None,
                mode: None,
            }),
        }
    }
    let config_valid = match backend {
        FirewallBackend::Nftables => validate(backend),
        FirewallBackend::Ufw => ufw_active(),
        FirewallBackend::Firewalld => validate(backend),
    };
    Ok(InspectData {
        activation_mode: ActivationMode::Service,
        service_unit: backend.service_unit().to_string(),
        config_valid,
        effective_ports: None,
        files,
        backend: Some(backend.as_str().to_string()),
    })
}

pub fn selinux_enforcing() -> bool {
    fs::read_to_string("/sys/fs/selinux/enforce").is_ok_and(|s| s.trim() == "1")
}

/// Restores the default SELinux context of `path` (best effort; no-op without SELinux).
pub fn selinux_relabel(path: &Path) {
    if !Path::new("/sys/fs/selinux/enforce").exists() {
        return;
    }
    if let (Some(bin), Some(p)) = (find_bin(RESTORECON_BINS), path.to_str()) {
        let _ = run_ok(bin, &["-F", p]);
    }
}

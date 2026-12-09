# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 0.2.x   | Yes       |
| 0.1.x   | Yes       |

## Security Architecture Summary

`ssh-tx` is designed so an AI agent or remote operator can modify OpenSSH server configuration without holding direct interactive shell access or unconstrained root privileges:

- **ForcedCommand Bridge**: Client SSH keys under `sshtx` must be restricted with `restrict,command="/usr/local/bin/ssh-tx-bridge"` in `/home/sshtx/.ssh/authorized_keys`.
- **Kernel Peer Authentication**: `ssh-tx-guardian` verifies connecting Unix socket peers via `SO_PEERCRED` (`sshtx` UID/GID or `root`).
- **Strict Path & Filesystem Validation**:
  - `sshd`: only `/etc/ssh/sshd_config` and `/etc/ssh/sshd_config.d/<stem>.conf` (alphanumeric start, `<= 64` char stem) plus guardian-managed `/etc/systemd/system/ssh.socket.d/99-ssh-tx-port.conf`.
  - `authorized_keys`: only `/root/.ssh/authorized_keys` and `/home/<user>/.ssh/authorized_keys` for existing POSIX users (write-only, forces `0600` and user `uid:gid`); `/home/sshtx/.ssh/authorized_keys` additionally enforces both `restrict` and `command="/usr/local/bin/ssh-tx-bridge"` on every key line.
  - Reads/writes reject symlinks (`O_NOFOLLOW`), FIFOs, directories, group/world-writable `.ssh`, and world-writable parent directories (`SYMLINK_DETECTED` / `PATH_FORBIDDEN`).
- **Two-Stage Anti-Lockout Safety**: Every transaction validates `sshd -t`, checks listener sockets via `/proc/net/tcp{,6}`, enforces a monotonic-clock (`CLOCK_MONOTONIC`) server-side watchdog (`15–120s`), and requires a fresh Canary SSH session (`BatchMode=yes`, strict host-key pinning) before committing.
- **Fail-Closed Recovery**: Snapshot corruption or crashed transactions transition the guardian state machine to `RECOVERY_REQUIRED`, blocking all mutations until inspected/resolved by a host administrator.
- **Build Isolation**: The `fault-injection` Cargo feature is strictly for isolated unit/white-box tests and must **never** be enabled in release or production builds.

## Reporting a Vulnerability

**Do not open a public GitHub issue for security vulnerabilities.**

Please report suspected vulnerabilities privately using **GitHub Security Advisories** (**Security -> Advisories -> Report a vulnerability** on the repository). Include:

1. Affected component (`ssh-tx`, `ssh-tx-bridge`, `ssh-tx-guardian`, or `deploy/*`).
2. Minimal reproduction steps or proof-of-concept.
3. Impact assessment (privilege escalation, lockout bypass, path traversal, DoS).

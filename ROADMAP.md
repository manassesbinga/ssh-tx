# Roadmap

`ssh-tx` is a **safety layer for remote-critical Linux configuration**: every change is a transaction that the server rolls back on its own unless a fresh, independent Canary SSH connection proves the host is still reachable. The primary audience is AI agents (via MCP) and the operators who let them touch production servers.

The core engine — transactions, snapshots, server-side watchdog, Canary verification, MCP server — is and stays **open source (MIT)**.

---

## v0.2.0 — released

- Transactional `sshd_config` / `sshd_config.d` and `authorized_keys` management
- Server-side `CLOCK_MONOTONIC` watchdog auto-rollback and early-boot crash recovery
- Canary SSH verification (new port, new identity key)
- Native MCP server (3 tools)
- Static musl server binaries; Linux, Windows and macOS clients

## v0.3.0 — Firewall transactions (done)

- **nftables**: `/etc/nftables.conf`, `/etc/nftables.d/*.nft`; `nft -c -f`; rollback restores files and the live ruleset
- **ufw** rule files and **firewalld** zones, with backend conflict detection
- **MCP**: `ssh_tx_apply_firewall`, `ssh_tx_audit`, `resource: "firewall"` in `ssh_tx_inspect`
- **`--dry-run`** with staged syntax checks, lockout lint and diff
- **JSONL audit log** with initiator (CLI vs MCP); `--wait`; human `--format text`
- `ssh-tx-guardian --resolve-recovery` for `RECOVERY_REQUIRED`
- CI on Node 24 action versions
- Verified on a real host: 13 E2E scenarios (sshd, nftables, ufw, firewalld)

## v0.4.0 — Distribution and platforms (done, RHEL testing pending)

- `.deb` and `.rpm` packages (`ssh-tx-guardian --authorize-key` for onboarding); `.deb` verified on Ubuntu 24.04
- RHEL / Fedora / Rocky / Alma code paths: `sshd.service`, SELinux `restorecon`, `firewalld`
- **Still open:** run the E2E suite on a real RHEL-family VM and Debian 12

## v0.5.0 — Lower the first-run friction (done)

- `expected_sha256` optional (CLI, `--changes-json`, MCP): read from a fresh `inspect` just before the apply
- One-command install and uninstall: `deploy/get.sh` (deb / rpm / tarball, checksum-verified)
- `~/` expansion in `hosts.json`
- Verified on a real host (Ubuntu 24.04): install, uninstall, purge, tarball install, auto-sha over CLI and MCP

## Validation gate (before any paid offering)

After v0.5.0 ships and is announced (demo videos in `docs/videos/`), measure demand for **6–8 weeks** before building commercial features. Signals we look for:

- Steady external adoption (stars, installs, release downloads)
- Issues and pull requests from people outside the project
- Unprompted requests for more resources (netplan / NetworkManager, sudoers, PAM)
- Organizations asking for fleet-level management

If the signals are not there, the project continues as a focused open source tool.

## Candidate resources (open source, demand-driven)

- Network configuration: netplan, NetworkManager (`netplan try`-style semantics with Canary)
- `sudoers` / `sudoers.d` (validated with `visudo -c`)
- PAM stack changes

## Commercial ("Pro") — only if the gate passes

Built on top of the open source core, never by removing core features:

- Multi-host control plane: staged/canary rollouts across fleets, halt on first failed Canary
- Central audit, RBAC, SSO
- Policy packs for AI agents (allowed directives, change windows, approvals)

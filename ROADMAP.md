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

## v0.3.0 — Firewall transactions (next)

Firewall rules cause more remote lockouts than `sshd` itself, so they come first.

- **nftables resource**: transactional replacement of `/etc/nftables.conf` and `/etc/nftables.d/*.nft`, validated with `nft -c -f`, applied atomically, Canary-verified, auto-rolled back by the watchdog
- **ufw resource**: transactional ufw rule sets with the same Canary + watchdog guarantees
- **New MCP tool** `ssh_tx_apply_firewall` (plus `resource: "firewall"` in `ssh_tx_inspect`)
- **`--dry-run`**: run every precondition, path and syntax check (`sshd -t`, `nft -c`) without mutating the host
- **JSONL audit log**: one record per transaction state change (`/var/lib/ssh-tx/audit.jsonl`), including who/what initiated it (CLI vs MCP)
- CI maintenance: move to Node 24 compatible action versions

## v0.4.0 — Distribution and platforms

- RHEL / Fedora / Rocky / Alma support: `sshd.service`, SELinux contexts (`restorecon` on written files), `firewalld` coexistence
- `.deb` and `.rpm` packages with systemd units
- VM test matrix extended to Debian, Ubuntu LTS, RHEL-family

## Validation gate (before any paid offering)

After v0.3.0 ships and is announced, measure demand for **6–8 weeks** before building commercial features. Signals we look for:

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

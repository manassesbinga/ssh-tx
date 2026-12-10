# Changelog

## v0.5.0 — 2026-12-10

### Added
- **`expected_sha256` is optional** in `ssh-tx apply`, `--changes-json` and the MCP apply
  tools. When omitted, the client runs an `inspect` right before the apply and uses the sha256
  the host reports (or `null` for a file it does not list). The guardian and the wire protocol
  are unchanged, so a file that appears in between still fails with `PRECONDITION_FAILED`.
  Pass the value explicitly to also catch edits made since you last looked at the file.
- **One-command server install**: `deploy/get.sh` picks the `.deb`, `.rpm` or static tarball
  for the host, verifies it against `SHA256SUMS.txt`, authorizes the client key (`--key` /
  `--key-file`) and prints the `known_hosts` line and `hosts.json` entry for the client.
- **One-command uninstall**: `get.sh --uninstall [--purge] [--force]` removes a deb, rpm or
  tarball install. It refuses while a transaction is open, keeps the audit log and the `sshtx`
  user unless `--purge`, and never touches sshd or firewall configuration.
- `hosts.json`: `~/` in `known_hosts_file` and `identity_file` is expanded.

### Fixed
- `install-server.sh` (and `get.sh --format tar`) failed on hosts without `/usr/local/bin`,
  e.g. after removing the `.deb`; the directory is now created.

## v0.4.0 — 2026-12-10

### Added
- `.deb` and `.rpm` server packages (built by the release workflow with `cargo-deb` and
  `cargo-generate-rpm`). They create the `sshtx` user and state directories and enable the
  units, without touching sshd or firewall configuration.
- `ssh-tx-guardian --authorize-key <pub>`: installs a client key with the mandatory
  `restrict,command="/usr/local/bin/ssh-tx-bridge"` prefix.
- RHEL-family support in code: `sshd.service`, SELinux `restorecon` after every write and
  restore, `semanage port` hint on reload failure, firewalld backend.

### Known gaps
- The `.rpm` and the RHEL/SELinux paths have not yet been run on a real RHEL/Fedora host.

## v0.3.0 — 2026-12-10

### Added
- `firewall` resource: nftables (`/etc/nftables.conf`, `/etc/nftables.d/*.nft`), ufw rule
  files, firewalld config and zones. nftables rollback also restores the live ruleset.
  Conflicting active managers are refused with `FIREWALL_BACKEND_CONFLICT`.
- `--dry-run` (`dry_run` in the protocol and MCP): staged `sshd -t` / `nft -c`, lockout lint,
  diff; nothing on the host changes.
- JSONL audit log (`/var/lib/ssh-tx/audit.jsonl`), `ssh-tx audit`, MCP `ssh_tx_audit`.
- MCP `ssh_tx_apply_firewall`; `dry_run` and `wait_for_rollback` on every apply tool.
- CLI `--format text` / `SSH_TX_FORMAT=text`, `--wait`, `--version`.
- `ssh-tx-guardian --resolve-recovery [--force]` for the fail-closed `RECOVERY_REQUIRED` state.
- Lab scripts (`demo/lab/`) and recorded demo videos (`docs/videos/`).

### Fixed
- Writes to a single-file bind mount or under `ProtectSystem=strict` fall back to a durable
  in-place write instead of failing.
- The bridge waits up to 90 s for the guardian reply (slow reloads returned
  `PROTOCOL_INVALID`).
- `ssh-tx-guardian.service` now starts even if boot recovery ended in `RECOVERY_REQUIRED`
  (`Wants=` instead of `Requires=`), so inspect/status/audit keep working.
- Firewall tool failures are logged to the guardian's journal with their stderr.

### Changed
- `ssh-tx-guardian.service`: write access to firewall paths and `/run` (ufw/iptables locks);
  `MemoryMax=160M` for ufw/firewall-cmd child processes.
- CI uses Node 24 action versions (checkout v7, upload-artifact v7, download-artifact v8,
  action-gh-release v3).

## v0.2.0

- Transactional sshd and authorized_keys changes, server-side watchdog, Canary SSH
  verification, early-boot recovery, MCP server (3 tools), static musl binaries.

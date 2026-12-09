# ssh-tx

**Transactional `sshd` and `authorized_keys` manager with server-side watchdog auto-rollback, independent Canary SSH verification, and a native MCP server for AI agents and sysadmins.**

Editing OpenSSH server configuration or `authorized_keys` over SSH carries an asymmetric risk: a broken reload, a subtle `PubkeyAuthentication` / `AuthorizedKeysFile` / `DenyUsers` / `AuthenticationMethods` lockout, a `Port` mismatch under `ssh.socket`, or a botched key rotation can permanently sever your only administrative channel. `ssh-tx` turns every change into an explicit atomic transaction that automatically reverts unless a fresh Canary SSH connection proves login still works.

---

## Architecture

```text
+-----------------------------------+       SSH (BatchMode=yes, pinned known_hosts)
|  ssh-tx CLI / AI MCP Client       | =============================================+
|  (Windows / macOS / Linux)        |   1. inspect / apply (ForcedCommand JSON)    |
+-----------------------------------+   2. Canary SSH check (fresh connection)     |
                                        3. commit / rollback                       |
                                                                                   v
+----------------------------------------------------------------------------------+
| Linux Target Host (systemd)                                                      |
|                                                                                  |
|  sshd ---> ForcedCommand: ssh-tx-bridge (unprivileged user `sshtx`)              |
|                 |                                                                |
|                 | /run/ssh-tx/guardian.sock (SO_PEERCRED auth)                   |
|                 v                                                                |
|            ssh-tx-guardian (root daemon)                                         |
|              - Precondition check (SHA-256) + path/symlink validation            |
|              - Atomic fsync snapshot to /var/lib/ssh-tx/tx/<tx_id>/              |
|              - Apply changes + run `sshd -t` + reload & verify /proc/net/tcp{,6} |
|              - Arm CLOCK_MONOTONIC watchdog (15-120s); auto-rollback on expiry   |
|                                                                                  |
|  ssh-tx-recover.service (Before=ssh.socket ssh.service)                          |
|              - Early-boot crash recovery restores last pre-tx snapshot if dirty  |
+----------------------------------------------------------------------------------+
```

## Key Properties

- **Minimal attack surface & footprint**: 6 direct dependencies (`serde`, `serde_json`, `sha2`, `base64`, `getrandom`, plus `libc` on Unix — 25 crates total in `Cargo.lock`), **zero async runtime / no `tokio`**.
- **Static server binaries**: compiles cleanly to `x86_64-unknown-linux-musl` via `rust-lld` (`opt-level = "s"`, LTO, stripped).
- **Socket & Service activation aware**: handles both Ubuntu 24.04+ `ssh.socket` (including transactional `/etc/systemd/system/ssh.socket.d/99-ssh-tx-port.conf` drop-ins for `Port` changes) and classic `ssh.service` (`SIGHUP` listener polling).
- **Transactional key rotation**: manages `/root/.ssh/authorized_keys` and `/home/<user>/.ssh/authorized_keys` with OpenSSH key parsing, mandatory `restrict,command="/usr/local/bin/ssh-tx-bridge"` guard for `sshtx`, and Canary verification on the new key (`--verify-identity`).
- **Fail-closed durability**: snapshot integrity corruption or unexpected crashes transition the daemon to `RECOVERY_REQUIRED`, halting further mutations until resolved.

---

## Quick Start — Server Setup (Linux `systemd`)

Build static server binaries (or download a release archive):

```bash
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl
```

Install the unprivileged `sshtx` bridge user, binaries, `/var/lib/ssh-tx` state directory, and `systemd` units:

```bash
sudo ./deploy/install-server.sh target/x86_64-unknown-linux-musl/release /path/to/client_ed25519.pub
```

`install-server.sh` configures:
- `/usr/local/bin/ssh-tx-bridge` and `/usr/local/bin/ssh-tx-guardian`
- `/home/sshtx/.ssh/authorized_keys` with `restrict,command="/usr/local/bin/ssh-tx-bridge"`
- `/etc/systemd/system/ssh.socket.d` (`0755 root:root`) for managed `Port` drop-ins under socket activation
- `ssh-tx-recover.service` (`enabled`, runs before `ssh.socket` / `ssh.service`)
- `ssh-tx-guardian.service` (`enabled --now`, listening on `/run/ssh-tx/guardian.sock`)

---

## Quick Start — Client Config (`hosts.json`)

By default, `ssh-tx` reads `SSH_TX_HOSTS_FILE`, or falls back to `~/.config/ssh-tx/hosts.json` (on Windows: `%USERPROFILE%\.config\ssh-tx\hosts.json`).

```json
{
  "prod-eu": {
    "target": "sshtx@192.0.2.10",
    "port": 22,
    "identity_file": "/home/ops/.ssh/sshtx_ed25519",
    "known_hosts_file": "/home/ops/.ssh/sshtx_known_hosts"
  }
}
```

> Host key checking is strictly pinned (`BatchMode=yes`, `StrictHostKeyChecking=yes`). Pre-populate `known_hosts_file` with `ssh-keyscan -t ed25519 <host>`.

---

## CLI Usage

```bash
# Inspect current sshd files, SHA-256 hashes, modes, effective_ports, and activation mode
ssh-tx inspect prod-eu

# Inspect authorized_keys for a user
ssh-tx inspect prod-eu --resource authorized-keys --user sshtx

# Apply a single config file with optimistic concurrency (--expected-sha256) and a 30s watchdog
ssh-tx apply prod-eu \
  --file /etc/ssh/sshd_config.d/99-hardening.conf \
  --content-file ./99-hardening.conf \
  --expected-sha256 null \
  --timeout 30

# Change SSH Port (works on both ssh.socket via drop-in and ssh.service) with Canary on the new port
ssh-tx apply prod-eu \
  --file /etc/ssh/sshd_config.d/99-port.conf \
  --content-file ./99-port.conf \
  --expected-sha256 null \
  --verify-port 2222 \
  --timeout 30

# Rotate authorized_keys safely and verify login with the new identity key
ssh-tx apply prod-eu \
  --resource authorized-keys \
  --file /home/sshtx/.ssh/authorized_keys \
  --content-file ./sshtx_authorized_keys_v2 \
  --expected-sha256 <current_sha256> \
  --verify-identity ~/.ssh/sshtx_ed25519_v2 \
  --timeout 30

# Delete a drop-in file transactionally (requires current SHA-256)
ssh-tx apply prod-eu \
  --file /etc/ssh/sshd_config.d/99-hardening.conf \
  --delete \
  --expected-sha256 <current_sha256> \
  --timeout 30

# Apply up to 16 files atomically from a JSON array
ssh-tx apply prod-eu --changes-json ./changes.json --timeout 45

# Bypass hosts.json using direct SSH target flags
ssh-tx inspect ignored \
  --target sshtx@192.0.2.10 \
  --port 22 \
  --identity ~/.ssh/sshtx_ed25519 \
  --known-hosts ~/.ssh/sshtx_known_hosts

# Query or manually cancel a pending transaction
ssh-tx status prod-eu <tx_id>
ssh-tx rollback prod-eu <tx_id> <commit_token>
```

---

## AI Agent Integration (MCP Server)

`ssh-tx` embeds a synchronous JSON-RPC 2.0 MCP server on `stdio`:

```bash
ssh-tx mcp --hosts-file /path/to/hosts.json
```

Example MCP client configuration (`mcpServers`):

```json
{
  "mcpServers": {
    "ssh-tx": {
      "command": "/usr/local/bin/ssh-tx",
      "args": ["mcp", "--hosts-file", "/home/ops/.config/ssh-tx/hosts.json"]
    }
  }
}
```

Exposed tools (strictly 3):
1. `ssh_tx_inspect`: Read-only inspection of `/etc/ssh/sshd_config*` (`resource: "sshd"`) or `authorized_keys` (`resource: "authorized_keys"`, `target_user`).
2. `ssh_tx_apply_sshd`: Transactional multi-file write/delete for `sshd` (`changes[]`, `timeout_seconds` 15–120, optional `verify_port`).
3. `ssh_tx_apply_authorized_keys`: Transactional write for `authorized_keys` (`changes[]`, `timeout_seconds` 15–120, optional `verify_identity`).

If an AI agent hallucinates a silent lockout directive (e.g., `PubkeyAuthentication no`, `DenyUsers sshtx`, `AuthorizedKeysFile /nonexistent/...`, `AuthenticationMethods publickey,password`), switches `Port` without reachable listener/verify port, or writes an unreachable SSH key, the fresh **Canary SSH session fails**, `commit` is never sent, the state reports `UNCERTAIN_PENDING_WATCHDOG`, and the server watchdog automatically restores the pre-transaction snapshot when the timeout expires.

---

## Scope & Safety Limits (v0.2)

| Constraint | Value / Behavior |
| :--- | :--- |
| **Writable paths (`sshd`)** | `/etc/ssh/sshd_config`, `/etc/ssh/sshd_config.d/<stem>.conf`, and managed `/etc/systemd/system/ssh.socket.d/99-ssh-tx-port.conf` |
| **Writable paths (`authorized_keys`)** | `/root/.ssh/authorized_keys` and `/home/<user>/.ssh/authorized_keys` (existing POSIX user, write-only, forces `0600` + `uid:gid`) |
| **Filename rules (`sshd_config.d`)** | `<stem>` starts with `[A-Za-z0-9]`, uses `[A-Za-z0-9._-]`, length `1..=64` |
| **`sshtx` key guard** | `/home/sshtx/.ssh/authorized_keys` strictly requires `restrict` and `command="/usr/local/bin/ssh-tx-bridge"` on every key |
| **Filesystem guards** | `O_NOFOLLOW`, rejects symlinks/FIFOs/subdirs, group/world-writable `.ssh`, and world-writable parents |
| **Max changes / tx** | `1..=16` operations |
| **Max decoded file size** | `32,768` bytes (`32 KiB`) per file |
| **Watchdog timeout** | `15..=120` seconds (default `45s`, `CLOCK_MONOTONIC`) |
| **`Port` directives** | Supported on both `ssh.socket` (managed systemd drop-in + `HostKeyAlias` Canary via `--verify-port`) and `ssh.service` |

---

## Documentation & Specifications

- [PROTOCOL.md](PROTOCOL.md) — Wire protocol v1, error codes, OpenSSH flags, and MCP schemas
- [STATE_MACHINE.md](STATE_MACHINE.md) — 10-state server FSM, snapshot layout, and early-boot recovery
- [TEST_PLAN.md](TEST_PLAN.md) — Acceptance test matrix (`T01`–`T16`)
- [SECURITY.md](SECURITY.md) — Security model and vulnerability reporting
- [ROADMAP.md](ROADMAP.md) — Planned releases (v0.3: transactional nftables/ufw firewall changes)
- [LICENSE](LICENSE) — MIT License

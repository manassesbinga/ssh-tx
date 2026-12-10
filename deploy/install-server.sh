#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "Run as root." >&2
  exit 1
fi

BIN_DIR="${1:-.}"
PUBKEY_FILE="${2:-}"

if ! id -u sshtx >/dev/null 2>&1; then
  useradd --system --create-home --shell /bin/sh --comment "ssh-tx unprivileged bridge" sshtx
fi

install -d -m 0700 -o sshtx -g sshtx /home/sshtx/.ssh
touch /home/sshtx/.ssh/authorized_keys
chown sshtx:sshtx /home/sshtx/.ssh/authorized_keys
chmod 0600 /home/sshtx/.ssh/authorized_keys

if [[ -n "${PUBKEY_FILE}" && -f "${PUBKEY_FILE}" ]]; then
  KEY_CONTENT="$(tr -d '\r\n' < "${PUBKEY_FILE}")"
  LINE="restrict,command=\"/usr/local/bin/ssh-tx-bridge\" ${KEY_CONTENT}"
  if ! grep -Fqx "${LINE}" /home/sshtx/.ssh/authorized_keys; then
    printf '%s\n' "${LINE}" >> /home/sshtx/.ssh/authorized_keys
  fi
fi

install -d -m 0755 -o root -g root /usr/local/bin
install -m 0755 -o root -g root "${BIN_DIR}/ssh-tx-bridge" /usr/local/bin/ssh-tx-bridge
install -m 0755 -o root -g root "${BIN_DIR}/ssh-tx-guardian" /usr/local/bin/ssh-tx-guardian

install -d -m 0700 -o root -g root /var/lib/ssh-tx /var/lib/ssh-tx/tx /var/lib/ssh-tx/history /var/lib/ssh-tx/recovery
install -d -m 0710 -o root -g sshtx /run/ssh-tx
install -d -m 0755 -o root -g root /etc/systemd/system/ssh.socket.d
# Firewall drop-in directory (only when nftables is installed and has a main config).
if [[ -x /usr/sbin/nft && -f /etc/nftables.conf ]]; then
  install -d -m 0755 -o root -g root /etc/nftables.d
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
install -m 0644 -o root -g root "${SCRIPT_DIR}/ssh-tx-recover.service" /etc/systemd/system/ssh-tx-recover.service
install -m 0644 -o root -g root "${SCRIPT_DIR}/ssh-tx-guardian.service" /etc/systemd/system/ssh-tx-guardian.service

systemctl daemon-reload
systemctl enable ssh-tx-recover.service
systemctl enable --now ssh-tx-guardian.service

echo "ssh-tx server components installed cleanly."

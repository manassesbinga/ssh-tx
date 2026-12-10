#!/usr/bin/env bash
# Sets up a single-host ssh-tx lab: the machine is both the protected server and the client
# (the client talks to sshtx@127.0.0.1). Intended for a throwaway Ubuntu/Debian VM or WSL distro.
#
#   sudo ./demo/lab/setup-lab.sh <bin_dir> [client_user]
#
# <bin_dir> must contain ssh-tx, ssh-tx-bridge and ssh-tx-guardian (Linux builds).
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "Run as root." >&2
  exit 1
fi

BIN_DIR="${1:?usage: setup-lab.sh <bin_dir> [client_user]}"
CLIENT_USER="${2:-${SUDO_USER:-$(logname 2>/dev/null || echo root)}}"
CLIENT_HOME="$(getent passwd "${CLIENT_USER}" | cut -d: -f6)"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/../.." && pwd)"

echo "==> client user: ${CLIENT_USER} (${CLIENT_HOME})"

# 1. Client key pair (no passphrase: BatchMode SSH).
KEY="${CLIENT_HOME}/.ssh/sshtx_ed25519"
install -d -m 0700 -o "${CLIENT_USER}" -g "${CLIENT_USER}" "${CLIENT_HOME}/.ssh"
if [[ ! -f "${KEY}" ]]; then
  sudo -u "${CLIENT_USER}" ssh-keygen -q -t ed25519 -N '' -C "ssh-tx-lab" -f "${KEY}"
fi

# 2. Server components (bridge user, guardian, recovery unit).
TMP_BIN="$(mktemp -d)"
cp "${BIN_DIR}/ssh-tx-bridge" "${BIN_DIR}/ssh-tx-guardian" "${TMP_BIN}/"
bash "${REPO_DIR}/deploy/install-server.sh" "${TMP_BIN}" "${KEY}.pub"
rm -rf "${TMP_BIN}"
install -m 0755 "${BIN_DIR}/ssh-tx" /usr/local/bin/ssh-tx
systemctl restart ssh-tx-guardian.service

# 3. Pinned known_hosts + hosts.json for the client.
KH="${CLIENT_HOME}/.ssh/sshtx_known_hosts"
ssh-keyscan -t ed25519 127.0.0.1 2>/dev/null > "${KH}"
chown "${CLIENT_USER}:${CLIENT_USER}" "${KH}"
install -d -m 0700 -o "${CLIENT_USER}" -g "${CLIENT_USER}" "${CLIENT_HOME}/.config" "${CLIENT_HOME}/.config/ssh-tx"
cat > "${CLIENT_HOME}/.config/ssh-tx/hosts.json" <<EOF
{
  "lab": {
    "target": "sshtx@127.0.0.1",
    "port": 22,
    "identity_file": "${KEY}",
    "known_hosts_file": "${KH}"
  }
}
EOF
chown "${CLIENT_USER}:${CLIENT_USER}" "${CLIENT_HOME}/.config/ssh-tx/hosts.json"

echo "==> smoke test"
sudo -u "${CLIENT_USER}" SSH_TX_FORMAT=text /usr/local/bin/ssh-tx inspect lab
echo "ssh-tx lab ready. Try: ssh-tx --help"

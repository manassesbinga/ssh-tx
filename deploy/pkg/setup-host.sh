#!/bin/sh
# Shared post-install logic for the .deb and .rpm packages (POSIX sh: runs on Debian and RHEL).
# Idempotent: safe on install and upgrade. Never touches sshd_config or firewall rules.
set -e

if ! id -u sshtx >/dev/null 2>&1; then
  useradd --system --create-home --home-dir /home/sshtx --shell /bin/sh \
    --comment "ssh-tx unprivileged bridge" sshtx
fi

install -d -m 0700 -o sshtx -g sshtx /home/sshtx/.ssh
if [ ! -e /home/sshtx/.ssh/authorized_keys ]; then
  install -m 0600 -o sshtx -g sshtx /dev/null /home/sshtx/.ssh/authorized_keys
fi

install -d -m 0700 -o root -g root /var/lib/ssh-tx /var/lib/ssh-tx/tx /var/lib/ssh-tx/history /var/lib/ssh-tx/recovery
install -d -m 0755 -o root -g root /etc/systemd/system/ssh.socket.d
if [ -x /usr/sbin/nft ] && [ -f /etc/nftables.conf ]; then
  install -d -m 0755 -o root -g root /etc/nftables.d
fi

# SELinux (RHEL/Fedora): give new files their default contexts.
if command -v restorecon >/dev/null 2>&1 && [ -e /sys/fs/selinux/enforce ]; then
  restorecon -RF /home/sshtx/.ssh /var/lib/ssh-tx /usr/local/bin/ssh-tx-bridge /usr/local/bin/ssh-tx-guardian 2>/dev/null || true
fi

# Containers and chroots have no running systemd: skip unit management there.
if [ -d /run/systemd/system ]; then
  systemctl daemon-reload || true
  systemctl enable ssh-tx-recover.service >/dev/null 2>&1 || true
  systemctl enable ssh-tx-guardian.service >/dev/null 2>&1 || true
  systemctl restart ssh-tx-guardian.service || true
fi

if ! grep -q 'ssh-tx-bridge' /home/sshtx/.ssh/authorized_keys 2>/dev/null; then
  cat <<'EOF'

ssh-tx is installed. Authorize the client key that will drive transactions:

    sudo ssh-tx-guardian --authorize-key /path/to/client_ed25519.pub

Then, on the client, pin the host key and add it to ~/.config/ssh-tx/hosts.json
(see /usr/share/doc/ssh-tx/README.md).

EOF
fi
exit 0

# $1 == 0: package removal (not upgrade).
if [ "$1" -eq 0 ] && [ -d /run/systemd/system ]; then
  systemctl disable --now ssh-tx-guardian.service >/dev/null 2>&1 || true
  systemctl disable ssh-tx-recover.service >/dev/null 2>&1 || true
fi

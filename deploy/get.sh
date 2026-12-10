#!/bin/sh
# ssh-tx one-command server install.
#
#   curl -fsSL https://raw.githubusercontent.com/manassesbinga/ssh-tx/main/deploy/get.sh \
#     | sudo sh -s -- --key "ssh-ed25519 AAAA... you@laptop"
#
# Downloads the latest release (or --version vX.Y.Z), checks it against SHA256SUMS.txt,
# installs the .deb / .rpm (or the static tarball elsewhere), authorizes the client key and
# prints the hosts.json / known_hosts lines to paste on the client.
#
#   curl -fsSL .../deploy/get.sh | sudo sh -s -- --uninstall [--purge]
#
# removes it again (deb, rpm or tarball install). Neither direction ever touches your sshd
# configuration or firewall rules.
set -eu

REPO="manassesbinga/ssh-tx"
VERSION=""
KEY=""
KEY_FILE=""
FORMAT=""
UNINSTALL=0
PURGE=0
FORCE=0

usage() {
  cat <<'EOF'
Usage: get.sh [--key "<public key line>" | --key-file <path>] [--version vX.Y.Z]
              [--format deb|rpm|tar]
       get.sh --uninstall [--purge] [--force]
         --uninstall  stop the guardian and remove binaries and units; keeps the audit
                      log, state and the sshtx user
         --purge      also delete /var/lib/ssh-tx (audit log) and the sshtx user
         --force      remove even while a transaction is still open
EOF
  exit "${1:-2}"
}

while [ $# -gt 0 ]; do
  case "$1" in
    --key) [ $# -ge 2 ] || usage; KEY="$2"; shift 2 ;;
    --key-file) [ $# -ge 2 ] || usage; KEY_FILE="$2"; shift 2 ;;
    --version) [ $# -ge 2 ] || usage; VERSION="$2"; shift 2 ;;
    --format) [ $# -ge 2 ] || usage; FORMAT="$2"; shift 2 ;;
    --uninstall) UNINSTALL=1; shift ;;
    --purge) PURGE=1; shift ;;
    --force) FORCE=1; shift ;;
    -h|--help) usage 0 ;;
    *) echo "unknown argument: $1" >&2; usage ;;
  esac
done
if [ "$UNINSTALL" = 0 ] && { [ "$PURGE" = 1 ] || [ "$FORCE" = 1 ]; }; then
  echo "--purge and --force only go with --uninstall" >&2; usage
fi
if [ "$UNINSTALL" = 1 ] && [ -n "$KEY$KEY_FILE$VERSION$FORMAT" ]; then
  echo "--uninstall takes no install options" >&2; usage
fi

if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then C_OK='\033[1;36m'; C_ERR='\033[1;31m'; C_END='\033[0m'
else C_OK=''; C_ERR=''; C_END=''; fi
say() { printf "${C_OK}==>${C_END} %s\n" "$*"; }
die() { printf "${C_ERR}error:${C_END} %s\n" "$*" >&2; exit 1; }

case "$FORMAT" in ""|deb|rpm|tar) ;; *) die "--format must be deb, rpm or tar" ;; esac

[ "$(id -u)" -eq 0 ] || die "run as root (pipe into: sudo sh -s -- ...)"

# ---------------------------------------------------------------------------
# Uninstall
# ---------------------------------------------------------------------------
if [ "$UNINSTALL" = 1 ]; then
  STATE=/var/lib/ssh-tx
  if [ -e "$STATE/active.tx" ] && [ "$FORCE" != 1 ]; then
    die "a transaction is still open ($STATE/active.tx). Wait for it to commit or roll back (ssh-tx status), or resolve it with: ssh-tx-guardian --resolve-recovery. Use --force to remove anyway."
  fi

  if command -v dpkg >/dev/null 2>&1 && dpkg -s ssh-tx >/dev/null 2>&1; then
    HOW=deb
  elif command -v rpm >/dev/null 2>&1 && rpm -q ssh-tx >/dev/null 2>&1; then
    HOW=rpm
  elif [ -e /usr/local/bin/ssh-tx-guardian ] || [ -e /etc/systemd/system/ssh-tx-guardian.service ]; then
    HOW=tar
  else
    HOW=none
  fi
  say "removing ssh-tx (installed as: $HOW)"

  case "$HOW" in
    deb)
      if [ "$PURGE" = 1 ]; then DEBIAN_FRONTEND=noninteractive apt-get purge -y -q ssh-tx
      else DEBIAN_FRONTEND=noninteractive apt-get remove -y -q ssh-tx; fi ;;
    rpm)
      if command -v dnf >/dev/null 2>&1; then dnf remove -y -q ssh-tx
      else yum remove -y -q ssh-tx; fi ;;
    tar)
      systemctl disable --now ssh-tx-guardian.service >/dev/null 2>&1 || true
      systemctl disable ssh-tx-recover.service >/dev/null 2>&1 || true
      rm -f /etc/systemd/system/ssh-tx-guardian.service /etc/systemd/system/ssh-tx-recover.service \
        /usr/local/bin/ssh-tx /usr/local/bin/ssh-tx-bridge /usr/local/bin/ssh-tx-guardian
      systemctl daemon-reload || true ;;
  esac
  rm -rf /run/ssh-tx

  if [ "$PURGE" = 1 ]; then
    rm -rf "$STATE"
    if id -u sshtx >/dev/null 2>&1; then
      # Leftover sshtx sessions (bridge, systemd --user) keep userdel from working.
      pkill -u sshtx >/dev/null 2>&1 || true
      i=0
      while pgrep -u sshtx >/dev/null 2>&1 && [ $i -lt 10 ]; do sleep 0.5; i=$((i + 1)); done
      pkill -KILL -u sshtx >/dev/null 2>&1 || true
      sleep 0.5
      userdel sshtx >/dev/null 2>&1 || true
    fi
    rm -rf /home/sshtx
    if id -u sshtx >/dev/null 2>&1; then
      die "could not delete the sshtx user (still in use?): run 'userdel sshtx' once its processes are gone"
    fi
    say "purged: audit log, transaction state and the sshtx user are gone"
  else
    say "removed. Kept: audit log and state in $STATE, the sshtx user and its keys (use --purge to delete them)"
  fi
  echo "Your sshd configuration and firewall rules were not touched."
  exit 0
fi

[ "$(uname -s)" = "Linux" ] || die "the ssh-tx server runs on Linux only"
[ -d /run/systemd/system ] || die "systemd is required (the watchdog and boot recovery are systemd units)"
command -v sshd >/dev/null 2>&1 || [ -x /usr/sbin/sshd ] || die "OpenSSH server (sshd) is not installed"

if [ -n "$KEY_FILE" ]; then
  [ -f "$KEY_FILE" ] || die "key file not found: $KEY_FILE"
  KEY="$(tr -d '\r\n' < "$KEY_FILE")"
fi
if [ -n "$KEY" ]; then
  case "$KEY" in
    ssh-ed25519\ *|ecdsa-sha2-*\ *|ssh-rsa\ *|sk-*\ *) ;;
    *) die "--key does not look like an OpenSSH public key line" ;;
  esac
fi

if command -v curl >/dev/null 2>&1; then
  fetch() { curl -fsSL --proto '=https' --tlsv1.2 -o "$2" "$1"; }
  final_url() { curl -fsSLI --proto '=https' --tlsv1.2 -o /dev/null -w '%{url_effective}' "$1"; }
elif command -v wget >/dev/null 2>&1; then
  fetch() { wget -q --https-only -O "$2" "$1"; }
  final_url() { wget -q --https-only --max-redirect=5 -S --spider "$1" 2>&1 | sed -n 's/^ *Location: *//p' | tail -n1; }
else
  die "curl or wget is required"
fi
command -v sha256sum >/dev/null 2>&1 || die "sha256sum is required"

case "$(uname -m)" in
  x86_64|amd64) DEB_ARCH=amd64; RPM_ARCH=x86_64; TRIPLE=x86_64-unknown-linux-musl ;;
  aarch64|arm64) DEB_ARCH=arm64; RPM_ARCH=aarch64; TRIPLE=aarch64-unknown-linux-musl ;;
  *) die "unsupported CPU architecture: $(uname -m)" ;;
esac

if [ -z "$FORMAT" ]; then
  if command -v apt-get >/dev/null 2>&1 && command -v dpkg >/dev/null 2>&1; then
    FORMAT=deb
  elif command -v dnf >/dev/null 2>&1 || command -v yum >/dev/null 2>&1; then
    FORMAT=rpm
  else
    FORMAT=tar
  fi
fi

if [ -z "$VERSION" ]; then
  VERSION="$(final_url "https://github.com/$REPO/releases/latest" | sed -n 's#.*/tag/##p')"
  [ -n "$VERSION" ] || die "could not determine the latest release; pass --version vX.Y.Z"
fi
BASE="https://github.com/$REPO/releases/download/$VERSION"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT INT TERM

say "ssh-tx $VERSION ($FORMAT, $(uname -m))"
fetch "$BASE/SHA256SUMS.txt" "$WORK/SHA256SUMS.txt" || die "cannot download SHA256SUMS.txt for $VERSION"

case "$FORMAT" in
  deb) PATTERN="_${DEB_ARCH}\\.deb\$" ;;
  rpm) PATTERN="\\.${RPM_ARCH}\\.rpm\$" ;;
  tar) PATTERN="-${TRIPLE}\\.tar\\.gz\$" ;;
esac
ASSET="$(awk '{print $2}' "$WORK/SHA256SUMS.txt" | sed 's/^\*//' | grep -E -e "$PATTERN" | head -n1 || true)"
[ -n "$ASSET" ] || die "release $VERSION has no $FORMAT asset for $(uname -m)"

say "downloading $ASSET"
fetch "$BASE/$ASSET" "$WORK/$ASSET"
(cd "$WORK" && grep -F -e " $ASSET" SHA256SUMS.txt | grep -E -e "[ *]$ASSET\$" | sha256sum -c --status) \
  || die "checksum mismatch for $ASSET: refusing to install"
say "checksum OK"

case "$FORMAT" in
  deb) DEBIAN_FRONTEND=noninteractive apt-get install -y -q "$WORK/$ASSET" ;;
  rpm)
    if command -v dnf >/dev/null 2>&1; then dnf install -y -q "$WORK/$ASSET"
    else yum install -y -q "$WORK/$ASSET"; fi ;;
  tar)
    tar -C "$WORK" -xzf "$WORK/$ASSET"
    DIR="$WORK/${ASSET%.tar.gz}"
    # Released install-server.sh (<= v0.4.0) assumes /usr/local/bin exists; minimal images
    # (or a removed .deb) may not have it.
    install -d -m 0755 -o root -g root /usr/local/bin
    bash "$DIR/deploy/install-server.sh" "$DIR"
    install -m 0755 -o root -g root "$DIR/ssh-tx" /usr/local/bin/ssh-tx ;;
esac

if [ -n "$KEY" ]; then
  printf '%s\n' "$KEY" > "$WORK/client.pub"
  ssh-tx-guardian --authorize-key "$WORK/client.pub"
  say "client key authorized for user sshtx"
fi

systemctl is-active --quiet ssh-tx-guardian.service || die "ssh-tx-guardian.service is not running (journalctl -u ssh-tx-guardian)"
say "ssh-tx-guardian is running"

# Everything the client needs, ready to paste.
HOST_KEY=""
[ -f /etc/ssh/ssh_host_ed25519_key.pub ] && HOST_KEY="$(awk '{print $1" "$2}' /etc/ssh/ssh_host_ed25519_key.pub)"
ADDR="$(hostname -I 2>/dev/null | awk '{print $1}')"
[ -n "$ADDR" ] || ADDR="<server-address>"
PORT="$(sshd -T 2>/dev/null | awk '$1=="port"{print $2; exit}')"
[ -n "$PORT" ] || PORT=22
NAME="$(hostname -s 2>/dev/null || echo my-server)"
if [ "$PORT" = 22 ]; then KH_HOST="$ADDR"; else KH_HOST="[$ADDR]:$PORT"; fi

cat <<EOF

ssh-tx is installed. On your client machine:

1. Pin this server's host key (check the address: it is this host's first local IP):

   echo '$KH_HOST ${HOST_KEY:-<run: cat /etc/ssh/ssh_host_ed25519_key.pub>}' >> ~/.ssh/sshtx_known_hosts

2. Add it to ~/.config/ssh-tx/hosts.json (identity_file = the private key of --key):

   {
     "$NAME": {
       "target": "sshtx@$ADDR",
       "port": $PORT,
       "identity_file": "~/.ssh/sshtx_ed25519",
       "known_hosts_file": "~/.ssh/sshtx_known_hosts"
     }
   }

3. Try it (nothing changes with --dry-run):

   ssh-tx inspect $NAME --format text

EOF
if [ -z "$KEY" ]; then
  echo "No client key was given. Authorize one with:"
  echo "   sudo ssh-tx-guardian --authorize-key /path/to/client_ed25519.pub"
  echo
fi

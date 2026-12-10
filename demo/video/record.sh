#!/usr/bin/env bash
# Records the three scenes on a lab host (prepared by demo/lab/setup-lab.sh) and renders them.
# Needs: asciinema, ffmpeg, python3-pyte, python3-pil, fonts-dejavu-core.
# Run as root so the firewall baseline can be restored.
#
#   sudo ./demo/video/record.sh [client_user] [lang...]
#
# NOTE: scene 2 and 3 briefly drop SSH on this machine. Use a disposable VM.
set -euo pipefail

CLIENT_USER="${1:-linux}"
shift || true
LANGS=("${@:-}")
[[ -n "${LANGS[0]}" ]] || LANGS=(pt en)

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT="$(cd "${HERE}/../.." && pwd)/docs/videos"
mkdir -p "${OUT}"
BASELINE="$(mktemp)"
cp /etc/nftables.conf "${BASELINE}"

restore() {
  cp "${BASELINE}" /etc/nftables.conf
  nft -f /etc/nftables.conf || true
  rm -f /etc/ssh/sshd_config.d/90-demo.conf
  systemctl reload ssh.service 2>/dev/null || true
}
trap 'restore; rm -f "${BASELINE}"' EXIT

for lang in "${LANGS[@]}"; do
  for scene in 01-ssh-lockout.sh 02-firewall-typo.sh 03-ai-agent.py; do
    name="${scene%.*}-${lang}"
    case "${scene}" in
      *.py) cmd="python3 '${HERE}/${scene}'" ;;
      *) cmd="bash '${HERE}/${scene}'" ;;
    esac
    restore
    tmp="$(mktemp -d)"
    chown "${CLIENT_USER}" "${tmp}"
    sudo -u "${CLIENT_USER}" env LANG=C.UTF-8 TERM=xterm-256color VIDEO_LANG="${lang}" \
      asciinema rec --quiet --cols 124 --rows 32 -c "${cmd}" "${tmp}/${name}.cast"
    cp "${tmp}/${name}.cast" "${OUT}/${name}.cast"
    rm -rf "${tmp}"
    python3 "${HERE}/cast2video.py" "${OUT}/${name}.cast" "${OUT}/${name}"
    echo "recorded ${name}"
  done
done

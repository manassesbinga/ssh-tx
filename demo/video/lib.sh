# Shared helpers for the recorded scenes. Every command shown is really executed.
# VIDEO_LANG=pt|en selects the captions.
VIDEO_LANG="${VIDEO_LANG:-en}"
export SSH_TX_FORMAT=text
export FORCE_COLOR=1

SCEN="$(cd "$(dirname "${BASH_SOURCE[0]}")/../scenarios" && pwd)"
WORK="$(mktemp -d)"
cp "${SCEN}"/* "${WORK}/"
cd "${WORK}" || exit 1
trap 'rm -rf "${WORK}"' EXIT

t() { if [[ "${VIDEO_LANG}" == pt ]]; then printf '%s' "$1"; else printf '%s' "$2"; fi; }

title() {
  clear
  printf '\n\033[1;37;44m  %s  \033[0m\n\n' "$(t "$1" "$2")"
  sleep 2.2
}

say() {
  printf '\033[1;33m# %s\033[0m\n' "$(t "$1" "$2")"
  sleep 1.8
}

typed() {
  printf '\033[1;32m$\033[0m '
  local i s="$1"
  for ((i = 0; i < ${#s}; i++)); do
    printf '%s' "${s:i:1}"
    sleep 0.025
  done
  sleep 0.5
  printf '\n'
}

run() {
  typed "$1"
  eval "$1"
  sleep "${2:-2.5}"
  printf '\n'
}

sha() { sha256sum "$1" 2>/dev/null | awk '{print $1}'; }

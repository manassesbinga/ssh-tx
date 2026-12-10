#!/usr/bin/env bash
# Real-host acceptance for the ufw and firewalld backends (run after setup-lab.sh).
# WARNING: temporarily enables ufw, then firewalld, on this host; both are disabled again on exit.
#
#   sudo ./demo/lab/e2e-backends.sh [client_user]
set -euo pipefail

CLIENT_USER="${1:-${SUDO_USER:-linux}}"
TMP="$(mktemp -d)"
chmod 0755 "${TMP}"
UFW_BACKUP="$(mktemp -d)"
cp -a /etc/ufw/. "${UFW_BACKUP}/"

tx() { sudo -u "${CLIENT_USER}" /usr/local/bin/ssh-tx "$@"; }
sha() { if [[ -f "$1" ]]; then sha256sum "$1" | awk '{print $1}'; else echo null; fi; }
pass() { printf '\033[1;32mPASS\033[0m %s\n' "$*"; }
fail() { printf '\033[1;31mFAIL\033[0m %s\n' "$*" >&2; exit 1; }
stage() { cp "$1" "${TMP}/$2"; chmod 0644 "${TMP}/$2"; }

cleanup() {
  systemctl disable --now firewalld.service >/dev/null 2>&1 || true
  rm -f /etc/firewalld/zones/public.xml
  ufw --force disable >/dev/null 2>&1 || true
  cp -a "${UFW_BACKUP}/." /etc/ufw/
  nft -f /etc/nftables.conf >/dev/null 2>&1 || true
  rm -rf "${TMP}" "${UFW_BACKUP}"
}
trap cleanup EXIT

# ---------------------------------------------------------------- ufw
ufw --force enable >/dev/null

# U01: a new allow rule in user.rules commits and is live.
cp /etc/ufw/user.rules "${TMP}/user.rules.new"
sed -i '/^### RULES ###$/a ### tuple ### allow tcp 8080 0.0.0.0/0 any 0.0.0.0/0 in\n-A ufw-user-input -p tcp --dport 8080 -j ACCEPT' "${TMP}/user.rules.new"
chmod 0644 "${TMP}/user.rules.new"
OUT="$(tx apply lab --resource firewall --file /etc/ufw/user.rules --content-file "${TMP}/user.rules.new" --expected-sha256 "$(sha /etc/ufw/user.rules)" --timeout 20)"
grep -q '"state": "COMMITTED"' <<<"${OUT}" || fail "U01: ${OUT}"
grep -q 'dport 8080' <<<"$(nft list ruleset)" || fail "U01 rule not live"
pass "U01 ufw rule committed and live"

# U02: dropping SSH ahead of the loopback accept locks the Canary out -> watchdog rollback.
cp /etc/ufw/before.rules "${TMP}/before.rules.bad"
sed -i 's/^-A ufw-before-input -i lo -j ACCEPT$/-A ufw-before-input -p tcp --dport 22 -j DROP\n&/' "${TMP}/before.rules.bad"
chmod 0644 "${TMP}/before.rules.bad"
grep -q -- '--dport 22 -j DROP' "${TMP}/before.rules.bad" || fail "U02 could not build bad rules"
DRY="$(tx apply lab --resource firewall --file /etc/ufw/before.rules --content-file "${TMP}/before.rules.bad" --expected-sha256 "$(sha /etc/ufw/before.rules)" --dry-run)"
grep -q 'affects the SSH port' <<<"${DRY}" || fail "U02 dry-run lint: ${DRY}"
BEFORE_SHA="$(sha /etc/ufw/before.rules)"
OUT="$(tx apply lab --resource firewall --file /etc/ufw/before.rules --content-file "${TMP}/before.rules.bad" --expected-sha256 "${BEFORE_SHA}" --timeout 15 --wait || true)"
grep -q '"state": "ROLLED_BACK"' <<<"${OUT}" || fail "U02 expected ROLLED_BACK: ${OUT}"
[[ "$(sha /etc/ufw/before.rules)" == "${BEFORE_SHA}" ]] || fail "U02 before.rules not restored"
tx inspect lab --resource firewall | grep -q '"backend": "ufw"' || fail "U02 inspect backend"
pass "U02 ufw lockout rolled back, access restored, backend detected as ufw"

# U03: nftables backend is refused while ufw is active.
stage /etc/nftables.conf nft.conf
OUT="$(tx apply lab --resource firewall --file /etc/nftables.conf --content-file "${TMP}/nft.conf" --expected-sha256 "$(sha /etc/nftables.conf)" --timeout 20 || true)"
grep -q 'FIREWALL_BACKEND_CONFLICT' <<<"${OUT}" || fail "U03: ${OUT}"
pass "U03 nftables refused while ufw is active (FIREWALL_BACKEND_CONFLICT)"

ufw --force disable >/dev/null
cp -a "${UFW_BACKUP}/." /etc/ufw/

# ---------------------------------------------------------------- firewalld
if ! command -v firewall-cmd >/dev/null; then
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq firewalld >/dev/null
fi
systemctl enable --now firewalld.service >/dev/null 2>&1
firewall-cmd --state >/dev/null || fail "firewalld did not start"

# F01: zone file change commits and is live.
cp /usr/lib/firewalld/zones/public.xml "${TMP}/public.xml"
sed -i 's#</zone>#  <port protocol="tcp" port="8443"/>\n</zone>#' "${TMP}/public.xml"
chmod 0644 "${TMP}/public.xml"
OUT="$(tx apply lab --resource firewall --file /etc/firewalld/zones/public.xml --content-file "${TMP}/public.xml" --expected-sha256 null --timeout 30)"
grep -q '"state": "COMMITTED"' <<<"${OUT}" || fail "F01: ${OUT}"
firewall-cmd --zone=public --list-ports | grep -q '8443/tcp' || fail "F01 port not live"
pass "F01 firewalld zone committed and live"

# F02: invalid zone XML fails firewall-cmd --check-config -> rolled back before reload.
printf '<?xml version="1.0"?>\n<zone><broken>\n' > "${TMP}/bad.xml"
chmod 0644 "${TMP}/bad.xml"
GOOD_SHA="$(sha /etc/firewalld/zones/public.xml)"
OUT="$(tx apply lab --resource firewall --file /etc/firewalld/zones/public.xml --content-file "${TMP}/bad.xml" --expected-sha256 "${GOOD_SHA}" --timeout 30 || true)"
grep -q '"state": "ROLLED_BACK"' <<<"${OUT}" || fail "F02 expected ROLLED_BACK: ${OUT}"
grep -q 'VALIDATION_FAILED' <<<"${OUT}" || fail "F02 expected VALIDATION_FAILED: ${OUT}"
[[ "$(sha /etc/firewalld/zones/public.xml)" == "${GOOD_SHA}" ]] || fail "F02 zone not restored"
pass "F02 broken firewalld XML rejected by --check-config and rolled back"

# F03: nftables backend is refused while firewalld owns the ruleset.
OUT="$(tx apply lab --resource firewall --file /etc/nftables.conf --content-file "${TMP}/nft.conf" --expected-sha256 "$(sha /etc/nftables.conf)" --timeout 20 || true)"
grep -q 'FIREWALL_BACKEND_CONFLICT' <<<"${OUT}" || fail "F03: ${OUT}"
pass "F03 nftables refused while firewalld is active"

echo "All backend E2E scenarios passed."

#!/usr/bin/env bash
# End-to-end acceptance for v0.3 features on a real host prepared by setup-lab.sh.
# Runs as root (to inspect the live ruleset) and drives the client as CLIENT_USER.
#
#   sudo ./demo/lab/e2e.sh [client_user]
set -euo pipefail

CLIENT_USER="${1:-${SUDO_USER:-linux}}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCEN="$(cd "${SCRIPT_DIR}/../scenarios" && pwd)"
TMP="$(mktemp -d)"
chmod 0755 "${TMP}"
cp "${SCEN}"/* "${TMP}/"
chmod 0644 "${TMP}"/*
NFT_BASELINE="$(mktemp)"
cp /etc/nftables.conf "${NFT_BASELINE}"

tx() { sudo -u "${CLIENT_USER}" /usr/local/bin/ssh-tx "$@"; }
sha() { if [[ -f "$1" ]]; then sha256sum "$1" | awk '{print $1}'; else echo null; fi; }
pass() { printf '\033[1;32mPASS\033[0m %s\n' "$*"; }
fail() { printf '\033[1;31mFAIL\033[0m %s\n' "$*" >&2; exit 1; }

cleanup() {
  # Always leave the lab with its original firewall and no demo drop-ins.
  cp "${NFT_BASELINE}" /etc/nftables.conf
  nft -f /etc/nftables.conf || true
  rm -f /etc/ssh/sshd_config.d/90-demo.conf
  systemctl reload ssh.service 2>/dev/null || true
  rm -rf "${TMP}" "${NFT_BASELINE}"
}
trap cleanup EXIT

DROPIN=/etc/ssh/sshd_config.d/90-demo.conf

# E01: dry-run flags a silent sshd lockout and changes nothing.
OUT="$(tx apply lab --file "${DROPIN}" --content-file "${TMP}/sshd-lockout.conf" --expected-sha256 null --dry-run)"
grep -q '"would_apply": true' <<<"${OUT}" || fail "E01 dry-run report: ${OUT}"
grep -q 'PubkeyAuthentication no' <<<"${OUT}" || fail "E01 lint warning missing"
grep -q '"name": "syntax"' <<<"${OUT}" && grep -q 'sshd -t accepted' <<<"${OUT}" || fail "E01 staged sshd -t"
[[ ! -e "${DROPIN}" ]] || fail "E01 dry-run mutated the host"
pass "E01 sshd dry-run: lint + staged sshd -t + no mutation"

# E02: the same change for real -> Canary fails -> watchdog rolls back.
OUT="$(tx apply lab --file "${DROPIN}" --content-file "${TMP}/sshd-lockout.conf" --expected-sha256 null --timeout 15 --wait || true)"
grep -q '"state": "ROLLED_BACK"' <<<"${OUT}" || fail "E02 expected ROLLED_BACK: ${OUT}"
[[ ! -e "${DROPIN}" ]] || fail "E02 drop-in still present after rollback"
tx inspect lab >/dev/null || fail "E02 access not restored"
pass "E02 sshd lockout rolled back by watchdog, access restored"

# E03: a good sshd change commits; deleting it commits too.
OUT="$(tx apply lab --file "${DROPIN}" --content-file "${TMP}/sshd-hardening.conf" --expected-sha256 null --timeout 20)"
grep -q '"state": "COMMITTED"' <<<"${OUT}" || fail "E03 commit: ${OUT}"
grep -q '"ssh_access_verified": true' <<<"${OUT}" || fail "E03 canary not verified"
OUT="$(tx apply lab --file "${DROPIN}" --delete --expected-sha256 "$(sha "${DROPIN}")" --timeout 20)"
grep -q '"state": "COMMITTED"' <<<"${OUT}" || fail "E03 delete: ${OUT}"
pass "E03 sshd hardening committed and removed transactionally"

# E04: firewall dry-run flags a rule that blocks SSH, staged nft -c passes, nothing changes.
BEFORE="$(nft list ruleset | sha256sum)"
OUT="$(tx apply lab --resource firewall --file /etc/nftables.conf --content-file "${TMP}/nft-lockout.conf" --expected-sha256 "$(sha /etc/nftables.conf)" --dry-run)"
grep -q 'blocks the SSH port' <<<"${OUT}" || fail "E04 lint: ${OUT}"
grep -q 'nft -c accepted' <<<"${OUT}" || fail "E04 staged nft -c: ${OUT}"
[[ "$(nft list ruleset | sha256sum)" == "${BEFORE}" ]] || fail "E04 dry-run changed the live ruleset"
pass "E04 firewall dry-run: lint + staged nft -c + live ruleset untouched"

# E05: firewall lockout for real -> Canary blocked -> watchdog restores files AND live ruleset.
OUT="$(tx apply lab --resource firewall --file /etc/nftables.conf --content-file "${TMP}/nft-lockout.conf" --expected-sha256 "$(sha /etc/nftables.conf)" --timeout 15 --wait || true)"
grep -q '"state": "ROLLED_BACK"' <<<"${OUT}" || fail "E05 expected ROLLED_BACK: ${OUT}"
grep -q 'dport 22 drop' <<<"$(nft list ruleset)" && fail "E05 lockout rule still loaded"
cmp -s /etc/nftables.conf "${NFT_BASELINE}" || fail "E05 /etc/nftables.conf not restored"
tx inspect lab --resource firewall >/dev/null || fail "E05 access not restored"
pass "E05 firewall lockout rolled back (file + live ruleset), access restored"

# E06: a good firewall change commits and is live.
OUT="$(tx apply lab --resource firewall --file /etc/nftables.conf --content-file "${TMP}/nft-block-scanners.conf" --expected-sha256 "$(sha /etc/nftables.conf)" --timeout 20)"
grep -q '"state": "COMMITTED"' <<<"${OUT}" || fail "E06 commit: ${OUT}"
grep -q '203.0.113.0/24' <<<"$(nft list ruleset)" || fail "E06 rule not live"
pass "E06 firewall change committed and live"

# E07: the audit log has the whole story.
OUT="$(tx audit lab --limit 50)"
for ev in '"event": "watchdog_rollback"' '"event": "commit"' '"dry_run": true' '"initiator": "cli"'; do
  grep -q "${ev}" <<<"${OUT}" || fail "E07 audit missing ${ev}"
done
pass "E07 audit log records dry-runs, commits and watchdog rollbacks"

echo "All E2E scenarios passed."

#!/usr/bin/env bash
set -euo pipefail

# Layer 2 Acceptance Suite (T01-T03, T08-T14, T16, Match User, ssh.service mode)
# for Ubuntu 24.04 LTS.
# Modes:
#   LOCAL_MODE=1 (running directly on the Ubuntu target as root against 127.0.0.1)
#   LOCAL_MODE=0 (running from controller host with ADMIN_SSH sudo access)

LOCAL_MODE="${LOCAL_MODE:-0}"
CLIENT_BIN="${CLIENT_BIN:-/usr/local/bin/ssh-tx}"
HOSTS_FILE="${HOSTS_FILE:-./hosts.json}"
HOST_ALIAS="${HOST_ALIAS:-vm-ubuntu24}"
ADMIN_SSH="${ADMIN_SSH:-ubuntu@192.168.122.10}"
TARGET_SSH="${TARGET_SSH:-sshtx@127.0.0.1}"
SSH_KEY="${SSH_KEY:-./id_ed25519}"
KNOWN_HOSTS="${KNOWN_HOSTS:-./known_hosts}"
SSH_PORT="${SSH_PORT:-22}"

log() { printf '[%s] %s\n' "$(date -u +%H:%M:%S)" "$*"; }
pass() { printf 'PASS: %s\n' "$*"; }
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
gen_tx() { python3 -c 'import uuid; print(uuid.uuid4().hex)'; }

run_root() {
  if [[ "${LOCAL_MODE}" = "1" ]]; then
    bash -c "$1"
  else
    ssh -o BatchMode=yes "${ADMIN_SSH}" "sudo bash -c $(printf '%q' "$1")"
  fi
}

ssh_raw() {
  ssh -T -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="${KNOWN_HOSTS}" -o CheckHostIP=yes -o ClearAllForwardings=yes \
    -o ForwardAgent=no -o ForwardX11=no -o PermitLocalCommand=no -o RequestTTY=no \
    -i "${SSH_KEY}" -p "${SSH_PORT}" "${TARGET_SSH}" "$@"
}

ssh_canary() {
  ssh -T -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="${KNOWN_HOSTS}" -o CheckHostIP=yes -o ClearAllForwardings=yes \
    -o ForwardAgent=no -o ForwardX11=no -o PermitLocalCommand=no -o RequestTTY=no \
    -o ControlMaster=no -o ControlPath=none -o ConnectTimeout=8 \
    -i "${SSH_KEY}" -p "${SSH_PORT}" "${TARGET_SSH}"
}

TMP_DIR="$(mktemp -d)"
cleanup() {
  rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

log "Inspect baseline on ${HOST_ALIAS}"
INSPECT_JSON="$("${CLIENT_BIN}" inspect "${HOST_ALIAS}" --hosts-file "${HOSTS_FILE}")"
echo "${INSPECT_JSON}" | grep -q '"config_valid": true' || fail "baseline inspect invalid"

# T01: Valid write + Canary commit + transactional delete
printf 'LoginGraceTime 30\n' > "${TMP_DIR}/ok.conf"
R_T01="$("${CLIENT_BIN}" apply "${HOST_ALIAS}" --hosts-file "${HOSTS_FILE}" \
  --file /etc/ssh/sshd_config.d/99-test-ok.conf \
  --content-file "${TMP_DIR}/ok.conf" --expected-sha256 null --timeout 20)"
echo "${R_T01}" | grep -q '"COMMITTED"' || fail "T01 write: ${R_T01}"
echo "${R_T01}" | grep -q '"ssh_access_verified": true' || fail "T01 verified: ${R_T01}"
SHA_OK="$(run_root "sha256sum /etc/ssh/sshd_config.d/99-test-ok.conf | awk '{print \$1}'")"
R_T01D="$("${CLIENT_BIN}" apply "${HOST_ALIAS}" --hosts-file "${HOSTS_FILE}" \
  --file /etc/ssh/sshd_config.d/99-test-ok.conf --delete \
  --expected-sha256 "${SHA_OK}" --timeout 20)"
echo "${R_T01D}" | grep -q '"COMMITTED"' || fail "T01 delete: ${R_T01D}"
pass "T01"

# Match User drop-in test (must pass sshd -t and commit cleanly)
printf 'Match User sshtx\n    MaxAuthTries 4\n' > "${TMP_DIR}/match.conf"
R_MATCH="$("${CLIENT_BIN}" apply "${HOST_ALIAS}" --hosts-file "${HOSTS_FILE}" \
  --file /etc/ssh/sshd_config.d/99-match-user.conf \
  --content-file "${TMP_DIR}/match.conf" --expected-sha256 null --timeout 20)"
echo "${R_MATCH}" | grep -q '"COMMITTED"' || fail "Match User write: ${R_MATCH}"
SHA_M="$(run_root "sha256sum /etc/ssh/sshd_config.d/99-match-user.conf | awk '{print \$1}'")"
"${CLIENT_BIN}" apply "${HOST_ALIAS}" --hosts-file "${HOSTS_FILE}" \
  --file /etc/ssh/sshd_config.d/99-match-user.conf --delete \
  --expected-sha256 "${SHA_M}" --timeout 20 | grep -q '"COMMITTED"' || fail "Match User cleanup"
pass "Match User drop-in"

# T02: Syntax valid lockout -> Canary fails -> watchdog ROLLED_BACK
printf 'AllowUsers nobody_does_not_exist\n' > "${TMP_DIR}/lockout.conf"
set +e
R_T02="$("${CLIENT_BIN}" apply "${HOST_ALIAS}" --hosts-file "${HOSTS_FILE}" \
  --file /etc/ssh/sshd_config.d/99-lockout.conf \
  --content-file "${TMP_DIR}/lockout.conf" --expected-sha256 null --timeout 15)"
set -e
echo "${R_T02}" | grep -q '"UNCERTAIN_PENDING_WATCHDOG"' || fail "T02 expected UNCERTAIN_PENDING_WATCHDOG: ${R_T02}"
TX_T02="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["tx_id"])' "${R_T02}")"
sleep 17
S_T02="$("${CLIENT_BIN}" status "${HOST_ALIAS}" "${TX_T02}" --hosts-file "${HOSTS_FILE}")"
echo "${S_T02}" | grep -q '"ROLLED_BACK"' || fail "T02 status: ${S_T02}"
run_root "test ! -e /etc/ssh/sshd_config.d/99-lockout.conf"
pass "T02"

# T03: Abrupt client abort during PENDING_COMMIT -> watchdog ROLLED_BACK
TX_T03="$(gen_tx)"
B64_OK="$(printf 'LoginGraceTime 25\n' | base64 -w0)"
R_T03="$(printf '{"version":1,"op":"apply","resource":"sshd","tx_id":"%s","timeout_seconds":15,"reload_service":true,"changes":[{"path":"/etc/ssh/sshd_config.d/99-t03.conf","action":"write","content_base64":"%s","expected_sha256":null}]}\n' "${TX_T03}" "${B64_OK}" | ssh_raw)"
echo "${R_T03}" | grep -q '"PENDING_COMMIT"' || fail "T03 apply: ${R_T03}"
sleep 17
"${CLIENT_BIN}" status "${HOST_ALIAS}" "${TX_T03}" --hosts-file "${HOSTS_FILE}" | grep -q '"ROLLED_BACK"' || fail "T03 rollback"
run_root "test ! -e /etc/ssh/sshd_config.d/99-t03.conf"
pass "T03"

# T08: Concurrent external drift -> PRECONDITION_FAILED without clobbering
run_root "printf '# drift\n' > /etc/ssh/sshd_config.d/99-drift.conf"
set +e
R_T08="$("${CLIENT_BIN}" apply "${HOST_ALIAS}" --hosts-file "${HOSTS_FILE}" \
  --file /etc/ssh/sshd_config.d/99-drift.conf \
  --content-file "${TMP_DIR}/ok.conf" \
  --expected-sha256 "0000000000000000000000000000000000000000000000000000000000000000" --timeout 15)"
set -e
run_root "grep -q '# drift' /etc/ssh/sshd_config.d/99-drift.conf && rm -f /etc/ssh/sshd_config.d/99-drift.conf"
echo "${R_T08}" | grep -q '"PRECONDITION_FAILED"' || fail "T08: ${R_T08}"
pass "T08"

# T09: Real kernel privilege boundaries
run_root "! su -s /bin/sh sshtx -c 'ls /var/lib/ssh-tx' >/dev/null 2>&1"
run_root "gpid=\$(pidof ssh-tx-guardian); ! su -s /bin/sh sshtx -c \"kill -9 \${gpid}\" >/dev/null 2>&1"
run_root "! su -s /bin/sh nobody -c 'python3 -c \"import socket; s=socket.socket(socket.AF_UNIX); s.connect(\\\"/run/ssh-tx/guardian.sock\\\")\"' >/dev/null 2>&1"
R_T09_4="$(run_root 'su -s /bin/sh sshtx -c '\''python3 -c "import socket; s=socket.socket(socket.AF_UNIX); s.connect(\"/run/ssh-tx/guardian.sock\"); s.sendall(b\"{\\\"version\\\":1,\\\"op\\\":\\\"inspect\\\",\\\"resource\\\":\\\"sshd\\\"}\\n\"); s.shutdown(socket.SHUT_WR); print(s.recv(4096).decode())"'\''')"
echo "${R_T09_4}" | grep -q '"UNAUTHORIZED_PEER"' || fail "T09.4: ${R_T09_4}"
pass "T09"

# T10: All 6 forbidden/symlink/SSH_ORIGINAL_COMMAND/socket-Port cases
set +e
R_T10_1="$("${CLIENT_BIN}" apply "${HOST_ALIAS}" --hosts-file "${HOSTS_FILE}" --file /etc/ssh/sshd_config.d/../../etc/passwd --content-file "${TMP_DIR}/ok.conf" --expected-sha256 null)"
echo "${R_T10_1}" | grep -q '"PATH_FORBIDDEN"' || fail "T10.1: ${R_T10_1}"
run_root "ln -sf /tmp/x /etc/ssh/sshd_config.d/99-evil.conf"
R_T10_2="$("${CLIENT_BIN}" apply "${HOST_ALIAS}" --hosts-file "${HOSTS_FILE}" --file /etc/ssh/sshd_config.d/99-evil.conf --content-file "${TMP_DIR}/ok.conf" --expected-sha256 null)"
run_root "rm -f /etc/ssh/sshd_config.d/99-evil.conf"
echo "${R_T10_2}" | grep -q '"SYMLINK_DETECTED"' || fail "T10.2: ${R_T10_2}"
R_T10_3="$("${CLIENT_BIN}" apply "${HOST_ALIAS}" --hosts-file "${HOSTS_FILE}" --file /home/sshtx/.ssh/authorized_keys --content-file "${TMP_DIR}/ok.conf" --expected-sha256 null)"
echo "${R_T10_3}" | grep -q '"PATH_FORBIDDEN"' || fail "T10.3: ${R_T10_3}"
R_T10_4="$("${CLIENT_BIN}" apply "${HOST_ALIAS}" --hosts-file "${HOSTS_FILE}" --file /etc/ssh/ssh_host_ed25519_key --content-file "${TMP_DIR}/ok.conf" --expected-sha256 null)"
echo "${R_T10_4}" | grep -q '"PATH_FORBIDDEN"' || fail "T10.4: ${R_T10_4}"
R_T10_5="$(ssh_raw id)"
echo "${R_T10_5}" | grep -q '"ORIGINAL_COMMAND_FORBIDDEN"' || fail "T10.5: ${R_T10_5}"
if echo "${INSPECT_JSON}" | grep -q '"activation_mode": "socket"'; then
  printf 'Port 2222\n' > "${TMP_DIR}/port.conf"
  R_T10_6="$("${CLIENT_BIN}" apply "${HOST_ALIAS}" --hosts-file "${HOSTS_FILE}" --file /etc/ssh/sshd_config.d/99-port.conf --content-file "${TMP_DIR}/port.conf" --expected-sha256 null)"
  echo "${R_T10_6}" | grep -q '"SOCKET_ACTIVATED_PORT_UNSUPPORTED"' || fail "T10.6: ${R_T10_6}"
fi
set -e
pass "T10"

# T11: Host key mismatch aborts client + watchdog rolls back
ssh-keygen -q -t ed25519 -N '' -f "${TMP_DIR}/fake_host"
printf '[127.0.0.1]:%s %s\n127.0.0.1 %s\n' "${SSH_PORT}" "$(cat "${TMP_DIR}/fake_host.pub")" "$(cat "${TMP_DIR}/fake_host.pub")" > "${TMP_DIR}/bad_kh"
cat > "${TMP_DIR}/bad_hosts.json" <<EOF
{
  "${HOST_ALIAS}": {
    "target": "${TARGET_SSH}",
    "port": ${SSH_PORT},
    "identity_file": "${SSH_KEY}",
    "known_hosts_file": "${TMP_DIR}/bad_kh"
  }
}
EOF
TX_T11="$(gen_tx)"
R_T11_A="$(printf '{"version":1,"op":"apply","resource":"sshd","tx_id":"%s","timeout_seconds":15,"reload_service":true,"changes":[{"path":"/etc/ssh/sshd_config.d/99-t11.conf","action":"write","content_base64":"%s","expected_sha256":null}]}\n' "${TX_T11}" "${B64_OK}" | ssh_raw)"
echo "${R_T11_A}" | grep -q '"PENDING_COMMIT"' || fail "T11 apply: ${R_T11_A}"
set +e
R_T11_HK="$("${CLIENT_BIN}" status "${HOST_ALIAS}" "${TX_T11}" --hosts-file "${TMP_DIR}/bad_hosts.json")"
set -e
echo "${R_T11_HK}" | grep -q '"HOST_KEY_MISMATCH"' || fail "T11 mismatch: ${R_T11_HK}"
sleep 17
"${CLIENT_BIN}" status "${HOST_ALIAS}" "${TX_T11}" --hosts-file "${HOSTS_FILE}" | grep -q '"ROLLED_BACK"' || fail "T11 watchdog rollback"
pass "T11"

# T12: 1 MiB tmpfs mounted full at /var/lib/ssh-tx -> INSUFFICIENT_DISK_SPACE
run_root "systemctl stop ssh-tx-guardian.service && mount -t tmpfs -o size=1M tmpfs /var/lib/ssh-tx && mkdir -p /var/lib/ssh-tx/tx /var/lib/ssh-tx/history /var/lib/ssh-tx/recovery && chmod 0700 /var/lib/ssh-tx /var/lib/ssh-tx/tx /var/lib/ssh-tx/history /var/lib/ssh-tx/recovery && dd if=/dev/zero of=/var/lib/ssh-tx/fill bs=1024 count=950 status=none && systemctl start ssh-tx-guardian.service && sleep 0.3"
set +e
R_T12="$("${CLIENT_BIN}" apply "${HOST_ALIAS}" --hosts-file "${HOSTS_FILE}" --file /etc/ssh/sshd_config.d/99-t12.conf --content-file "${TMP_DIR}/ok.conf" --expected-sha256 null)"
set -e
run_root "systemctl stop ssh-tx-guardian.service && umount /var/lib/ssh-tx && systemctl start ssh-tx-guardian.service && sleep 0.3"
echo "${R_T12}" | grep -q '"INSUFFICIENT_DISK_SPACE"' || fail "T12: ${R_T12}"
pass "T12"

# T13: Concurrent apply -> TX_LOCKED
TX_T13="$(gen_tx)"
R_T13_1="$(printf '{"version":1,"op":"apply","resource":"sshd","tx_id":"%s","timeout_seconds":30,"reload_service":true,"changes":[{"path":"/etc/ssh/sshd_config.d/99-t13.conf","action":"write","content_base64":"%s","expected_sha256":null}]}\n' "${TX_T13}" "${B64_OK}" | ssh_raw)"
echo "${R_T13_1}" | grep -q '"PENDING_COMMIT"' || fail "T13 apply: ${R_T13_1}"
TOK_T13="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["data"]["commit_token"])' "${R_T13_1}")"
set +e
R_T13_2="$("${CLIENT_BIN}" apply "${HOST_ALIAS}" --hosts-file "${HOSTS_FILE}" --file /etc/ssh/sshd_config.d/99-t13b.conf --content-file "${TMP_DIR}/ok.conf" --expected-sha256 null)"
set -e
echo "${R_T13_2}" | grep -q '"TX_LOCKED"' || fail "T13 TX_LOCKED: ${R_T13_2}"
"${CLIENT_BIN}" rollback "${HOST_ALIAS}" "${TX_T13}" "${TOK_T13}" --hosts-file "${HOSTS_FILE}" | grep -q '"ROLLED_BACK"' || fail "T13 rollback"
pass "T13"

# T14: Malicious protocol & ControlMaster CANARY_SAME_SESSION
set +e
R_T14_1="$(python3 -c 'import sys; sys.stdout.write("{\"version\":1,\"op\":\"status\",\"tx_id\":\"" + "a"*65500 + "\"}\n")' | ssh_raw)"
echo "${R_T14_1}" | grep -q '"PAYLOAD_TOO_LARGE"' || fail "T14.1: ${R_T14_1}"
R_T14_2A="$(printf '{"version":1,"op":"inspect","resource":"sshd","extra":true}\n' | ssh_raw)"
echo "${R_T14_2A}" | grep -q '"PROTOCOL_INVALID"' || fail "T14.2a: ${R_T14_2A}"
R_T14_2B="$(python3 -c 'import sys; sys.stdout.buffer.write(b"{\"version\":1,\"op\":\"inspect\",\x00\"resource\":\"sshd\"}\n")' | ssh_raw)"
echo "${R_T14_2B}" | grep -q '"PROTOCOL_INVALID"' || fail "T14.2b: ${R_T14_2B}"
set -e

CM_SOCK="${TMP_DIR}/cm.sock"
TX_T14="$(gen_tx)"
ssh -fNM -S "${CM_SOCK}" -o ControlPersist=30 -o BatchMode=yes -o IdentitiesOnly=yes \
  -o StrictHostKeyChecking=yes -o UserKnownHostsFile="${KNOWN_HOSTS}" -i "${SSH_KEY}" -p "${SSH_PORT}" "${TARGET_SSH}"
R_T14_APP="$(printf '{"version":1,"op":"apply","resource":"sshd","tx_id":"%s","timeout_seconds":30,"reload_service":true,"changes":[{"path":"/etc/ssh/sshd_config.d/99-t14.conf","action":"write","content_base64":"%s","expected_sha256":null}]}\n' "${TX_T14}" "${B64_OK}" | ssh -T -S "${CM_SOCK}" -o BatchMode=yes "${TARGET_SSH}")"
TOK_T14="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["data"]["commit_token"])' "${R_T14_APP}")"
set +e
R_T14_3="$(printf '{"version":1,"op":"commit","tx_id":"%s","commit_token":"%s"}\n' "${TX_T14}" "${TOK_T14}" | ssh -T -S "${CM_SOCK}" -o BatchMode=yes "${TARGET_SSH}")"
set -e
ssh -S "${CM_SOCK}" -O exit "${TARGET_SSH}" >/dev/null 2>&1 || true
echo "${R_T14_3}" | grep -q '"CANARY_SAME_SESSION"' || fail "T14.3: ${R_T14_3}"

BAD_TOK="ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
if [[ "${TOK_T14}" = "${BAD_TOK}" ]]; then BAD_TOK="0000000000000000000000000000000000000000000000000000000000000000"; fi
set +e
R_T14_4="$(printf '{"version":1,"op":"commit","tx_id":"%s","commit_token":"%s"}\n' "${TX_T14}" "${BAD_TOK}" | ssh_canary)"
set -e
echo "${R_T14_4}" | grep -q '"INVALID_COMMIT_TOKEN"' || fail "T14.4: ${R_T14_4}"
printf '{"version":1,"op":"commit","tx_id":"%s","commit_token":"%s"}\n' "${TX_T14}" "${TOK_T14}" | ssh_canary | grep -q '"COMMITTED"' || fail "T14.5a"
set +e
R_T14_5B="$(printf '{"version":1,"op":"commit","tx_id":"%s","commit_token":"%s"}\n' "${TX_T14}" "${TOK_T14}" | ssh_canary)"
set -e
echo "${R_T14_5B}" | grep -q '"TX_NOT_PENDING"' || fail "T14.5b: ${R_T14_5B}"
SHA_14="$(run_root "sha256sum /etc/ssh/sshd_config.d/99-t14.conf | awk '{print \$1}'")"
"${CLIENT_BIN}" apply "${HOST_ALIAS}" --hosts-file "${HOSTS_FILE}" --file /etc/ssh/sshd_config.d/99-t14.conf --delete --expected-sha256 "${SHA_14}" --timeout 20 | grep -q '"COMMITTED"' || fail "T14 cleanup"
pass "T14"

# T16: 100-cycle soak test measuring VmRSS < 10 MiB, constant FDs, history <= 20
GPID="$(run_root "pidof ssh-tx-guardian")"
sample_t16() {
  local c="$1"
  local out
  out="$(run_root "p=\$(pidof ssh-tx-guardian); test \"\${p}\" = \"${GPID}\"; rss=\$(awk '/^VmRSS:/ {print \$2}' /proc/\${p}/status); fds=\$(ls -1 /proc/\${p}/fd | wc -l); echo \"\${rss} \${fds}\"")"
  echo "T16_SAMPLE cycle=${c} pid=${GPID} vmrss_kb=${out% *} fds=${out#* }"
}
sample_t16 0
START_NS="$(date +%s%N)"
for i in $(seq 1 100); do
  if (( i % 2 == 1 )); then
    printf 'LoginGraceTime %d\n' "$((15 + (i % 40)))" > "${TMP_DIR}/soak.conf"
    EXP="$(run_root "if [ -f /etc/ssh/sshd_config.d/99-soak.conf ]; then sha256sum /etc/ssh/sshd_config.d/99-soak.conf | awk '{print \$1}'; else echo null; fi")"
    "${CLIENT_BIN}" apply "${HOST_ALIAS}" --hosts-file "${HOSTS_FILE}" --file /etc/ssh/sshd_config.d/99-soak.conf --content-file "${TMP_DIR}/soak.conf" --expected-sha256 "${EXP}" --timeout 20 | grep -q '"COMMITTED"' || fail "T16 odd ${i}"
  else
    TXID="$(gen_tx)"
    EXP="$(run_root "sha256sum /etc/ssh/sshd_config.d/99-soak.conf | awk '{print \$1}'")"
    B64S="$(printf 'LoginGraceTime %d\n' "$((20 + (i % 30)))" | base64 -w0)"
    R_S="$(printf '{"version":1,"op":"apply","resource":"sshd","tx_id":"%s","timeout_seconds":20,"reload_service":true,"changes":[{"path":"/etc/ssh/sshd_config.d/99-soak.conf","action":"write","content_base64":"%s","expected_sha256":"%s"}]}\n' "${TXID}" "${B64S}" "${EXP}" | ssh_raw)"
    TOK_S="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["data"]["commit_token"])' "${R_S}")"
    "${CLIENT_BIN}" rollback "${HOST_ALIAS}" "${TXID}" "${TOK_S}" --hosts-file "${HOSTS_FILE}" | grep -q '"ROLLED_BACK"' || fail "T16 even ${i}"
  fi
  case "${i}" in 20|50|80|100) sample_t16 "${i}" ;; esac
done
END_NS="$(date +%s%N)"
TOTAL_MS="$(( (END_NS - START_NS) / 1000000 ))"
FINAL_STATS="$(run_root "rss=\$(awk '/^VmRSS:/ {print \$2}' /proc/${GPID}/status); hc=\$(ls -1 /var/lib/ssh-tx/history | wc -l); tc=\$(ls -1 /var/lib/ssh-tx/tx | wc -l); test \"\${rss}\" -lt 10240; test \"\${hc}\" -le 20; test \"\${tc}\" -eq 0; echo \"\${rss} \${hc} \${tc}\"")"
SHA_SOAK="$(run_root "sha256sum /etc/ssh/sshd_config.d/99-soak.conf | awk '{print \$1}'")"
"${CLIENT_BIN}" apply "${HOST_ALIAS}" --hosts-file "${HOSTS_FILE}" --file /etc/ssh/sshd_config.d/99-soak.conf --delete --expected-sha256 "${SHA_SOAK}" --timeout 20 | grep -q '"COMMITTED"'
log "T16_SUMMARY total_ms=${TOTAL_MS} mean_ms=$((TOTAL_MS/100)) stats=${FINAL_STATS}"
pass "T16"

# Traditional ssh.service mode verification (inspect + T01 + T02)
if echo "${INSPECT_JSON}" | grep -q '"activation_mode": "socket"'; then
  restore_socket() {
    run_root "systemctl disable --now ssh.service >/dev/null 2>&1 || true; systemctl enable --now ssh.socket >/dev/null 2>&1 || true"
  }
  trap 'restore_socket; cleanup' EXIT
  run_root "systemctl disable --now ssh.socket >/dev/null && systemctl enable --now ssh.service >/dev/null && sleep 0.4"
  "${CLIENT_BIN}" inspect "${HOST_ALIAS}" --hosts-file "${HOSTS_FILE}" | grep -q '"activation_mode": "service"' || fail "ssh.service inspect"
  R_SV1="$("${CLIENT_BIN}" apply "${HOST_ALIAS}" --hosts-file "${HOSTS_FILE}" --file /etc/ssh/sshd_config.d/99-svc-ok.conf --content-file "${TMP_DIR}/ok.conf" --expected-sha256 null --timeout 20)"
  echo "${R_SV1}" | grep -q '"COMMITTED"' || fail "ssh.service T01"
  SHA_SV="$(run_root "sha256sum /etc/ssh/sshd_config.d/99-svc-ok.conf | awk '{print \$1}'")"
  "${CLIENT_BIN}" apply "${HOST_ALIAS}" --hosts-file "${HOSTS_FILE}" --file /etc/ssh/sshd_config.d/99-svc-ok.conf --delete --expected-sha256 "${SHA_SV}" --timeout 20 | grep -q '"COMMITTED"'
  set +e
  R_SV2="$("${CLIENT_BIN}" apply "${HOST_ALIAS}" --hosts-file "${HOSTS_FILE}" --file /etc/ssh/sshd_config.d/99-svc-lock.conf --content-file "${TMP_DIR}/lockout.conf" --expected-sha256 null --timeout 15)"
  set -e
  TX_SV2="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["tx_id"])' "${R_SV2}")"
  sleep 17
  "${CLIENT_BIN}" status "${HOST_ALIAS}" "${TX_SV2}" --hosts-file "${HOSTS_FILE}" | grep -q '"ROLLED_BACK"' || fail "ssh.service T02"
  pass "ssh.service mode (inspect + T01 + T02)"
fi

log "ALL Layer 2 checks in vm_suite.sh PASSED!"

#!/usr/bin/env bash
set -euo pipefail
umask 077

# Live Ubuntu 26.04 systemd 259 + AppArmor 5.0 + OS-user EACCES isolation verifier.
# DESTRUCTIVE: initializes fresh state under /var/lib/rust-kms and /var/log/rust-kms.
# Usage:
#   sudo ./scripts/verify-linux-isolation.sh --i-understand-this-wipes-data
#   sudo ./scripts/verify-linux-isolation.sh --i-understand-this-wipes-data --cleanup

CLEANUP=0
CONFIRM_WIPE=0
for arg in "$@"; do
  case "$arg" in
    --cleanup) CLEANUP=1 ;;
    --i-understand-this-wipes-data) CONFIRM_WIPE=1 ;;
    *)
      echo "ERROR: unknown argument: $arg" >&2
      echo "Usage: sudo $0 --i-understand-this-wipes-data [--cleanup]" >&2
      exit 1
      ;;
  esac
done

require_root() {
  if [ "$(id -u)" -ne 0 ]; then
    echo "ERROR: run this script with sudo/root." >&2
    exit 1
  fi
}

require_root

if [ "$CONFIRM_WIPE" -ne 1 ]; then
  if [ -e /var/lib/rust-kms/state.redb ]; then
    echo "REFUSING: /var/lib/rust-kms/state.redb already exists!" >&2
  fi
  echo "REFUSING: this script wipes test/state files under /var/lib/rust-kms and /var/log/rust-kms." >&2
  echo "Re-run with --i-understand-this-wipes-data only on a disposable host." >&2
  exit 1
fi

if [ ! -x target/release/kms-daemon ] || [ ! -x target/release/kms-cli ]; then
  echo "ERROR: build release binaries first: cargo build --release --locked -p kms-daemon -p kms-cli --features \"kms-daemon/fips,kms-cli/fips\"" >&2
  exit 1
fi

# Track ONLY artifacts created by this invocation so --cleanup never deletes pre-existing state.
CREATED_USERS=()
CREATED_GROUPS=()
CREATED_FILES=()
CREATED_DIRS=()
INSTALLED_SERVICE=0
INSTALLED_SOCKET=0
INSTALLED_APPARMOR=0

record_dir_if_new() {
  local d="$1"
  if [ ! -e "$d" ]; then
    CREATED_DIRS+=("$d")
  fi
}

record_file_if_new() {
  local f="$1"
  if [ ! -e "$f" ]; then
    CREATED_FILES+=("$f")
  fi
}

cleanup_created() {
  echo "=== Cleaning up artifacts created by this run ==="
  if [ "$INSTALLED_SERVICE" -eq 1 ]; then
    systemctl stop rust-kms.service 2>/dev/null || true
    systemctl disable rust-kms.service 2>/dev/null || true
    rm -f /etc/systemd/system/rust-kms.service
  fi
  if [ "$INSTALLED_SOCKET" -eq 1 ]; then
    systemctl stop rust-kms.socket 2>/dev/null || true
    systemctl disable rust-kms.socket 2>/dev/null || true
    rm -f /etc/systemd/system/rust-kms.socket
  fi
  if [ "$INSTALLED_SERVICE" -eq 1 ] || [ "$INSTALLED_SOCKET" -eq 1 ]; then
    systemctl daemon-reload 2>/dev/null || true
  fi
  if [ "$INSTALLED_APPARMOR" -eq 1 ] && [ -f /etc/apparmor.d/usr.local.bin.kms-daemon ]; then
    apparmor_parser -R /etc/apparmor.d/usr.local.bin.kms-daemon 2>/dev/null || true
    rm -f /etc/apparmor.d/usr.local.bin.kms-daemon
  fi
  for f in "${CREATED_FILES[@]}"; do
    rm -f "$f"
  done
  rm -rf /var/lib/rust-kms/sealed.mek /var/lib/rust-kms/state.redb \
    /var/log/rust-kms/audit-*.ndjson /var/log/rust-kms/audit.lock \
    /run/rust-kms/kms.sock /run/rust-kms/kms.sock.lock
  rmdir /run/rust-kms 2>/dev/null || true
  for ((idx=${#CREATED_DIRS[@]}-1; idx>=0; idx--)); do
    rm -rf "${CREATED_DIRS[$idx]}"
  done
  for u in "${CREATED_USERS[@]}"; do
    userdel "$u" 2>/dev/null || true
  done
  for g in "${CREATED_GROUPS[@]}"; do
    groupdel "$g" 2>/dev/null || true
  done
}

TMPDIR_ISO="$(mktemp -d /tmp/rust-kms-iso-XXXXXX)"
BACKUP_DIR=/var/backups/rust-kms
IDENTITY_DIR=/var/backups/rust-kms-identities
LEDGER_DIR=/var/lib/rust-kms-invocations
LEDGER="$LEDGER_DIR/invocations.redb"
SHARES_DIR=""
trap 'RC=$?; if [ "$RC" -ne 0 ]; then echo "=== DIAGNOSTICS (rc=$RC) ==="; journalctl -u rust-kms.service -u rust-kms.socket --no-pager -n 40 2>/dev/null || true; dmesg | grep -i apparmor | tail -n 20 2>/dev/null || true; fi; rm -rf "$TMPDIR_ISO"; if [ -n "$SHARES_DIR" ]; then rm -rf "$SHARES_DIR"; fi; if [ "$CLEANUP" = "1" ]; then cleanup_created; fi' EXIT

echo "=== Step 1: Provision dedicated OS users & groups ==="
for g in kms kms-clients kms-audit; do
  if ! getent group "$g" >/dev/null 2>&1; then
    groupadd --system "$g"
    CREATED_GROUPS+=("$g")
  fi
done
if ! id -u kms >/dev/null 2>&1; then
  useradd --system --gid kms --no-create-home --shell /usr/sbin/nologin kms
  CREATED_USERS+=("kms")
fi
if getent group tss >/dev/null 2>&1; then
  usermod -aG tss kms
fi
usermod -aG kms-audit kms
if ! id -u kms-probe-app >/dev/null 2>&1; then
  useradd --system --gid kms-clients --no-create-home --shell /usr/sbin/nologin kms-probe-app
  CREATED_USERS+=("kms-probe-app")
fi
if ! id -u kms-probe-audit >/dev/null 2>&1; then
  useradd --system --gid kms-audit --no-create-home --shell /usr/sbin/nologin kms-probe-audit
  CREATED_USERS+=("kms-probe-audit")
fi

echo "=== Step 2: Install binaries, systemd units, and AppArmor 5.0 profile ==="
record_file_if_new /usr/local/bin/kms-daemon
record_file_if_new /usr/local/bin/kms-cli
install -m 0755 -o root -g root target/release/kms-daemon /usr/local/bin/kms-daemon
install -m 0755 -o root -g root target/release/kms-cli /usr/local/bin/kms-cli

for d in /etc/rust-kms /etc/rust-kms/policies /var/lib/rust-kms /var/log/rust-kms "$BACKUP_DIR" "$IDENTITY_DIR" "$LEDGER_DIR"; do
  record_dir_if_new "$d"
done
install -d -m 0750 -o root -g kms /etc/rust-kms /etc/rust-kms/policies
install -d -m 0700 -o kms -g kms /var/lib/rust-kms
install -d -m 2750 -o kms -g kms-audit /var/log/rust-kms
install -d -m 0700 -o kms -g kms "$BACKUP_DIR" "$IDENTITY_DIR" "$LEDGER_DIR"
record_file_if_new "$LEDGER"
rm -f /var/lib/rust-kms/sealed.mek /var/lib/rust-kms/state.redb /var/log/rust-kms/audit-*.ndjson /var/log/rust-kms/audit.lock

record_file_if_new /etc/rust-kms/policies/default.toml
cat > /etc/rust-kms/policies/default.toml <<'EOF'
policy_version = 1
name = "isolation-test"
principals = ["svc:probe-app", "admin:root"]
[[rules]]
effect = "allow"
resources = ["*"]
actions = ["kms:Unseal", "kms:Seal", "kms:ListKeys", "kms:CreateKey", "kms:Encrypt", "kms:Decrypt", "kms:Metrics"]
EOF
chown root:kms /etc/rust-kms/policies/default.toml
chmod 0640 /etc/rust-kms/policies/default.toml
record_file_if_new /etc/rust-kms/policies/backup.toml
cat > /etc/rust-kms/policies/backup.toml <<'EOF'
policy_version = 1
name = "isolation-backup"
principals = ["admin:root"]
[[rules]]
effect = "allow"
resources = ["*"]
actions = ["kms:Backup"]
EOF
chown root:kms /etc/rust-kms/policies/backup.toml
chmod 0640 /etc/rust-kms/policies/backup.toml

INIT_OUT="$TMPDIR_ISO/init.out"
SHARES_DIR="$(sudo -u kms mktemp -d /tmp/rust-kms-iso-shares-XXXXXX)"
# Script runs as root; redirect intentionally writes to root-owned $INIT_OUT (0700 tmpdir), not as `kms`.
# shellcheck disable=SC2024
sudo -u kms /usr/local/bin/kms-cli init \
  --data-dir /var/lib/rust-kms \
  --invocation-ledger-path "$LEDGER" \
  --audit-dir /var/log/rust-kms \
  --threshold 2 --shares 3 --pqc-preset pq-hybrid --shares-output-file "$SHARES_DIR/recovery.shares" > "$INIT_OUT"
INSTANCE_UUID="$(sed -n 's/.*instance_uuid=\([^ ]*\).*/\1/p' "$INIT_OUT" | head -n1)"
APP_UID="$(id -u kms-probe-app)"

record_file_if_new /etc/rust-kms/config.toml
cat > /etc/rust-kms/config.toml <<EOF
data_dir = "/var/lib/rust-kms"
invocation_ledger_path = "$LEDGER"
audit_dir = "/var/log/rust-kms"
backup_dir = "$BACKUP_DIR"
backup_identity_dir = "$IDENTITY_DIR"
socket_path = "/run/rust-kms/kms.sock"
policy_dir = "/etc/rust-kms/policies"
pqc_preset = "pq-hybrid"
allow_root_cli = true
enable_seccomp = true
audit_rotate_daily = true
backup_max_age_hours = 24

[auth_bindings.unix_uids]
"0" = "admin:root"
"${APP_UID}" = "svc:probe-app"
EOF
chown root:kms /etc/rust-kms/config.toml
chmod 0640 /etc/rust-kms/config.toml

if [ ! -e /etc/systemd/system/rust-kms.socket ]; then
  INSTALLED_SOCKET=1
fi
if [ ! -e /etc/systemd/system/rust-kms.service ]; then
  INSTALLED_SERVICE=1
fi
if [ ! -e /etc/apparmor.d/usr.local.bin.kms-daemon ]; then
  INSTALLED_APPARMOR=1
fi
install -m 0644 -o root -g root deploy/linux/rust-kms.socket /etc/systemd/system/rust-kms.socket
sed 's/^#   ReadWritePaths=\/var\/backups/ReadWritePaths=\/var\/backups/' \
  deploy/linux/rust-kms.service > "$TMPDIR_ISO/rust-kms.service"
sed -E 's|^  # ((link subset )?/var/backups/rust-kms.*)|  \1|' \
  deploy/linux/apparmor/usr.local.bin.kms-daemon > "$TMPDIR_ISO/kms-apparmor"
install -m 0644 -o root -g root "$TMPDIR_ISO/rust-kms.service" /etc/systemd/system/rust-kms.service
install -m 0644 -o root -g root "$TMPDIR_ISO/kms-apparmor" /etc/apparmor.d/usr.local.bin.kms-daemon
apparmor_parser -r /etc/apparmor.d/usr.local.bin.kms-daemon
systemctl daemon-reload

echo "=== Step 3: Check systemd-analyze security score ==="
systemd-analyze security rust-kms.service | tail -n 15

echo "=== Step 4: Start socket & service (starts SEALED), verify READY=1 and hardening ==="
systemctl start rust-kms.socket
systemctl restart rust-kms.service
sleep 2
systemctl is-active --quiet rust-kms.socket
systemctl is-active --quiet rust-kms.service
MAIN_PID="$(systemctl show -p MainPID --value rust-kms.service)"
echo "Service active in SEALED mode (PID=$MAIN_PID)"

# Verify runtime hardening invariants on live daemon PID
grep -qE '^Seccomp:[[:space:]]+2$' "/proc/$MAIN_PID/status" \
  || { echo "FAIL: expected Seccomp: 2 for PID $MAIN_PID" >&2; exit 1; }
echo "PASS: Seccomp: 2 active"

grep -qE '^Max core file size[[:space:]]+0[[:space:]]+' "/proc/$MAIN_PID/limits" \
  || { echo "FAIL: expected RLIMIT_CORE=0 for PID $MAIN_PID" >&2; exit 1; }
echo "PASS: RLIMIT_CORE=0 active"

# When PR_SET_DUMPABLE=0, /proc/$PID/environ is owned by root:root even for non-root kms user.
ENV_OWNER="$(stat -c '%u:%g' "/proc/$MAIN_PID/environ")"
[ "$ENV_OWNER" = "0:0" ] \
  || { echo "FAIL: expected PR_SET_DUMPABLE=0 (/proc/$MAIN_PID/environ owner 0:0), got $ENV_OWNER" >&2; exit 1; }
echo "PASS: PR_SET_DUMPABLE=0 active"

AA_ATTR="$(cat "/proc/$MAIN_PID/attr/current")"
grep -q '(enforce)' <<<"$AA_ATTR" \
  || { echo "FAIL: expected AppArmor enforce mode, got: $AA_ATTR" >&2; exit 1; }
echo "PASS: AppArmor profile active: $AA_ATTR"

# Expect HTTP 503 while sealed
if /usr/local/bin/kms-cli --socket /run/rust-kms/kms.sock status >/dev/null 2>&1; then
  echo "ERROR: expected sealed daemon to return HTTP 503 on /v1/health" >&2
  exit 1
fi
echo "Confirmed sealed health returns 503."

echo "=== Step 5: Unseal over IPC with protected recovery shares ==="
/usr/local/bin/kms-cli --socket /run/rust-kms/kms.sock unseal --shamir-shares-stdin < "$SHARES_DIR/recovery.shares"
/usr/local/bin/kms-cli --socket /run/rust-kms/kms.sock status

echo "=== Step 6: Verify OS user EACCES & RBAC 403 isolation ==="
# kms-probe-app MUST get EACCES on state.redb, sealed.mek, and audit logs
for target in /var/lib/rust-kms/state.redb /var/lib/rust-kms/sealed.mek; do
  if sudo -u kms-probe-app head -c 1 "$target" >/dev/null 2>&1; then
    echo "FAIL: kms-probe-app could read $target" >&2
    exit 1
  fi
  echo "PASS: kms-probe-app denied read on $target"
done

shopt -s nullglob
audit_files=(/var/log/rust-kms/audit-*.ndjson)
shopt -u nullglob
[ "${#audit_files[@]}" -ge 1 ] && [ -f "${audit_files[0]}" ] \
  || { echo "FAIL: no audit segment files found in /var/log/rust-kms" >&2; exit 1; }
FIRST_AUDIT="${audit_files[0]}"

if sudo -u kms-probe-app head -c 1 "$FIRST_AUDIT" >/dev/null 2>&1; then
  echo "FAIL: kms-probe-app could read $FIRST_AUDIT" >&2
  exit 1
fi
echo "PASS: kms-probe-app denied read on $FIRST_AUDIT"

# kms-probe-app (in kms-clients) MUST be able to talk over /run/rust-kms/kms.sock
stat -c '%a %U:%G %n' /run/rust-kms /run/rust-kms/kms.sock
sudo -u kms-probe-app /usr/local/bin/kms-cli --socket /run/rust-kms/kms.sock key list >/dev/null
echo "PASS: kms-probe-app connected and authenticated over /run/rust-kms/kms.sock"

# kms-probe-app MUST receive HTTP 403 on admin/policy action not granted in its policy
sudo -u kms-probe-app python3 - <<'PY'
import json, socket, sys

def req(method, path, lease=None, body=b""):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(5)
    s.connect("/run/rust-kms/kms.sock")
    headers = [
        f"{method} {path} HTTP/1.1",
        "Host: localhost",
        "Connection: close",
        "Content-Type: application/json",
        f"Content-Length: {len(body)}",
    ]
    if lease:
        headers.append(f"x-kms-lease-token: {lease}")
    s.sendall(("\r\n".join(headers) + "\r\n\r\n").encode() + body)
    data = b""
    while True:
        chunk = s.recv(4096)
        if not chunk:
            break
        data += chunk
    s.close()
    head, _, payload = data.partition(b"\r\n\r\n")
    status = int(head.split(b"\r\n", 1)[0].split()[1])
    return status, payload

st, payload = req("POST", "/v1/auth/ipc-login", body=b"{}")
if st != 200:
    sys.exit(f"FAIL: ipc-login returned {st}: {payload!r}")
tok = json.loads(payload)["lease_token"]
st_pol, body_pol = req("GET", "/v1/policy", lease=tok)
if st_pol != 403:
    sys.exit(f"FAIL: expected HTTP 403 on GET /v1/policy for kms-probe-app, got {st_pol}: {body_pol!r}")
print("PASS: kms-probe-app denied HTTP 403 on GET /v1/policy")
PY

# kms-probe-audit (in kms-audit) MUST be denied connect() on /run/rust-kms/kms.sock
sudo -u kms-probe-audit python3 - <<'PY'
import errno, socket, sys

s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(5)
try:
    s.connect("/run/rust-kms/kms.sock")
except PermissionError as e:
    if e.errno != errno.EACCES:
        sys.exit(f"FAIL: unexpected errno {e.errno} on kms-probe-audit connect")
    print("PASS: kms-probe-audit denied EACCES on /run/rust-kms/kms.sock")
else:
    s.close()
    sys.exit("FAIL: kms-probe-audit unexpectedly connected to /run/rust-kms/kms.sock")
PY

# kms-probe-audit (in kms-audit) MUST be able to read 0640 audit logs, NOT state.redb
stat -c '%a %U:%G %n' /var/log/rust-kms "$FIRST_AUDIT"
sudo -u kms-probe-audit head -n 1 "$FIRST_AUDIT" >/dev/null
echo "PASS: kms-probe-audit read $FIRST_AUDIT (0640)"
if sudo -u kms-probe-audit head -c 1 /var/lib/rust-kms/state.redb >/dev/null 2>&1; then
  echo "FAIL: kms-probe-audit could read state.redb" >&2
  exit 1
fi
echo "PASS: kms-probe-audit denied read on state.redb"

echo "=== Step 7: SIGKILL crash-restart recovery (no manual socket removal) ==="
OLD_PID="$MAIN_PID"
kill -9 "$OLD_PID"
for _ in $(seq 1 50); do
  NEW_PID="$(systemctl show -p MainPID --value rust-kms.service)"
  if [ -n "$NEW_PID" ] && [ "$NEW_PID" != "0" ] && [ "$NEW_PID" != "$OLD_PID" ] && systemctl is-active --quiet rust-kms.service; then
    break
  fi
  sleep 0.2
done
NEW_PID="$(systemctl show -p MainPID --value rust-kms.service)"
[ -n "$NEW_PID" ] && [ "$NEW_PID" != "0" ] && [ "$NEW_PID" != "$OLD_PID" ] \
  || { echo "FAIL: service did not restart after SIGKILL (old=$OLD_PID new=$NEW_PID)" >&2; exit 1; }
systemctl is-active --quiet rust-kms.service
/usr/local/bin/kms-cli --socket /run/rust-kms/kms.sock unseal --shamir-shares-stdin < "$SHARES_DIR/recovery.shares"
/usr/local/bin/kms-cli --socket /run/rust-kms/kms.sock status >/dev/null
echo "PASS: recovered and re-unsealed after SIGKILL (old=$OLD_PID new=$NEW_PID)"

echo "=== Step 8: Publish an archive under AppArmor and verify offline recovery ==="
ARCHIVE="$BACKUP_DIR/$(basename "$TMPDIR_ISO").rkmsbak"
record_file_if_new "$ARCHIVE"
/usr/local/bin/kms-cli --socket /run/rust-kms/kms.sock backup --output "$ARCHIVE" >/dev/null
DIGEST="$(sha384sum < "$ARCHIVE")"
ORIGIN_IDENTITY="$IDENTITY_DIR/${DIGEST%% *}.identity"
CREATED_FILES+=("$ORIGIN_IDENTITY")
install -m 0600 -o kms -g kms "$ORIGIN_IDENTITY" "$SHARES_DIR/retained.identity"
systemctl stop rust-kms.service
grep -q "kms:DaemonShutdown" /var/log/rust-kms/audit-*.ndjson
/usr/local/bin/kms-cli audit verify --dir /var/log/rust-kms --instance-uuid "$INSTANCE_UUID"
cp -a /var/log/rust-kms "$SHARES_DIR/retained-audit"
sudo -u kms /usr/local/bin/kms-cli restore --input "$ARCHIVE" \
  --invocation-ledger-path "$LEDGER" \
  --backup-identity-file "$SHARES_DIR/retained.identity" --audit-dir "$SHARES_DIR/retained-audit" \
  --shamir-shares-file "$SHARES_DIR/recovery.shares" --target-dir "$SHARES_DIR/restore" \
  | grep -F "RESTORE VERIFIED"
echo "ALL SYSTEMD + APPARMOR 5.0 + EACCES + HARDENING + SIGKILL + BACKUP CHECKS PASSED."

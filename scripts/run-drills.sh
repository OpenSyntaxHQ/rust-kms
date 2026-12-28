#!/usr/bin/env bash
set -euo pipefail
umask 077

# Runs operational DR drills & crash recovery gate:
#   Drill A: Encrypted backup, isolated restore and signed evidence recorded by the origin
#   Drill B: CLI -> Daemon lifecycle, key rotation, KV v1->v2, ML-DSA-65 artifact sign/verify, exec
#   Drill C: Compromised caller containment (denied requests and durable lease revocation)
#   Drill D: PQC preset cutover (audit-warn -> pq-hybrid -> pq-strict refuses legacy Ed25519)
#   Gate  3: 20x SIGKILL after an acknowledged write, stale-socket restart, and verified recovery

CLI="${KMS_CLI:-target/release/kms-cli}"
DAEMON="${KMS_DAEMON:-target/release/kms-daemon}"

if [ ! -x "$CLI" ] || [ ! -x "$DAEMON" ]; then
  echo "ERROR: build release binaries first: cargo build --release --locked -p kms-daemon -p kms-cli --features \"kms-daemon/fips,kms-cli/fips\"" >&2
  exit 1
fi

WORK="$(mktemp -d /tmp/rust-kms-drills-XXXXXX)"
DAEMON_PID=""
VERIFIER_PID=""
cleanup() {
  local pid
  for pid in "$DAEMON_PID" "$VERIFIER_PID"; do
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
      kill -TERM "$pid" 2>/dev/null || true
      wait "$pid" 2>/dev/null || true
    fi
  done
  rm -rf "$WORK"
}
trap cleanup EXIT

DATA="$WORK/data"
AUDIT="$WORK/audit"
LEDGER="$WORK/invocations.redb"
POL="$WORK/policies"
BAK_DIR="$WORK/backups"
BAK_IDENTITY_DIR="$WORK/backup-identities"
SOCK="$WORK/kms.sock"
CFG="$WORK/config.toml"
BAK="$BAK_DIR/backup.rkmsbak"
RESTORE_DIR="$WORK/restored"
mkdir -p "$POL" "$BAK_DIR" "$BAK_IDENTITY_DIR"
chmod 0700 "$POL" "$BAK_DIR" "$BAK_IDENTITY_DIR"

MY_UID="$(id -u)"
cat > "$POL/admin.toml" <<'EOF'
policy_version = 1
name = "drill-admin"
principals = ["admin:drill"]
[[rules]]
effect = "allow"
resources = ["*"]
actions = ["*"]
EOF
cat >> "$POL/admin.toml" <<'EOF'
[[rules]]
effect = "allow"
resources = ["*"]
actions = ["kms:GetPqcPreset"]
[rules.conditions]
step_up_mfa = true
EOF
chmod 0600 "$POL/admin.toml"
(
  umask 077
  printf '%096x\n' 42 > "$WORK/step-up.key"
)

cat > "$CFG" <<EOF
data_dir = "$DATA"
invocation_ledger_path = "$LEDGER"
audit_dir = "$AUDIT"
backup_dir = "$BAK_DIR"
backup_identity_dir = "$BAK_IDENTITY_DIR"
socket_path = "$SOCK"
policy_dir = "$POL"
pqc_preset = "pq-hybrid"
allow_root_cli = true
enable_seccomp = true
audit_rotate_daily = false
step_up_hmac_key_file = "$WORK/step-up.key"
backup_max_age_hours = 24

[auth_bindings.unix_uids]
"$MY_UID" = "admin:drill"
EOF
RESTORE_ARGS=()
if [ "${KMS_DRILL_RECIPIENT:-0}" = 1 ]; then
  printf '%s\n' 'synthetic drill recipient passphrase' > "$WORK/recipient.pass"
  "$CLI" backup-recipient generate --alg ML-KEM-768 --key-file "$WORK/recipient.key" \
    --public-key-file "$WORK/recipient.pub" --passphrase-file "$WORK/recipient.pass"
  {
    printf 'backup_recipient_alg = "ML-KEM-768"\n'
    printf 'backup_signing_key_alias = "prod/rel/signer"\n'
    printf 'backup_recipient_pubkey_b64 = "%s"\n' "$(cat "$WORK/recipient.pub")"
    cat "$CFG"
  } > "$WORK/config-recipient.toml"
  mv "$WORK/config-recipient.toml" "$CFG"
  RESTORE_ARGS+=(--recipient-key-file "$WORK/recipient.key" --recipient-passphrase-file "$WORK/recipient.pass"
    --verify-signing-pubkey "$WORK/signer.pub")
fi
chmod 0600 "$CFG"

echo "=== Init cluster (3-of-5 Shamir) ==="
"$CLI" init --data-dir "$DATA" --audit-dir "$AUDIT" --threshold 3 --shares 5 --pqc-preset pq-hybrid \
  --invocation-ledger-path "$LEDGER" --shares-output-file "$WORK/recovery.shares" > "$WORK/init.out"
UUID="$(sed -n 's/.*instance_uuid=\([^ ]*\).*/\1/p' "$WORK/init.out" | head -n1)"


# A previous CLI process may have died and released its lock during installation.
# Startup must reject the marker before relying on the instance state.
printf '{}\n' > "$DATA/.kms-operation.json"
if timeout 5s "$DAEMON" --config "$CFG" > "$WORK/pending-journal.log" 2>&1; then
  echo "FAIL: daemon admitted an incomplete offline operation" >&2
  exit 1
fi
grep 'incomplete operation' "$WORK/pending-journal.log" >/dev/null
rm "$DATA/.kms-operation.json"

start_daemon() {
  local config="${1:-$CFG}" socket="${2:-$SOCK}" shares="${3:-$WORK/recovery.shares}"
  local log="$config.log"
  "$DAEMON" --config "$config" >"$log" 2>&1 &
  DAEMON_PID=$!
  local ready=0
  for _ in $(seq 1 150); do
    if ! kill -0 "$DAEMON_PID" 2>/dev/null; then
      echo "FAIL: kms-daemon exited early (pid=$DAEMON_PID):" >&2
      tail -30 "$log" >&2 || true
      exit 1
    fi
    if [ -S "$socket" ] && python3 -c "import socket, sys; s=socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.settimeout(0.2); s.connect(sys.argv[1]); s.close()" "$socket" 2>/dev/null; then
      ready=1
      break
    fi
    sleep 0.1
  done
  if [ "$ready" -ne 1 ]; then
    echo "FAIL: timed out waiting for socket $socket:" >&2
    tail -30 "$log" >&2 || true
    exit 1
  fi
  "$CLI" --socket "$socket" unseal --shamir-shares-file "$shares" >/dev/null
}

VERIFIER_CFG="$WORK/verifier.toml"
VERIFIER_SOCK="$WORK/verifier.sock"
cat > "$VERIFIER_CFG" <<EOF
data_dir = "$WORK/verifier-data"
invocation_ledger_path = "$WORK/verifier-invocations.redb"
audit_dir = "$WORK/verifier-audit"
socket_path = "$VERIFIER_SOCK"
policy_dir = "$POL"
allow_root_cli = true
enable_seccomp = true
[auth_bindings.unix_uids]
"$MY_UID" = "admin:drill"
EOF
"$CLI" init --data-dir "$WORK/verifier-data" --audit-dir "$WORK/verifier-audit" \
  --invocation-ledger-path "$WORK/verifier-invocations.redb" --shares-output-file "$WORK/verifier.shares" >/dev/null
start_daemon "$VERIFIER_CFG" "$VERIFIER_SOCK" "$WORK/verifier.shares"
VERIFIER_PID="$DAEMON_PID"
DAEMON_PID=""
"$CLI" --socket "$VERIFIER_SOCK" key create dev/recovery/verifier --alg ML-DSA-65 --usage sign-verify >/dev/null
"$CLI" --socket "$VERIFIER_SOCK" key pubkey dev/recovery/verifier --out "$WORK/verifier.pub" >/dev/null
{
  printf 'backup_recovery_verifier_pubkey_b64 = "%s"\n' "$(cat "$WORK/verifier.pub")"
  cat "$CFG"
} > "$WORK/origin.toml"
mv "$WORK/origin.toml" "$CFG"
sed "s|^socket_path = .*|socket_path = \"$VERIFIER_SOCK\"|" "$CFG" > "$WORK/occupied-socket.toml"
if timeout 5s "$DAEMON" --config "$WORK/occupied-socket.toml" >"$WORK/occupied-socket.log" 2>&1; then
  echo "FAIL: daemon started with an occupied local socket" >&2
  exit 1
fi
grep 'already locked by a live daemon' "$WORK/occupied-socket.log" >/dev/null

echo "=== Drill B: Full CLI -> Daemon lifecycle, rotation, KV v1->v2, ML-DSA-65 artifact sign ==="
start_daemon
"$CLI" --socket "$SOCK" status >/dev/null
echo "=== Protected global step-up approval and trace reconciliation ==="
"$CLI" --socket "$SOCK" status > "$WORK/status.json"
python3 - "$WORK" <<'PYTHON'
import hashlib, hmac, json, os, pathlib, struct, sys, time, uuid
work = pathlib.Path(sys.argv[1])
os.umask(0o077)
health = json.loads((work / "status.json").read_text())
context = health["step_up_approval_context"]
assert context["version"] == 2
key = bytes.fromhex((work / "step-up.key").read_text())
for name in ("file", "stdin"):
    approval = {
        "approver_principal": "admin:synthetic-approver",
        "approval_nonce": uuid.uuid4().hex,
        "approval_expires_at_unix": int(time.time()) + 120,
    }
    fields = ["admin:drill", "kms:GetPqcPreset", "*",
              approval["approver_principal"], approval["approval_nonce"]]
    message = (b"rust-kms-step-up-v2\0" + uuid.UUID(health["instance_uuid"]).bytes
               + uuid.UUID(context["generation"]).bytes)
    for field in fields:
        field = field.encode()
        message += struct.pack(">I", len(field)) + field
    message += struct.pack(">Q", approval["approval_expires_at_unix"])
    approval["approval_mac_hex"] = hmac.new(key, message, hashlib.sha384).hexdigest()
    (work / f"approval-{name}.json").write_text(json.dumps(approval))
(work / "approval-invalid.json").write_text('{"bad": "synthetic-do-not-print"}')
(work / "approval-large.json").write_text(" " * 4097)
PYTHON
STEP_UP=( "$CLI" --socket "$SOCK" lease issue-step-up --action kms:GetPqcPreset --resource '*' )
expect_failure() {
  if "$@" > "$WORK/rejected.out" 2>&1; then
    echo "FAIL: command unexpectedly succeeded" >&2
    exit 1
  fi
}
expect_failure "${STEP_UP[@]}" --token-output-file "$WORK/rejected.token"
expect_failure "${STEP_UP[@]}" --approval-file "$WORK/approval-file.json" --approval-stdin --token-output-file "$WORK/rejected.token"
expect_failure "${STEP_UP[@]}" --approval-file "$WORK/approval-invalid.json" --token-output-file "$WORK/rejected.token"
if grep -q 'synthetic-do-not-print' "$WORK/rejected.out"; then
  echo "FAIL: approval JSON was printed in a diagnostic" >&2
  exit 1
fi
expect_failure "${STEP_UP[@]}" --approval-file "$WORK/approval-large.json" --token-output-file "$WORK/rejected.token"
chmod 0644 "$WORK/approval-file.json"
expect_failure "${STEP_UP[@]}" --approval-file "$WORK/approval-file.json" --token-output-file "$WORK/rejected.token"
chmod 0600 "$WORK/approval-file.json"
expect_failure "$CLI" --socket "$SOCK" pqc-preset get
"${STEP_UP[@]}" --approval-file "$WORK/approval-file.json" --token-output-file "$WORK/file.token" > "$WORK/issued.json"
expect_failure "${STEP_UP[@]}" --approval-file "$WORK/approval-stdin.json" --token-output-file "$WORK/file.token"
"${STEP_UP[@]}" --approval-stdin --token-output-file "$WORK/stdin.token" < "$WORK/approval-stdin.json" >/dev/null
"$CLI" --socket "$SOCK" pqc-preset get --step-up-token-file "$WORK/file.token" | grep 'pq-hybrid' >/dev/null
expect_failure "$CLI" --socket "$SOCK" pqc-preset get --step-up-token-file "$WORK/file.token"
"$CLI" --socket "$SOCK" pqc-preset get --step-up-token-stdin < "$WORK/stdin.token" | grep 'pq-hybrid' >/dev/null
readarray -t EVIDENCE < <(python3 - "$WORK" <<'PYTHON'
import json, pathlib, sys
work = pathlib.Path(sys.argv[1])
output = (work / "issued.json").read_text()
assert (work / "file.token").read_text() not in output
trace = json.loads(output)["trace_id"]
for log in sorted((work / "audit").glob("audit-*.ndjson")):
    for line in log.read_text().splitlines():
        event = json.loads(line)
        if event["trace_id"] == trace and event["action"] == "kms:IssueStepUp" and event["outcome"] == "APPLIED":
            print(trace)
            print(event["peer"])
            sys.exit(0)
sys.exit(1)
PYTHON
)
"$CLI" audit reconcile --dir "$AUDIT" --instance-uuid "$UUID" \
  --trace-id "${EVIDENCE[0]}" --principal admin:drill --peer "${EVIDENCE[1]}" \
  --action kms:IssueStepUp --resource '*' | grep '"status": "applied"' >/dev/null

"$CLI" --socket "$SOCK" key create prod/app/dek --alg AES-256-GCM --usage encrypt-decrypt >/dev/null
"$CLI" --socket "$SOCK" key create prod/rel/signer --alg ML-DSA-65 --usage sign-verify >/dev/null
"$CLI" --socket "$SOCK" key list --search prod/ | grep "prod/app/dek" >/dev/null
"$CLI" --socket "$SOCK" key pubkey prod/rel/signer --out "$WORK/signer.pub" > "$WORK/signer.json"
SIGNER_FINGERPRINT="$(sed -n 's/^ *"raw_public_key_sha384": "\([0-9a-f]*\)".*$/\1/p' "$WORK/signer.json")"
[[ "$SIGNER_FINGERPRINT" =~ ^[0-9a-f]{96}$ ]]

printf "hello-drill-plaintext" > "$WORK/plain.bin"
ENV_V1="$("$CLI" --socket "$SOCK" key encrypt prod/app/dek --input "$WORK/plain.bin" --ctx tenant=acme)"
"$CLI" --socket "$SOCK" key rotate prod/app/dek --expected-active-version 1 | grep '"new_version": 2' >/dev/null
DEC_V1="$("$CLI" --socket "$SOCK" key decrypt --envelope-b64 "$ENV_V1" --ctx tenant=acme)"
[ "$DEC_V1" = "hello-drill-plaintext" ] || { echo "FAIL: v1 decrypt mismatch after rotation"; exit 1; }
"$CLI" --socket "$SOCK" key usage prod/app/dek | grep "admin:drill" >/dev/null

echo "=== Typed data-key, derivation, and KEM output ==="
"$CLI" --socket "$SOCK" key gen-dek prod/app/dek --ctx tenant=acme \
  | grep -E '"plaintext_dek_b64": "[A-Za-z0-9+/]{43}="' >/dev/null
"$CLI" --socket "$SOCK" key derive prod/app/dek --info-b64 ZHJpbGw= --out-len 32 \
  | grep -E '"derived_key_b64":"[A-Za-z0-9+/]{43}="' >/dev/null
"$CLI" --socket "$SOCK" key create prod/app/kem --alg ML-KEM-768 --usage kem >/dev/null
ENCAP="$("$CLI" --socket "$SOCK" key encap prod/app/kem)"
KEM_CT="$(sed -nE 's/.*"kem_ciphertext_b64":"([A-Za-z0-9+/=]+)".*/\1/p' <<< "$ENCAP")"
KEM_SS="$(sed -nE 's/.*"shared_secret_b64":"([A-Za-z0-9+/]{43}=)".*/\1/p' <<< "$ENCAP")"
test -n "$KEM_CT" && test -n "$KEM_SS"
test "$("$CLI" --socket "$SOCK" key decap prod/app/kem --version 1 --ciphertext-b64 "$KEM_CT")" \
  = "{\"shared_secret_b64\":\"$KEM_SS\"}"
unset ENCAP KEM_CT KEM_SS

printf "release-binary-bytes" > "$WORK/app.bin"
"$CLI" --socket "$SOCK" sign-artifact --key prod/rel/signer --input "$WORK/app.bin" --output "$WORK/app.sig" >/dev/null
"$CLI" verify-artifact --alg ML-DSA-65 --pubkey "$WORK/signer.pub" --input "$WORK/app.bin" --signature "$WORK/app.sig" | grep "VERIFY=PASS" >/dev/null

printf "v1-secret" | "$CLI" --socket "$SOCK" kv put prod/app/db --value-stdin | grep '"version": 1' >/dev/null
printf "v2-secret" | "$CLI" --socket "$SOCK" kv put prod/app/db --value-stdin | grep '"version": 2' >/dev/null
[ "$("$CLI" --socket "$SOCK" kv get prod/app/db --version 1)" = "v1-secret" ]
[ "$("$CLI" --socket "$SOCK" kv get prod/app/db)" = "v2-secret" ]
# shellcheck disable=SC2016
"$CLI" --socket "$SOCK" exec --secret MY_DB=prod/app/db -- python3 -c \
  'import json, os, sys; assert "MY_DB" not in os.environ; assert json.load(sys.stdin)["MY_DB"] == "v2-secret"'

# Persist a narrower list deny to exercise F01 after restoring managed policies.
cat >> "$POL/admin.toml" <<'EOF'
[[rules]]
effect = "deny"
resources = ["prod/rel/signer"]
actions = ["kms:ListKeys"]
EOF
"$CLI" --socket "$SOCK" policy apply --dir "$POL" >/dev/null
cat > "$WORK/recovery-check.py" <<'PYTHON'
import http.client, json, os, socket
class LocalConnection(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(3)
        self.sock.connect(os.environ["SOCK"])
conn = LocalConnection("localhost")
if os.environ["RECOVERY_STAGE"] == "before":
    conn.request("POST", "/v1/auth/ipc-login", json.dumps({"scope": "recovery-drill"}), {"Content-Type": "application/json"})
    response = conn.getresponse()
    assert response.status == 200
    with open(os.environ["LEASE_PATH"], "w", encoding="utf-8") as token:
        token.write(json.load(response)["lease_token"])
else:
    with open(os.environ["LEASE_PATH"], encoding="utf-8") as token:
        conn.request("GET", "/v1/keys", headers={"x-kms-lease-token": token.read()})
    response = conn.getresponse()
    assert response.status == 401
    response.read()
    conn.request("POST", "/v1/auth/ipc-login", json.dumps({"scope": "recovery-drill"}), {"Content-Type": "application/json"})
    response = conn.getresponse()
    assert response.status == 200
    new_token = json.load(response)["lease_token"]
    conn.request("GET", "/v1/keys", headers={"x-kms-lease-token": new_token})
    response = conn.getresponse()
    assert response.status == 200
    aliases = {item["alias"] for item in json.load(response)["keys"]}
    assert "prod/app/dek" in aliases and "prod/rel/signer" not in aliases
PYTHON
SOCK="$SOCK" LEASE_PATH="$WORK/recovery.lease" RECOVERY_STAGE=before python3 "$WORK/recovery-check.py"
echo "=== Drill A: Backup and isolated restore with signed origin evidence ==="
"$CLI" --socket "$SOCK" backup --output "$BAK" --identity-output-file "$WORK/backup.identity" >/dev/null
BACKUP_DIGEST="$(sha384sum < "$BAK")"
ORIGIN_IDENTITY="$BAK_IDENTITY_DIR/${BACKUP_DIGEST%% *}.identity"
cmp "$ORIGIN_IDENTITY" "$WORK/backup.identity"
"$CLI" --socket "$SOCK" status | grep '"status": "unverified"' >/dev/null
kill -TERM "$DAEMON_PID"
wait "$DAEMON_PID"
DAEMON_PID=""
DR_AUDIT="$WORK/retained-audit"
DR_SOCK="$WORK/restored.sock"
DR_CFG="$WORK/restored.toml"
ORIGIN_TIP="$("$CLI" audit verify --dir "$AUDIT" --instance-uuid "$UUID")"
if [[ "$ORIGIN_TIP" =~ ^VERIFIED:.*tip_seq=([0-9]+)[[:space:]]tip_hash=([0-9a-f]{96})$ ]]; then
  ORIGIN_SEQ="${BASH_REMATCH[1]}"
  ORIGIN_HASH="${BASH_REMATCH[2]}"
else
  echo "FAIL: verified origin checkpoint is missing" >&2
  exit 1
fi
cp -a "$AUDIT" "$DR_AUDIT"
mkdir -m 0700 "$WORK/restored-backups"
mkdir -m 0700 "$WORK/restored-backup-identities"
sed -e "s|^data_dir = .*|data_dir = \"$RESTORE_DIR\"|" \
    -e "s|^audit_dir = .*|audit_dir = \"$DR_AUDIT\"|" \
    -e "s|^socket_path = .*|socket_path = \"$DR_SOCK\"|" \
    -e "s|^backup_dir = .*|backup_dir = \"$WORK/restored-backups\"|" \
    -e "s|^backup_identity_dir = .*|backup_identity_dir = \"$WORK/restored-backup-identities\"|" \
    "$CFG" > "$DR_CFG"
"$CLI" restore --input "$BAK" --backup-identity-file "$ORIGIN_IDENTITY" \
  --invocation-ledger-path "$LEDGER" \
  --audit-dir "$DR_AUDIT" --target-dir "$RESTORE_DIR" --shamir-shares-file "$WORK/recovery.shares" \
  --recovery-receipt-output-file "$WORK/restore.receipt" "${RESTORE_ARGS[@]}" \
  | grep "RESTORE VERIFIED" >/dev/null
start_daemon "$DR_CFG" "$DR_SOCK"
SOCK="$DR_SOCK" LEASE_PATH="$WORK/recovery.lease" RECOVERY_STAGE=after python3 "$WORK/recovery-check.py"
DEC_POST="$("$CLI" --socket "$DR_SOCK" key decrypt --envelope-b64 "$ENV_V1" --ctx tenant=acme)"
[ "$("$CLI" --socket "$DR_SOCK" kv get prod/app/db --version 1)" = "v1-secret" ]
[ "$DEC_POST" = "hello-drill-plaintext" ] || { echo "FAIL: post-restore decrypt mismatch"; exit 1; }
"$CLI" --socket "$DR_SOCK" status | grep '"status": "missing"' >/dev/null
"$CLI" --socket "$DR_SOCK" seal >/dev/null
if "$CLI" --socket "$DR_SOCK" status > "$WORK/sealed.json" 2>"$WORK/sealed-error.log"; then
  echo "FAIL: sealed daemon reported available" >&2
  exit 1
fi
grep '"lifecycle": "sealed"' "$WORK/sealed.json" >/dev/null
"$CLI" --socket "$DR_SOCK" unseal --shamir-shares-file "$WORK/recovery.shares" >/dev/null
[ "$("$CLI" --socket "$DR_SOCK" key decrypt --envelope-b64 "$ENV_V1" --ctx tenant=acme)" = "hello-drill-plaintext" ]

# Verify a fresh private-key operation on the restored instance against the pre-backup pin.
{
  printf 'rust-kms recovery signing drill v1\ninstance_uuid=%s\n' "$UUID"
  head -c 32 /dev/urandom
} > "$WORK/restored-signing-challenge"
"$CLI" --socket "$DR_SOCK" sign-artifact --key prod/rel/signer \
  --input "$WORK/restored-signing-challenge" --output "$WORK/restored-signing.sig" >/dev/null
"$CLI" verify-artifact --alg ML-DSA-65 --pubkey "$WORK/signer.pub" \
  --input "$WORK/restored-signing-challenge" --signature "$WORK/restored-signing.sig" \
  | grep -Fx "VERIFY=PASS alg=ML-DSA-65 raw_public_key_sha384=$SIGNER_FINGERPRINT"

# Transfer use of the single ledger back to the origin for verification.
kill -TERM "$DAEMON_PID"
wait "$DAEMON_PID"
DAEMON_PID=""
start_daemon
"$CLI" backup-evidence prepare --receipt-file "$WORK/restore.receipt" \
  --output "$WORK/recovery.evidence" --confirm-drill-passed
"$CLI" --socket "$VERIFIER_SOCK" sign-artifact --key dev/recovery/verifier \
  --input "$WORK/recovery.evidence" --output "$WORK/recovery.sig" >/dev/null
"$CLI" --socket "$SOCK" backup-evidence submit --evidence-file "$WORK/recovery.evidence" \
  --signature-file "$WORK/recovery.sig" >/dev/null
"$CLI" --socket "$SOCK" status | grep '"status": "verified"' >/dev/null
"$CLI" --socket "$SOCK" backup --output "$BAK_DIR/newer.rkmsbak" >/dev/null
"$CLI" --socket "$SOCK" status | grep '"status": "unverified"' >/dev/null
if "$CLI" --socket "$SOCK" backup-evidence submit --evidence-file "$WORK/recovery.evidence" \
    --signature-file "$WORK/recovery.sig" >"$WORK/superseded.log" 2>&1; then
  echo "FAIL: origin accepted superseded recovery evidence" >&2
  exit 1
fi
kill -TERM "$DAEMON_PID" "$VERIFIER_PID"
wait "$DAEMON_PID"
wait "$VERIFIER_PID"
DAEMON_PID=""
VERIFIER_PID=""
start_daemon "$DR_CFG" "$DR_SOCK"
CFG="$DR_CFG"
SOCK="$DR_SOCK"
AUDIT="$DR_AUDIT"

echo "=== Drill C: Revoked leases are rejected ==="
SOCK="$SOCK" python3 - <<'PY'
import json, os, socket, sys, time

sock_path = os.environ["SOCK"]
def req(method, path, lease=None, body=b""):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(5)
    s.connect(sock_path)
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
        c = s.recv(4096)
        if not c:
            break
        data += c
    s.close()
    head, _, payload = data.partition(b"\r\n\r\n")
    status = int(head.split(b"\r\n", 1)[0].split()[1])
    return status, payload

st, body = req("POST", "/v1/auth/ipc-login", body=b"{}")
assert st == 200, f"login failed: {st} {body!r}"
tok = json.loads(body)["lease_token"]
st_list, _ = req("GET", "/v1/keys", lease=tok)
assert st_list == 200, f"list failed before revoke: {st_list}"
t0 = time.monotonic()
st_rev, _ = req("POST", "/v1/lease/revoke", lease=tok, body=json.dumps({"principal": "admin:drill"}).encode())
assert st_rev == 200, f"revoke failed: {st_rev}"
st_after, _ = req("GET", "/v1/keys", lease=tok)
elapsed_ms = (time.monotonic() - t0) * 1000.0
assert st_after == 401, f"expected 401 after revoke, got {st_after}"
print(f"PASS: revoked lease rejected with HTTP 401 (roundtrip={elapsed_ms:.2f}ms)")
PY

echo "=== Drill D: PQC preset cutover (audit-warn -> pq-hybrid -> pq-strict refuses Ed25519) ==="
SOCK="$SOCK" python3 - <<'PY'
import base64, json, os, socket

sock_path = os.environ["SOCK"]
def req(method, path, lease=None, body=b""):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(5)
    s.connect(sock_path)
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
        c = s.recv(4096)
        if not c:
            break
        data += c
    s.close()
    head, _, payload = data.partition(b"\r\n\r\n")
    status = int(head.split(b"\r\n", 1)[0].split()[1])
    return status, payload

st, body = req("POST", "/v1/auth/ipc-login", body=b"{}")
assert st == 200
tok = json.loads(body)["lease_token"]
assert req("PUT", "/v1/pqc-preset", lease=tok, body=json.dumps({"pqc_preset": "audit-warn"}).encode())[0] == 200
assert req("POST", "/v1/keys", lease=tok, body=json.dumps({"alias": "prod/legacy/ed", "alg": "Ed25519", "usage": "sign-verify"}).encode())[0] == 200
msg_b64 = base64.b64encode(b"legacy-check").decode()
st_warn, b_warn = req("POST", "/v1/sign", lease=tok, body=json.dumps({"key_ref": "prod/legacy/ed", "message_b64": msg_b64}).encode())
assert st_warn == 200 and json.loads(b_warn).get("policy_warning") == "NON_PQC_KEY_USED", b_warn
assert req("PUT", "/v1/pqc-preset", lease=tok, body=json.dumps({"pqc_preset": "pq-hybrid"}).encode())[0] == 200
st_hyb, _ = req("POST", "/v1/sign", lease=tok, body=json.dumps({"key_ref": "prod/legacy/ed", "message_b64": msg_b64}).encode())
assert st_hyb == 403, f"expected pq-hybrid to deny Ed25519 sign, got {st_hyb}"
assert req("PUT", "/v1/pqc-preset", lease=tok, body=json.dumps({"pqc_preset": "pq-strict"}).encode())[0] == 200
st_str, _ = req("POST", "/v1/sign", lease=tok, body=json.dumps({"key_ref": "prod/legacy/ed", "message_b64": msg_b64}).encode())
assert st_str == 403, f"expected pq-strict to deny Ed25519 sign, got {st_str}"
assert req("PUT", "/v1/pqc-preset", lease=tok, body=json.dumps({"pqc_preset": "pq-hybrid"}).encode())[0] == 200
print("PASS: Drill D preset cutover verified (audit-warn -> pq-hybrid -> pq-strict)")
PY

echo "=== Gate 3: 20x SIGKILL after an acknowledged write (stale socket retained) ==="
for i in $(seq 1 20); do
  printf "crash-val-%s" "$i" | "$CLI" --socket "$SOCK" kv put "prod/crash/k$i" --value-stdin >/dev/null
  kill -KILL "$DAEMON_PID"
  wait "$DAEMON_PID" 2>/dev/null || true
  DAEMON_PID=""
  start_daemon
  [ "$("$CLI" --socket "$SOCK" kv get "prod/crash/k$i")" = "crash-val-$i" ] || {
    echo "FAIL: acknowledged write missing after restart $i" >&2
    exit 1
  }
done
"$CLI" --socket "$SOCK" key list >/dev/null
"$CLI" --socket "$SOCK" kv list | grep "prod/crash/" >/dev/null
DEC_POST_CRASH="$("$CLI" --socket "$SOCK" key decrypt --envelope-b64 "$ENV_V1" --ctx tenant=acme)"
[ "$DEC_POST_CRASH" = "hello-drill-plaintext" ] || { echo "FAIL: post-SIGKILL decrypt mismatch"; exit 1; }
kill -TERM "$DAEMON_PID"
wait "$DAEMON_PID"
DAEMON_PID=""

"$CLI" audit verify --dir "$AUDIT" --instance-uuid "$UUID" \
  --checkpoint-seq "$ORIGIN_SEQ" --checkpoint-hash "$ORIGIN_HASH" | grep "VERIFIED:" >/dev/null
echo "ALL DRILLS (A, B, C, D + GATE 3 20x SIGKILL + STALE SOCKET) PASSED."

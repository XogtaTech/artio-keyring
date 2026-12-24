#!/usr/bin/env bash
# KEKs kept in a KMS, against a real Vault Transit and an AWS KMS emulator.
#
#   make dr-up test-kms
#
# On Linux the daemon locks its memory, so run it with `ulimit -l unlimited`.
#
# First the live tests of keyvault/kms. Then, through the daemon on the
# primary and a read-only one on the standby: a vault whose KEKs are hex files
# moves to Vault Transit without a row changing, refuses every wrong file,
# keeps serving while Vault is down but does not start, and rotates its KEK.
set -euo pipefail
cd "$(dirname "$0")/../.."

PRIMARY=${PRIMARY:-artio-keyring-pg-primary}
PORT=${PORT:-5456}
PORT_STANDBY=${PORT_STANDBY:-5457}
API=${API:-18592}
API_STANDBY=${API_STANDBY:-18593}
VAULT=${VAULT:-artio-keyring-kms-vault}
VAULT_PORT=${VAULT_PORT:-18594}
LOCALKMS=${LOCALKMS:-artio-keyring-kms-aws}
LOCALKMS_PORT=${LOCALKMS_PORT:-18595}
VAULT_IMAGE=hashicorp/vault@sha256:dfa48c2fa2b0099ccb47681ec5c4804bf5aec9d6879ecfee07ad4b92a5427ad6 # 2.2.2
LOCALKMS_IMAGE=nsmithuk/local-kms@sha256:360d7377b6f3687c89a622236791e4fa3f7316366267b437829edbdfa8a5fc60 # 3

W=$(mktemp -d)
umask 077
PIDS=()
stop() { [ ${#PIDS[@]} -eq 0 ] || kill "${PIDS[@]}" 2>/dev/null || true; wait 2>/dev/null || true; PIDS=(); }
trap 'stop; docker rm -f "$VAULT" "$LOCALKMS" >/dev/null 2>&1; docker exec "$PRIMARY" dropdb -U postgres --if-exists --force "${DB:-none}" >/dev/null 2>&1; rm -rf "$W"' EXIT
die() { echo "FAIL $*" >&2; for f in "$W"/*.log; do echo "-- $f"; tail -n 20 "$f"; done >&2 || true; exit 1; }
say() { printf '\n== %s\n' "$*"; }

say "Vault Transit and the AWS KMS emulator"
docker rm -f "$VAULT" "$LOCALKMS" >/dev/null 2>&1 || true
openssl rand -hex 16 > "$W/root-token"
docker run -d --name "$VAULT" --cap-add IPC_LOCK -p "127.0.0.1:$VAULT_PORT:8200" \
  -e "VAULT_DEV_ROOT_TOKEN_ID=$(cat "$W/root-token")" "$VAULT_IMAGE" \
  server -dev -dev-tls -dev-tls-cert-dir=/tmp -dev-tls-san=127.0.0.1 -dev-listen-address=0.0.0.0:8200 >/dev/null
docker run -d --name "$LOCALKMS" -p "127.0.0.1:$LOCALKMS_PORT:8080" "$LOCALKMS_IMAGE" >/dev/null
export VAULT_ADDR="https://127.0.0.1:$VAULT_PORT" VAULT_CACERT="$W/vault-ca.pem"
vault_up() {
  for _ in $(seq 1 60); do
    docker cp "$VAULT:/tmp/vault-ca.pem" "$VAULT_CACERT" >/dev/null 2>&1 &&
      curl -sf --cacert "$VAULT_CACERT" "$VAULT_ADDR/v1/sys/health" >/dev/null && return
    sleep 0.5
  done
  docker logs --tail 20 "$VAULT" >&2; die "Vault is not up"
}
vault_up

(cd keyvault && ARTIO_KEYRING_TEST_VAULT_ADDR="$VAULT_ADDR" ARTIO_KEYRING_TEST_VAULT_CACERT="$VAULT_CACERT" \
  ARTIO_KEYRING_TEST_VAULT_TOKEN="$(cat "$W/root-token")" \
  ARTIO_KEYRING_TEST_AWS_KMS_ENDPOINT="http://127.0.0.1:$LOCALKMS_PORT" \
  go test ./kms -run TestLive -v -count=1)

(cd keyvault && go build -o "$W/artio-keyringd" ./cmd/artio-keyringd)
(cd custodian && go build -o "$W/artio-keyring" ./cmd/artio-keyring)

# One Vault token per identity: who wraps, the primary, the read-only vault.
v() { docker exec -i -e VAULT_ADDR=https://127.0.0.1:8200 -e VAULT_CACERT=/tmp/vault-ca.pem \
  -e "VAULT_TOKEN=$(cat "$W/root-token")" "$VAULT" vault "$@"; }
v secrets enable transit >/dev/null
v write -f transit/keys/keyring-operational >/dev/null
v write -f transit/keys/keyring-restricted >/dev/null
identity() { # identity <name> <path>...
  local name=$1 p; shift
  for p in "$@"; do echo "path \"transit/$p\" { capabilities = [\"update\"] }"; done | v policy write "$name" - >/dev/null
  v token create -policy="$name" -no-default-policy -field=token > "$W/$name.token"
}
identity custodian encrypt/keyring-operational encrypt/keyring-restricted
identity primary decrypt/keyring-operational decrypt/keyring-restricted
identity standby decrypt/keyring-operational

RUN=$(date +%s)
DB="kms_$RUN"
docker exec "$PRIMARY" createdb -U postgres "$DB"
sql() { docker exec "$PRIMARY" psql -U postgres -d "$DB" -Atc "$1"; }
dsn() { echo "postgres://postgres:dev@127.0.0.1:$1/$DB?sslmode=disable&pool_max_conns=8"; }
dsn "$PORT" > "$W/dsn"; dsn "$PORT_STANDBY" > "$W/dsn-standby"
for s in kek1 restricted1 other token capability; do openssl rand -hex 32 > "$W/$s"; done
export ARTIO_KEYRING_API_TOKEN_FILE="$W/token" ARTIO_KEYRING_RESTRICTED_CAPABILITY_FILE="$W/capability"
export ARTIO_KEYRING_URI="http://127.0.0.1:$API" ARTIO_ALLOW_LOOPBACK_HTTP=1

DEV=(-dev-allow-plaintext -dev-allow-unprotected-memory)
KMS=(-kek-custody vault-transit -kms-key transit/keyring-operational)
KMSR=(-kms-key-restricted transit/keyring-restricted)
OP="$W/kek1" RES="$W/restricted1" # the files served from
PRIOR=()
primary() { # primary <version> <flag>...
  local ver=$1; shift
  exec env ${PRIOR[@]+"${PRIOR[@]}"} VAULT_TOKEN_FILE="$W/primary.token" ARTIO_KEYRING_DSN_FILE="$W/dsn" \
    ARTIO_KEYRING_KEK_FILE="$OP" ARTIO_KEYRING_KEK_RESTRICTED_FILE="$RES" \
    "$W/artio-keyringd" -addr "127.0.0.1:$API" -kek-version "$ver" "${DEV[@]}" "$@" >"$W/primary.log" 2>&1
}
standby() { # standby <version> <flag>...
  local ver=$1; shift
  exec env VAULT_TOKEN_FILE="$W/standby.token" ARTIO_KEYRING_DSN_FILE="$W/dsn-standby" ARTIO_KEYRING_KEK_FILE="$OP" \
    "$W/artio-keyringd" -addr "127.0.0.1:$API_STANDBY" -kek-version "$ver" "${DEV[@]}" "$@" >"$W/standby.log" 2>&1
}
ready() {
  for _ in $(seq 1 60); do curl -sf "http://127.0.0.1:$1/readyz" >/dev/null && return; sleep 0.5; done
  die "the daemon on :$1 is not ready"
}
refuses() { # refuses <what the log must say> <command>...: it must exit, not serve
  local want=$1 log="$W/$2.log" pid; shift
  ("$@") & pid=$!
  for _ in $(seq 1 120); do kill -0 "$pid" 2>/dev/null || break; sleep 0.5; done
  if kill -0 "$pid" 2>/dev/null; then kill "$pid"; die "started, and should refuse: $want"; fi
  wait "$pid" && die "exited 0, and should refuse: $want"
  grep -qF -- "$want" "$log" || die "refused without saying '$want'"
  echo "   refused: $want"
}
post() { curl -sf "http://127.0.0.1:$1$2" -H "authorization: Bearer $(cat "$W/token")" \
  -H "x-restricted-capability: $(cat "$W/capability")" -H 'content-type: application/json' -d "$3"; }
seal() { post "$API" /v1/encrypt "{\"dataset\":\"d\",\"subjects\":[\"$1\"],\"values\":[\"$2\"]${3:-}}" | sed -n 's/.*"values":\["\([^"]*\)".*/\1/p'; }
opens() { post "$1" /v1/decrypt "{\"subjects\":[\"$2\"],\"values\":[\"$3\"]}" | grep -qF "\"$4\"" || die "$2 did not open on :$1"; }
wrap() { # wrap <kind> <version> <hex file> <vault id>
  VAULT_TOKEN_FILE="$W/custodian.token" "$W/artio-keyringd" -dev-allow-unprotected-memory "${KMS[@]}" "${KMSR[@]}" \
    -wrap-kek "$1" -kek-version "$2" -vault-id "$4" < "$3" 2>>"$W/wrap.log"
}

ARTIO_KEYRING_DSN_FILE="$W/dsn" "$W/artio-keyringd" -migrate >"$W/migrate.log" 2>&1 || die "applying the schema"
ID=$(sql 'SELECT vault_id FROM vault_state')

say "a vault with hex KEK files, moved to Vault Transit"
(primary 1) & PIDS+=($!); ready "$API"
A=$(seal customer:1 "before the move" ',"retention_class":"aml"')
before=$(sql "SELECT md5(string_agg(dek_ct::text, ',' ORDER BY subject_id)) FROM (SELECT subject_id, dek_ct FROM subject UNION ALL SELECT 'r'||subject_id, dek_ct FROM retained_copy) x")
[ "$(sql 'SELECT count(*) FROM retained_copy')" = 1 ] || die "no retained copy to check the restricted KEK by"
stop
wrap operational 1 "$W/kek1" "$ID" > "$W/op1.wrapped"
wrap restricted 1 "$W/restricted1" "$ID" > "$W/res1.wrapped"
OP="$W/op1.wrapped" RES="$W/res1.wrapped"
(primary 1 "${KMS[@]}" "${KMSR[@]}") & PIDS+=($!); ready "$API"
(standby 1 "${KMS[@]}") & PIDS+=($!); ready "$API_STANDBY"
opens "$API" customer:1 "$A" "before the move"
opens "$API_STANDBY" customer:1 "$A" "before the move"
B=$(seal customer:2 "after the move")
opens "$API" customer:2 "$B" "after the move"
after=$(sql "SELECT md5(string_agg(dek_ct::text, ',' ORDER BY subject_id)) FROM (SELECT subject_id, dek_ct FROM subject UNION ALL SELECT 'r'||subject_id, dek_ct FROM retained_copy) x WHERE subject_id LIKE '%customer:1'")
[ "$before" = "$after" ] || die "a wrapped subject key changed"
grep '"msg":"kek custody"' "$W/primary.log" | grep -c '"outcome":"ok"' | grep -qx 2 || die "not two audited unwraps"
[ "$(grep -c '"msg":"kek check: opens rows' "$W/primary.log")" = 2 ] || die "not both KEKs checked against rows"
echo "   both open what was written before; no wrapped subject key changed; each unwrap is on the log"

say "Vault down: the running daemons serve, a restart refuses"
docker pause "$VAULT" >/dev/null
opens "$API" customer:1 "$A" "before the move"
C=$(seal customer:3 "while Vault is down")
opens "$API_STANDBY" customer:1 "$A" "before the move"
opens "$API" customer:3 "$C" "while Vault is down"
echo "   both daemons still serve, and the primary still mints"
stop
refuses "opening the operational KEK version 1" primary 1 "${KMS[@]}" "${KMSR[@]}"
docker unpause "$VAULT" >/dev/null; vault_up

say "wrong files"
OP="$W/kek1"; refuses "not a wrapped KEK" primary 1 "${KMS[@]}" "${KMSR[@]}"
OP="$W/op1.wrapped"; refuses "holds a wrapped KEK, and -kek-custody is file" primary 1
OP="$W/res1.wrapped"; refuses "wrapped for something else" primary 1 "${KMS[@]}" "${KMSR[@]}"
# Relabelled so that only Vault can tell.
sed 's/\.restricted\./.operational./' "$W/res1.wrapped" > "$W/swapped"
OP="$W/swapped"; refuses "message authentication failed" primary 1 -kek-custody vault-transit -kms-key transit/keyring-restricted "${KMSR[@]}"
wrap operational 1 "$W/kek1" 11111111-2222-3333-4444-555555555555 | sed "s/11111111-2222-3333-4444-555555555555/$ID/" > "$W/othervault"
OP="$W/othervault"; refuses "message authentication failed" primary 1 "${KMS[@]}" "${KMSR[@]}"
wrap operational 1 "$W/other" "$ID" > "$W/other.wrapped"
OP="$W/other.wrapped"; refuses "is not the KEK that wrapped them" primary 1 "${KMS[@]}" "${KMSR[@]}"
wrap restricted 1 "$W/other" "$ID" > "$W/other-res.wrapped"
OP="$W/op1.wrapped" RES="$W/other-res.wrapped"; refuses "is not the KEK that wrapped them" primary 1 "${KMS[@]}" "${KMSR[@]}"
RES="$W/res1.wrapped"
# The read-only vault's Vault identity cannot open the restricted KEK.
cp "$W/primary.token" "$W/primary.saved"; cp "$W/standby.token" "$W/primary.token"
refuses "permission denied" primary 1 "${KMS[@]}" "${KMSR[@]}"
mv "$W/primary.saved" "$W/primary.token"

say "a KEK rotation whose new KEKs never touch a disk in the clear"
wrap operational 2 <(openssl rand -hex 32) "$ID" > "$W/op2.wrapped"
wrap restricted 2 <(openssl rand -hex 32) "$ID" > "$W/res2.wrapped"
echo "1:$(cat "$W/op1.wrapped")" > "$W/op.prior"
echo "1:$(cat "$W/res1.wrapped")" > "$W/res.prior"
OP="$W/op2.wrapped" RES="$W/res2.wrapped"
PRIOR=(ARTIO_KEYRING_KEK_PRIOR_FILE="$W/op.prior" ARTIO_KEYRING_KEK_RESTRICTED_PRIOR_FILE="$W/res.prior")
(primary 2 "${KMS[@]}" "${KMSR[@]}") & PIDS+=($!); ready "$API"
cat > "$W/approval.json" <<JSON
{"Request":{"From":1,"To":2},"Repository":"example/keyring-ops","PullRequest":1,"Requester":"alice",
 "Merged":true,"MergeCommit":"9f3ac40b9f3ac40b9f3ac40b9f3ac40b9f3ac40b",
 "Approvals":[{"Reviewer":"bob","Commit":"9f3ac40b9f3ac40b9f3ac40b9f3ac40b9f3ac40b"},
              {"Reviewer":"carol","Commit":"9f3ac40b9f3ac40b9f3ac40b9f3ac40b9f3ac40b"}]}
JSON
"$W/artio-keyring" rotate -from 1 -authorization "$W/approval.json" | sed 's/^/   /'
stop
PRIOR=(ARTIO_KEYRING_KEK_RESTRICTED_PRIOR_FILE="$W/res.prior") # the retained copy is still under it
(primary 2 "${KMS[@]}" "${KMSR[@]}") & PIDS+=($!); ready "$API"
opens "$API" customer:1 "$A" "before the move"
opens "$API" customer:3 "$C" "while Vault is down"
echo "   everything opens with the operational KEK version 1 gone"

if grep -qF -e "$(cat "$W/kek1")" -e "$(cat "$W/restricted1")" -e "$(cat "$W/primary.token")" "$W"/*.log; then
  die "a log holds a secret"
fi
say "passed"

#!/usr/bin/env bash
# KEKs kept in a KMS, against a real one.
#
#   make dr-up test-kms                 # Vault Transit (and an AWS KMS emulator)
#   make dr-up test-ranger              # Ranger KMS, with Kerberos and Ranger's policies
#   make test-clouds                    # the three clouds' KMSs, simulated on this machine
#
# On Linux the daemon locks its memory, so run it with `ulimit -l unlimited`.
#
# First the provider's conformance suite (kms/kmstest). Then, through the daemon
# on the primary and a read-only one on the standby, what no provider changes: a
# vault whose KEKs are hex files moves to the KMS without a row changing,
# refuses every wrong file, does all its work while the KMS is down but does
# not start, wraps again after the KMS key rolls over, rotates its KEK, and fails
# over. The failover promotes the standby, so `make dr-up` again afterwards.
#
# KMS=<name> picks kms/testenv/<name>.sh, which holds all that is particular to a
# KMS; vault.sh there says what that is.
set -euo pipefail
cd "$(dirname "$0")/../.."

PRIMARY=${PRIMARY:-artio-keyring-pg-primary}
STANDBY=${STANDBY:-artio-keyring-pg-standby}
PORT=${PORT:-5456}
PORT_STANDBY=${PORT_STANDBY:-5457}
API=${API:-18592}
API_STANDBY=${API_STANDBY:-18593}

W=$(mktemp -d)
umask 077
PIDS=()
stop() { [ ${#PIDS[@]} -eq 0 ] || kill "${PIDS[@]}" 2>/dev/null || true; wait 2>/dev/null || true; PIDS=(); }
die() { echo "FAIL $*" >&2; for f in "$W"/*.log; do echo "-- $f"; tail -n 20 "$f"; done >&2 || true; exit 1; }
say() { printf '\n== %s\n' "$*"; }
KMS_KEYS=(keyring-operational keyring-restricted)
KMS_GRANTS=(
  "custodian keyring-operational create" "custodian keyring-restricted create"
  "custodian keyring-operational open" # to wrap again
  "primary keyring-operational open" "primary keyring-restricted open"
  "standby keyring-operational open"
)
# shellcheck source=kms/testenv/vault.sh
. "kms/testenv/${KMS:-vault}.sh"
KMS_OP=$(kms_name keyring-operational) KMS_RES=$(kms_name keyring-restricted)
trap 'stop; kms_stop; docker exec "$PRIMARY" dropdb -U postgres --if-exists --force "${DB:-none}" >/dev/null 2>&1 || true; rm -rf "$W"' EXIT

say "$KMS_NAME"
kms_start
(cd kms && kms_live_tests)

(cd keyvault && go build -o "$W/artio-keyringd" ./cmd/artio-keyringd)
(cd custodian && go build -o "$W/artio-keyring" ./cmd/artio-keyring)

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
CUSTODY=(-kek-custody "$KMS_NAME" -kms-key "$KMS_OP")
RESTRICTED=(-kms-key-restricted "$KMS_RES")
OP="$W/kek1" RES="$W/restricted1" # the files served from
PRIOR=()
AS=primary # whose KMS identity the primary uses
as() { cat "$W/$1.env"; } # the environment of a KMS identity, for env
primary() { # primary <version> <flag>...
  local ver=$1; shift
  # shellcheck disable=SC2046
  exec env ${PRIOR[@]+"${PRIOR[@]}"} $(as "$AS") ARTIO_KEYRING_DSN_FILE="$W/dsn" \
    ARTIO_KEYRING_KEK_FILE="$OP" ARTIO_KEYRING_KEK_RESTRICTED_FILE="$RES" \
    "$W/artio-keyringd" -addr "127.0.0.1:$API" -kek-version "$ver" "${DEV[@]}" "$@" >"$W/primary.log" 2>&1
}
standby() { # standby <version> <flag>...
  local ver=$1; shift
  # shellcheck disable=SC2046
  exec env $(as standby) ARTIO_KEYRING_DSN_FILE="$W/dsn-standby" ARTIO_KEYRING_KEK_FILE="$OP" \
    "$W/artio-keyringd" -addr "127.0.0.1:$API_STANDBY" -kek-version "$ver" "${DEV[@]}" "$@" >"$W/standby.log" 2>&1
}
ready() {
  for _ in $(seq 1 60); do curl -sf "http://127.0.0.1:$1/readyz" >/dev/null && return; sleep 0.5; done
  die "the daemon on :$1 is not ready"
}
ready_or_not() { for _ in $(seq 1 30); do curl -sf "http://127.0.0.1:$1/readyz" >/dev/null && return; sleep 0.5; done; }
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
status() { curl -s -o "$W/answer" -w '%{http_code}' "http://127.0.0.1:$1$2" -H "authorization: Bearer $(cat "$W/token")" \
  -H "x-restricted-capability: $(cat "$W/capability")" -H 'content-type: application/json' -d "$3"; }
seal() { post "$API" /v1/encrypt "{\"dataset\":\"d\",\"subjects\":[\"$1\"],\"values\":[\"$2\"]${3:-}}" | sed -n 's/.*"values":\["\([^"]*\)".*/\1/p'; }
opens() { post "$1" /v1/decrypt "{\"subjects\":[\"$2\"],\"values\":[\"$3\"]}" | grep -qF "\"$4\"" || die "$2 did not open on :$1"; }
wrap() { # wrap <kind> <version> <file> <vault id> [-rewrap-kek]
  # shellcheck disable=SC2046
  env $(as custodian) "$W/artio-keyringd" -dev-allow-unprotected-memory "${CUSTODY[@]}" "${RESTRICTED[@]}" \
    "${5:--wrap-kek}" "$1" -kek-version "$2" -vault-id "$4" < "$3" 2>>"$W/wrap.log"
}

ARTIO_KEYRING_DSN_FILE="$W/dsn" "$W/artio-keyringd" -migrate >"$W/migrate.log" 2>&1 || die "applying the schema"
ID=$(sql 'SELECT vault_id FROM vault_state')

matches() { # matches [<wrapped>=<hex>...]: -match-hex-keks of the files served from, or of others
  # shellcheck disable=SC2046
  env ${PRIOR[@]+"${PRIOR[@]}"} $(as primary) ARTIO_KEYRING_DSN_FILE="$W/dsn" ARTIO_KEYRING_KEK_FILE="$OP" ARTIO_KEYRING_KEK_RESTRICTED_FILE="$RES" \
    ARTIO_KEYRING_KEK_HEX_FILE="$W/kek1" ARTIO_KEYRING_KEK_RESTRICTED_HEX_FILE="$W/restricted1" \
    "$W/artio-keyringd" -match-hex-keks "${DEV[@]}" "${CUSTODY[@]}" "${RESTRICTED[@]}" 2>"$W/match.log"
}

say "a vault with hex KEK files, moved to the KMS"
(primary 1) & PIDS+=($!); ready "$API"
A=$(seal customer:1 "before the move" ',"retention_class":"aml"')
before=$(sql "SELECT md5(string_agg(dek_ct::text, ',' ORDER BY subject_id)) FROM (SELECT subject_id, dek_ct FROM subject UNION ALL SELECT 'r'||subject_id, dek_ct FROM retained_copy) x")
[ "$(sql 'SELECT count(*) FROM retained_copy')" = 1 ] || die "no retained copy to check the restricted KEK by"
stop
wrap operational 1 "$W/kek1" "$ID" > "$W/op1.wrapped"
wrap restricted 1 "$W/restricted1" "$ID" > "$W/res1.wrapped"
OP="$W/op1.wrapped" RES="$W/res1.wrapped"
(primary 1 "${CUSTODY[@]}" "${RESTRICTED[@]}") & PIDS+=($!); ready "$API"
(standby 1 "${CUSTODY[@]}") & PIDS+=($!); ready "$API_STANDBY"
matches | sed 's/^/   /' || die "the wrapped KEKs were not matched with the hex ones"
check_keks() { # check_keks <identity>: whether a start now, as it, would have its keys
  # shellcheck disable=SC2046
  env $(as "$1") ARTIO_KEYRING_DSN_FILE="$W/dsn" ARTIO_KEYRING_KEK_FILE="$OP" ARTIO_KEYRING_KEK_RESTRICTED_FILE="$RES" \
    "$W/artio-keyringd" -check-keks "${DEV[@]}" "${CUSTODY[@]}" "${RESTRICTED[@]}" 2>"$W/check.log"
}
check_keks primary | sed 's/^/   /' || die "the vault's own identity does not open its KEKs"
check_keks standby >/dev/null && die "an identity without the restricted KEK passed"
# The daemon goes on; the files are no longer what it started with.
wrap operational 1 "$W/other" "$ID" > "$W/changed"; OP="$W/changed"; matches >/dev/null && die "matched another KEK"
OP="$W/op1.wrapped" RES="$W/gone"; matches >/dev/null && die "matched a file that is gone"
echo junk > "$W/junk"; chmod 600 "$W/junk"; RES="$W/junk"; matches >/dev/null && die "matched junk"
RES="$W/res1.wrapped"
opens "$API" customer:1 "$A" "before the move"
opens "$API_STANDBY" customer:1 "$A" "before the move"
B=$(seal customer:2 "after the move")
opens "$API" customer:2 "$B" "after the move"
after=$(sql "SELECT md5(string_agg(dek_ct::text, ',' ORDER BY subject_id)) FROM (SELECT subject_id, dek_ct FROM subject UNION ALL SELECT 'r'||subject_id, dek_ct FROM retained_copy) x WHERE subject_id LIKE '%customer:1'")
[ "$before" = "$after" ] || die "a wrapped subject key changed"
grep '"msg":"key custody"' "$W/primary.log" | grep -c '"outcome":"ok"' | grep -qx 2 || die "not two audited unwraps"
[ "$(grep -c '"msg":"kek check: opens rows' "$W/primary.log")" = 2 ] || die "not both KEKs checked against rows"
kms_audited "$W/primary.log"
echo "   both open what was written before; no wrapped subject key changed; each unwrap is on the daemon's log and the KMS's"

say "the KMS down for longer than a login to it lasts"
kms_pause
asked=$(grep -c '"msg":"key custody"' "$W/primary.log")
sleep 12 # the Vault login's token lives ten seconds
opens "$API" customer:1 "$A" "before the move"
C=$(seal customer:3 "while the KMS is down")
opens "$API" customer:3 "$C" "while the KMS is down"
D=$(seal customer:4 "held, then erased" ',"retention_class":"aml"')
"$W/artio-keyring" erase -subject customer:4 -reason test -evidence-dir "$W/evidence" >/dev/null || die "erasing during the outage"
gone="{\"subjects\":[\"customer:4\"],\"values\":[\"$D\"]}"
[ "$(status "$API" /v1/decrypt "$gone")" = 410 ] || die "an erased subject still opens"
"$W/artio-keyring" investigate -subject customer:4 -authority FIU -reference T-1 -evidence-dir "$W/evidence" >/dev/null || die "investigating during the outage"
opens "$API_STANDBY" customer:1 "$A" "before the move"
[ "$(grep -c '"msg":"key custody"' "$W/primary.log")" = "$asked" ] || die "the primary asked the KMS for something"
grep -q "did not answer" "$W/primary.log" "$W/standby.log" && die "a daemon tried the KMS"
echo "   the primary resolves, mints, retains, erases and investigates, and the standby resolves; neither asks the KMS for anything"
stop
refuses "opening the operational KEK version 1" primary 1 "${CUSTODY[@]}" "${RESTRICTED[@]}"
supervised() { # as systemd runs it: Restart=on-failure, RestartSec=5s
  trap 'kill "$child" 2>/dev/null; exit' TERM
  while :; do date +%s >> "$W/starts"; (primary 1 "${CUSTODY[@]}" "${RESTRICTED[@]}") & child=$!; wait "$child" && return; sleep 5; done
}
supervised & PIDS+=($!)
sleep 3 # it is asking the KMS; a failover elsewhere now signals it
pkill -HUP -f "$W/artio-keyringd -addr 127.0.0.1:$API " || die "nothing to signal"
sleep 2; [ "$(wc -l < "$W/starts")" -eq 1 ] || die "SIGHUP ended a daemon that was starting"
until [ "$(wc -l < "$W/starts" 2>/dev/null || echo 0)" -ge 2 ]; do sleep 1; done
kms_resume
for _ in $(seq 1 4); do curl -sf "http://127.0.0.1:$API/readyz" >/dev/null && break; ready_or_not "$API"; done
opens "$API" customer:1 "$A" "before the move"
awk 'NR > 4 && $1 - t[NR % 4] < 10 { exit 1 } { t[NR % 4] = $1 }' "$W/starts" || die "five starts in ten seconds: systemd gives up"
echo "   a daemon started during it tries for 45 seconds, exits, and is started again; it is up without anyone once the KMS is back"
stop; pkill -f "$W/artio-keyringd" || true

say "wrong files"
OP="$W/other" RES="$W/restricted1"; refuses "is not the KEK that wrapped them" primary 1 # hex files are checked as well
OP="$W/op1.wrapped" RES="$W/res1.wrapped"
OP="$W/kek1"; refuses "not a wrapped key" primary 1 "${CUSTODY[@]}" "${RESTRICTED[@]}"
OP="$W/op1.wrapped"; refuses "holds a wrapped KEK, and -kek-custody is file" primary 1
OP="$W/res1.wrapped"; refuses "wrapped for something else" primary 1 "${CUSTODY[@]}" "${RESTRICTED[@]}"
# Relabelled, so that only the cryptography can tell.
sed 's/\.restricted\./.operational./' "$W/res1.wrapped" > "$W/swapped"
OP="$W/swapped"; refuses "opening the operational KEK version 1" primary 1 -kek-custody "$KMS_NAME" -kms-key "$KMS_RES" "${RESTRICTED[@]}"
wrap operational 1 "$W/kek1" 11111111-2222-3333-4444-555555555555 | sed "s/11111111-2222-3333-4444-555555555555/$ID/" > "$W/othervault"
OP="$W/othervault"; refuses "opening the operational KEK version 1" primary 1 "${CUSTODY[@]}" "${RESTRICTED[@]}"
wrap operational 1 "$W/other" "$ID" > "$W/other.wrapped"
OP="$W/other.wrapped"; refuses "is not the KEK that wrapped them" primary 1 "${CUSTODY[@]}" "${RESTRICTED[@]}"
wrap restricted 1 "$W/other" "$ID" > "$W/other-res.wrapped"
OP="$W/op1.wrapped" RES="$W/other-res.wrapped"; refuses "is not the KEK that wrapped them" primary 1 "${CUSTODY[@]}" "${RESTRICTED[@]}"
RES="$W/res1.wrapped"
# The read-only vault's KMS identity cannot open the restricted KEK.
AS=standby; refuses "$KMS_DENIED" primary 1 "${CUSTODY[@]}" "${RESTRICTED[@]}"; AS=primary

say "the KMS key rolls over"
kms_rollover keyring-operational
(primary 1 "${CUSTODY[@]}" "${RESTRICTED[@]}") & PIDS+=($!); ready "$API"
stop
wrap operational 1 "$W/op1.wrapped" "$ID" -rewrap-kek > "$W/op1.again"
cmp -s "$W/op1.wrapped" "$W/op1.again" && die "wrapping again changed nothing"
OP="$W/op1.again"
(primary 1 "${CUSTODY[@]}" "${RESTRICTED[@]}") & PIDS+=($!); ready "$API"
opens "$API" customer:1 "$A" "before the move"
stop
echo "   the KEK opens as wrapped before the roll-over, and wrapped again after it"

say "a KEK rotation whose new KEKs never touch a disk in the clear"
wrap operational 2 <(openssl rand -hex 32) "$ID" > "$W/op2.wrapped"
wrap restricted 2 <(openssl rand -hex 32) "$ID" > "$W/res2.wrapped"
echo "1:$(cat "$W/op1.again")" > "$W/op.prior"
echo "1:$(cat "$W/res1.wrapped")" > "$W/res.prior"
OP="$W/op2.wrapped" RES="$W/res2.wrapped"
PRIOR=(ARTIO_KEYRING_KEK_PRIOR_FILE="$W/op.prior" ARTIO_KEYRING_KEK_RESTRICTED_PRIOR_FILE="$W/res.prior")
(primary 2 "${CUSTODY[@]}" "${RESTRICTED[@]}") & PIDS+=($!); ready "$API"
cat > "$W/approval.json" <<JSON
{"Request":{"From":1,"To":2},"Repository":"example/keyring-ops","PullRequest":1,"Requester":"alice",
 "Merged":true,"MergeCommit":"9f3ac40b9f3ac40b9f3ac40b9f3ac40b9f3ac40b",
 "Approvals":[{"Reviewer":"bob","Commit":"9f3ac40b9f3ac40b9f3ac40b9f3ac40b9f3ac40b"},
              {"Reviewer":"carol","Commit":"9f3ac40b9f3ac40b9f3ac40b9f3ac40b9f3ac40b"}]}
JSON
"$W/artio-keyring" rotate -from 1 -authorization "$W/approval.json" | sed 's/^/   /'
stop
PRIOR=(ARTIO_KEYRING_KEK_RESTRICTED_PRIOR_FILE="$W/res.prior") # the retained copy is still under it
(primary 2 "${CUSTODY[@]}" "${RESTRICTED[@]}") & PIDS+=($!); ready "$API"
opens "$API" customer:1 "$A" "before the move"
opens "$API" customer:3 "$C" "while the KMS is down"
echo "   everything opens with the operational KEK version 1 gone"


say "a failover while the KMS is down"
stop
(primary 2 "${CUSTODY[@]}" "${RESTRICTED[@]}") & PIDS+=($!); ready "$API"
(standby 2 "${CUSTODY[@]}") & PIDS+=($!); ready "$API_STANDBY"
kms_pause
docker stop -t 5 "$PRIMARY" >/dev/null
docker exec "$STANDBY" psql -U postgres -Atc 'SELECT pg_promote()' | grep -qx t || die "the standby was not promoted"
new='{"dataset":"d","subjects":["customer:9"],"values":["x"]}'
# The read-only daemon goes on as it was.
opens "$API_STANDBY" customer:1 "$A" "before the move"
[ "$(status "$API_STANDBY" /v1/encrypt "$new")" = 403 ] || die "a read-only daemon minted: $(cat "$W/answer")"
echo "   the read-only daemon still resolves; asked for a new key it says: $(sed -n 's/.*"error":"\([^"]*\)".*/\1/p' "$W/answer" | cut -c1-120)"
# The primary's daemon follows its database, with the KEKs it holds.
dsn "$PORT_STANDBY" > "$W/dsn"
kill -HUP "$(pgrep -f "$W/artio-keyringd -addr 127.0.0.1:$API " | head -1)"
for _ in $(seq 1 60); do grep -q 'SIGHUP: on the database' "$W/primary.log" && break; sleep 0.5; done
opens "$API" customer:1 "$A" "before the move"
opens "$API" customer:3 "$C" "while the KMS is down"
[ "$(status "$API" /v1/encrypt "$new")/$(grep -c standby "$W/answer")" = 503/1 ] || die "minting with no standby: $(cat "$W/answer")"
echo "   the primary's follows to the promoted database on SIGHUP and resolves; new keys wait for a standby, as after any failover, and not for the KMS"
stop
refuses "opening the operational KEK version 2" primary 2 "${CUSTODY[@]}" "${RESTRICTED[@]}"
kms_resume
refuses "ARTIO_KEYRING_KEK_RESTRICTED" standby 2 "${CUSTODY[@]}"
AS=standby; refuses "$KMS_DENIED" primary 2 "${CUSTODY[@]}" "${RESTRICTED[@]}"; AS=primary
(primary 2 "${CUSTODY[@]}" "${RESTRICTED[@]}") & PIDS+=($!); ready "$API"
opens "$API" customer:1 "$A" "before the move"
opens "$API" customer:3 "$C" "while the KMS is down"
[ "$(grep -c '"msg":"kek check: opens rows' "$W/primary.log")" = 2 ] || die "the promoted vault did not check both KEKs it has rows for"
echo "   on the promoted database a primary starts with the primary's KEKs and identity, and not with the standby's"

stop
# Its KEKs from before the rotation: rows are under version 2.
OP="$W/op1.again" RES="$W/res1.wrapped" PRIOR=()
refuses "above this vault's current version 1" primary 1 "${CUSTODY[@]}" "${RESTRICTED[@]}"

if grep -qF -e "$(cat "$W/kek1")" -e "$(cat "$W/restricted1")" "$W"/*.log; then
  die "a log holds a secret"
fi
say "passed"

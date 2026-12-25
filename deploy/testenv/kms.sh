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
KMS_KEYS=(keyring-operational keyring-restricted keyring-approver)
KMS_GRANTS=(
  "custodian keyring-operational create" "custodian keyring-restricted create"
  "approver keyring-approver create" "approver keyring-approver open"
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
BASE="$W/vault"; mkdir "$BASE"                            # the vault's key directory
SET=(-kek-set "$BASE/active/current")
HEX=("ARTIO_KEYRING_KEK_FILE=$W/kek1" "ARTIO_KEYRING_KEK_RESTRICTED_FILE=$W/restricted1")
identity() { # identity <name>: its environment as the directory a set takes
  local d="$W/id-$1"; [ -d "$d" ] || { mkdir "$d"; cp "$W/$1.env" "$d/kms.env"; }; echo "$d"; }
primary() { # primary <flag>...
  exec env ${ENV[@]+"${ENV[@]}"} ARTIO_KEYRING_DSN_FILE="$W/dsn" \
    "$W/artio-keyringd" -addr "127.0.0.1:$API" "${DEV[@]}" "$@" >"$W/primary.log" 2>&1
}
standby() { # standby <flag>...
  exec env ARTIO_KEYRING_DSN_FILE="$W/dsn-standby" \
    "$W/artio-keyringd" -addr "127.0.0.1:$API_STANDBY" "${DEV[@]}" "$@" >"$W/standby.log" 2>&1
}
ENV=()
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
key_set() { # key_set <command> <flag>...
  env ${ENV[@]+"${ENV[@]}"} ARTIO_KEYRING_DSN_FILE="$W/dsn" "$W/artio-keyringd" key-set "$@" 2>>"$W/key-set.log"; }
change() { # change <command> <flag>...: prepare, activate, tidy
  local d; d=$(key_set "$1" -base "$BASE" -dev-allow-unprotected-memory "${@:2}") && key_set activate -base "$BASE" -dev-allow-unprotected-memory -prepared "$d" &&
    key_set tidy -base "$BASE" -dev-allow-unprotected-memory; }
target() { printf '%s\n' -kms "$KMS_NAME" -kms-key "operational=$KMS_OP" -kms-key "restricted=$KMS_RES" \
  -identity "$(identity primary)" -custodian "$(identity custodian)" -approver "$APPROVER"; }
site() { # the read-only vault's set: the operational KEKs alone, and its own identity
  rm -rf "${W:?}/site"; cp -R "$BASE/active/current" "$W/site"; chmod -R u+w "$W/site"
  rm "$W"/site/restricted.*; cp "$(identity standby)/kms.env" "$W/site/identity/kms.env"; }

ARTIO_KEYRING_DSN_FILE="$W/dsn" "$W/artio-keyringd" -migrate >"$W/migrate.log" 2>&1 || die "applying the schema"
ID=$(sql 'SELECT vault_id FROM vault_state')

matches() { # matches [<hex file for the operational KEK>]: the set, and the hex files it was made from
  env "ARTIO_KEYRING_KEK_FILE=${1:-$W/kek1}" "${HEX[1]}" ARTIO_KEYRING_DSN_FILE="$W/dsn" \
    "$W/artio-keyringd" -match-hex-keks "${DEV[@]}" "${SET[@]}" 2>"$W/match.log"
}

say "a vault with hex KEK files, moved to the KMS"
ENV=("${HEX[@]}"); (primary) & PIDS+=($!); ready "$API"
A=$(seal customer:1 "before the move" ',"retention_class":"aml"')
before=$(sql "SELECT md5(string_agg(dek_ct::text, ',' ORDER BY subject_id)) FROM (SELECT subject_id, dek_ct FROM subject UNION ALL SELECT 'r'||subject_id, dek_ct FROM retained_copy) x")
[ "$(sql 'SELECT count(*) FROM retained_copy')" = 1 ] || die "no retained copy to check the restricted KEK by"
stop
APPROVER=$(key_set approver-new -kms "$KMS_NAME" -kms-key "$(kms_name keyring-approver)" -identity "$(identity approver)" -approver-key "$W/approver.key") || die "no approver"
TARGET=(); while IFS= read -r x; do TARGET+=("$x"); done < <(target)
change init "${TARGET[@]}" || die "making the key set"
ENV=()
(primary "${SET[@]}") & PIDS+=($!); ready "$API"
site
(standby -kek-set "$W/site") & PIDS+=($!); ready "$API_STANDBY"
matches | sed 's/^/   /' || die "the KEKs in the set were not matched with the hex ones"
matches "$W/other" >/dev/null && die "matched another KEK"
# A copy under a KEK that nobody has any more. What is here still matches, which is another answer.
sql "UPDATE retained_copy SET dek_version = 0 WHERE subject_id = 'customer:1'" >/dev/null
rc=0; matches > "$W/matched" || rc=$?
[ "$rc" = 3 ] && grep -q "restricted: 1 wrapped, each the same key" "$W/matched" && grep -q "1 rows under the restricted KEK version 0" "$W/match.log" || die "a KEK that rows need and is not here: $rc, $(cat "$W/match.log")"
rc=0; matches "$W/other" >/dev/null || rc=$?; [ "$rc" = 1 ] || die "another KEK, and one missing: $rc"
sql "UPDATE retained_copy SET dek_version = 1 WHERE subject_id = 'customer:1'" >/dev/null
check_keks() { ARTIO_KEYRING_DSN_FILE="$W/dsn" "$W/artio-keyringd" -check-keks "${DEV[@]}" -kek-set "$1" 2>"$W/check.log"; }
check_keks "$BASE/active/current" | sed 's/^/   /' || die "the vault's own identity does not open its KEKs"
check_keks "$W/site" >/dev/null && die "a set without the restricted KEK passed for the primary"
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
refuses "opening operational.1" primary "${SET[@]}"
supervised() { # as systemd runs it: Restart=on-failure, RestartSec=5s
  trap 'kill "$child" 2>/dev/null; exit' TERM
  while :; do date +%s >> "$W/starts"; (primary "${SET[@]}") & child=$!; wait "$child" && return; sleep 5; done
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
ENV=("ARTIO_KEYRING_KEK_FILE=$W/other" "${HEX[1]}"); refuses "is not the KEK that wrapped them" primary # hex files are checked as well
ENV=("${HEX[@]}"); refuses "come from one or the other" primary "${SET[@]}"
ENV=()
other() { rm -rf "${W:?}/wrong"; cp -R "$BASE/active/current" "$W/wrong"; chmod -R u+w "$W/wrong"; cd "$W/wrong"; }
(other; cp restricted.1 operational.1); refuses "wrapped for something else" primary -kek-set "$W/wrong"
# Relabelled, so that only the cryptography can tell.
(other; sed 's/\.restricted\./.operational./' restricted.1 > operational.1); refuses "opening operational.1" primary -kek-set "$W/wrong"
(other; echo junk > operational.1); refuses "not a wrapped key" primary -kek-set "$W/wrong"
(other; rm restricted.1); refuses "no restricted KEK" primary -kek-set "$W/wrong"
(other; sed -i.bak "s/$ID/11111111-2222-3333-4444-555555555555/" set.json); refuses "wrapped for something else" primary -kek-set "$W/wrong"
# Another KEK, well wrapped for this vault: the rows tell.
(BASE="$W/vault2"; mkdir "$BASE"; ENV=("ARTIO_KEYRING_KEK_FILE=$W/other" "${HEX[1]}"); change init "${TARGET[@]}") || die "a set of another KEK"
refuses "is not the KEK that wrapped them" primary -kek-set "$W/vault2/active/current"
# The read-only vault's KMS identity cannot open the restricted KEK.
(other; cp "$(identity standby)/kms.env" identity/kms.env); refuses "$KMS_DENIED" primary -kek-set "$W/wrong"

say "the KMS key rolls over"
kms_rollover keyring-operational
(primary "${SET[@]}") & PIDS+=($!); ready "$API"
stop
cp "$BASE/active/current/operational.1" "$W/op1.before"
change rewrap -custodian "$(identity custodian)" || die "wrapping again"
cmp -s "$W/op1.before" "$BASE/active/current/operational.1" && die "wrapping again changed nothing"
(primary "${SET[@]}") & PIDS+=($!); ready "$API"
opens "$API" customer:1 "$A" "before the move"
stop
echo "   the KEK opens as wrapped before the roll-over, and wrapped again after it"

say "a KEK rotation whose new KEKs never touch a disk in the clear"
cp -R "$BASE/active/current" "$W/before-rotation"
change add -kind operational -kind restricted -custodian "$(identity custodian)" || die "making the new KEKs"
(primary "${SET[@]}") & PIDS+=($!); ready "$API"
cat > "$W/approval.json" <<JSON
{"Request":{"From":1,"To":2},"Repository":"example/keyring-ops","PullRequest":1,"Requester":"alice",
 "Merged":true,"MergeCommit":"9f3ac40b9f3ac40b9f3ac40b9f3ac40b9f3ac40b",
 "Approvals":[{"Reviewer":"bob","Commit":"9f3ac40b9f3ac40b9f3ac40b9f3ac40b9f3ac40b"},
              {"Reviewer":"carol","Commit":"9f3ac40b9f3ac40b9f3ac40b9f3ac40b9f3ac40b"}]}
JSON
change remove -key operational.1 && die "removed a KEK that rows are under"
grep -q "rows of the vault still need operational.1" "$W/key-set.log" || die "refused to remove it for another reason"
"$W/artio-keyring" rotate -from 1 -authorization "$W/approval.json" > "$W/rotated" || die "the rotation"
sed 's/^/   /' "$W/rotated"; grep -q "KEEP the restricted KEK version 1: 2 retained copies" "$W/rotated" || die "it does not say that the restricted KEK is still needed"
stop
change remove -key operational.1 || die "removing the old KEK"
# The restricted one is another matter: two copies are under it, one of customer:4, erased since.
change remove -key restricted.1 && die "removed the KEK of a retained copy"
grep -q "rows of the vault still need restricted.1" "$W/key-set.log" || die "refused to remove it for another reason"
(other; rm restricted.1)
check_keks "$W/wrong" >/dev/null && die "a vault without the KEK of a retained copy passes the check"
grep -q '"msg":"kek check: MISSING.*"version":1,"rows":2' "$W/check.log" || die "the check does not name it: $(cat "$W/check.log")"
# It starts all the same, as what is lost is lost already, and says so.
(primary -kek-set "$W/wrong") & PIDS+=($!); ready "$API"
grep -q 'kek check: MISSING' "$W/primary.log" || die "a start without the KEK of a retained copy says nothing"
curl -s "http://127.0.0.1:$API/readyz" | grep -q "a KEK is missing: see the log" || die "nor does the health answer"
stop
(primary "${SET[@]}") & PIDS+=($!); ready "$API"
opens "$API" customer:1 "$A" "before the move"
opens "$API" customer:3 "$C" "while the KMS is down"
echo "   everything opens with the operational KEK version 1 gone"
"$W/artio-keyring" rotate -kind restricted -from 1 -authorization "$W/approval.json" 2>"$W/refused" && die "the operational KEK's approval rotated the restricted one"
grep -q "/restricted" "$W/refused" || die "refused for another reason: $(cat "$W/refused")"
sed 's|"Request":{|"Request":{"Vault":"/restricted",|' "$W/approval.json" > "$W/approval-restricted.json"
# One copy is damaged: the other one moves, and the KEK stays.
damage() { sql "UPDATE retained_copy SET dek_ct = set_byte(dek_ct, 20, get_byte(dek_ct, 20) # 1) WHERE subject_id = 'customer:1'" >/dev/null; }
damage
"$W/artio-keyring" rotate -kind restricted -from 1 -authorization "$W/approval-restricted.json" > "$W/rotated" 2>&1 && die "a copy that does not open, and the rotation says it is through"
grep -q "1 keys (1 total), 1 still on version 1" "$W/rotated" && grep -q "1 retained copies do not open under version 1" "$W/rotated" &&
  grep -q "KEEP the restricted KEK version 1" "$W/rotated" || die "a damaged copy: $(cat "$W/rotated")"
damage # back to what it was
"$W/artio-keyring" rotate -kind restricted -from 1 -authorization "$W/approval-restricted.json" > "$W/rotated" || die "rotating the retained copies"
sed 's/^/   /' "$W/rotated"; grep -q "no row is under the restricted KEK version 1" "$W/rotated" || die "it does not say that they are through"
stop
change remove -key restricted.1 || die "removing the old restricted KEK"
(primary "${SET[@]}") & PIDS+=($!); ready "$API"
"$W/artio-keyring" investigate -subject customer:4 -authority FIU -reference T-2 -evidence-dir "$W/evidence" >/dev/null || die "the retained copy does not open without the KEK it was first under"
echo "   the copy of an erased person opens with the restricted KEK version 1 gone"

say "a failover while the KMS is down"
stop
site
(primary "${SET[@]}") & PIDS+=($!); ready "$API"
(standby -kek-set "$W/site") & PIDS+=($!); ready "$API_STANDBY"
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
refuses "opening operational.2" primary "${SET[@]}"
kms_resume
refuses "no restricted KEK" standby -kek-set "$W/site"
(primary "${SET[@]}") & PIDS+=($!); ready "$API"
opens "$API" customer:1 "$A" "before the move"
opens "$API" customer:3 "$C" "while the KMS is down"
[ "$(grep -c '"msg":"kek check: opens rows' "$W/primary.log")" = 2 ] || die "the promoted vault did not check both KEKs it has rows for"
echo "   on the promoted database a primary starts with the primary's KEKs and identity, and not with the standby's"

stop
# Its set from before the rotation: rows are under version 2.
refuses "above this vault's current version 1" primary -kek-set "$W/before-rotation"

if grep -qF -e "$(cat "$W/kek1")" -e "$(cat "$W/restricted1")" "$W"/*.log; then
  die "a log holds a secret"
fi
say "passed"

#!/usr/bin/env bash
# A vault moved from one real KMS to another, with the approval of the one it leaves.
#
#   make dr-up test-kms-switch                          # Vault to a second Vault, the same key names
#   make dr-up test-kms-switch FROM=vault TO=ranger-kms
#   make dr-up test-kms-switch FROM=ranger-kms TO=vault
#
# What decides is tested in kms/set with KMSs in memory. This is the daemon and two real
# ones: who may approve, both kept through a rotation, the new KMS destroyed and the way
# back from an operator's copy, and the old one retired and gone.
set -euo pipefail
cd "$(dirname "$0")/../.."

FROM=${FROM:-vault} TO=${TO:-vault}
PRIMARY=${PRIMARY:-artio-keyring-pg-primary}
PORT=${PORT:-5456}
API=${API:-18592}

W=$(mktemp -d)
umask 077
PID=""
stop() { [ -z "$PID" ] || kill "$PID" 2>/dev/null || true; wait 2>/dev/null || true; PID=""; }
die() { echo "FAIL $*" >&2; for f in "$W"/*.log; do echo "-- $f"; tail -n 12 "$f"; done >&2 || true; exit 1; }
say() { printf '\n== %s\n' "$*"; }
# shellcheck disable=SC2034 # read by kms/testenv
KMS_KEYS=(keyring-operational keyring-restricted keyring-approver)
# shellcheck disable=SC2034
KMS_GRANTS=(
  "custodian keyring-operational create" "custodian keyring-restricted create"
  "primary keyring-operational open" "primary keyring-restricted open"
  "approver keyring-approver create" "approver keyring-approver open"
)
kms() { # kms <a|b> <function of kms/testenv> <argument>...
  local side=$1 file=$FROM; shift
  [ "$side" = a ] || file=$TO
  (
    W=$W/$side; mkdir -p "$W"
    # shellcheck disable=SC2030
    export VAULT="artio-kms-switch-$side" LOCALKMS="artio-kms-switch-$side-aws" VAULT_PORT=18604
    [ "$side" = a ] || VAULT_PORT=18605
    # shellcheck disable=SC1090
    . "kms/testenv/$file.sh"
    if [ "$1" = var ]; then printf '%s\n' "${!2}"; else "$@"; fi
  )
}
trap 'stop; kms a kms_stop; kms b kms_stop; docker exec "$PRIMARY" dropdb -U postgres --if-exists --force "${DB:-none}" >/dev/null 2>&1 || true; rm -rf "$W"' EXIT

(cd keyvault && go build -o "$W/artio-keyringd" ./cmd/artio-keyringd)
DB="switch_$(date +%s)"
docker exec "$PRIMARY" createdb -U postgres "$DB"
echo "postgres://postgres:dev@127.0.0.1:$PORT/$DB?sslmode=disable&pool_max_conns=8" > "$W/dsn"
for s in kek restricted token capability; do openssl rand -hex 32 > "$W/$s"; done
export ARTIO_KEYRING_API_TOKEN_FILE="$W/token" ARTIO_KEYRING_RESTRICTED_CAPABILITY_FILE="$W/capability" ARTIO_KEYRING_DSN_FILE="$W/dsn"
export ARTIO_ALLOW_LOOPBACK_HTTP=1 # a cloud simulated here is on a loopback address
DEV=(-dev-allow-plaintext -dev-allow-unprotected-memory)
BASE=$W/vault; mkdir "$BASE"

identity() { # identity <a|b> <name>: its environment as the directory a set takes
  local d="$W/$1/id-$2"; [ -d "$d" ] || { mkdir "$d"; cp "$W/$1/$2.env" "$d/kms.env"; }; echo "$d"; }
key_set() { "$W/artio-keyringd" key-set "$@" 2>>"$W/key-set.log"; }
prepared() { # prepared <command> <flag>...
  local d; d=$(key_set "$1" -base "$BASE" -dev-allow-unprotected-memory "${@:2}") || return 1
  key_set activate -base "$BASE" -dev-allow-unprotected-memory -prepared "$d" && key_set tidy -base "$BASE" -dev-allow-unprotected-memory; }
approver() { # approver <a|b>: a new one, and TARGET_<side>
  local n; n=$(kms "$1" var KMS_NAME); rm -f "$W/approver-$1.key"
  key_set approver-new -kms "$n" -kms-key "$(kms "$1" kms_name keyring-approver)" -identity "$(identity "$1" approver)" \
    -approver-key "$W/approver-$1.key" > "$W/approver-$1.pub" || die "no approver at $1"
}
target() { # target <a|b>: into TARGET
  TARGET=(-kms "$(kms "$1" var KMS_NAME)" -kms-key "operational=$(kms "$1" kms_name keyring-operational)"
    -kms-key "restricted=$(kms "$1" kms_name keyring-restricted)" -identity "$(identity "$1" primary)"
    -custodian "$(identity "$1" custodian)" -approver "$(cat "$W/approver-$1.pub")"); }
approve() { # approve <a|b> <request> [<identity>]
  echo yes | key_set approve -kms "$(kms "$1" var KMS_NAME)" -kms-key "$(kms "$1" kms_name keyring-approver)" \
    -identity "$(identity "$1" "${3:-approver}")" -approver-key "$W/approver-$1.key" -request "$2"; }

start() { # start [<directory>]
  "$W/artio-keyringd" -addr "127.0.0.1:$API" "${DEV[@]}" -kek-set "${1:-$BASE}/active/current" >"$W/primary.log" 2>&1 & PID=$!
  for _ in $(seq 1 60); do curl -sf "http://127.0.0.1:$API/readyz" >/dev/null && return; kill -0 "$PID" 2>/dev/null || break; sleep 0.5; done
  die "the daemon is not ready"
}
post() { curl -s --fail-with-body "http://127.0.0.1:$API$1" -H "authorization: Bearer $(cat "$W/token")" \
  -H "x-restricted-capability: $(cat "$W/capability")" -H 'content-type: application/json' -d "$2"; }
N=0 SEALED=()
seal() { # one more subject, held under a retention class, so that both KEKs are used
  local got; N=$((N + 1))
  got=$(post /v1/encrypt "{\"dataset\":\"d\",\"subjects\":[\"customer:$N\"],\"values\":[\"value $N\"],\"retention_class\":\"aml\"}") || die "nothing sealed: $got"
  SEALED+=("$(sed -n 's/.*"values":\["\([^"]*\)".*/\1/p' <<<"$got")"); }
all_open() { # all_open <when>
  local i; for i in $(seq 1 "$N"); do
    post /v1/decrypt "{\"subjects\":[\"customer:$i\"],\"values\":[\"${SEALED[$((i - 1))]}\"]}" | grep -qF "\"value $i\"" || die "$1: customer:$i does not open"
  done
  seal; echo "   $1: $N subjects open, and a new one was taken"; }
fails() { # fails <words> <command>...
  local want=$1; shift; : > "$W/key-set.log"
  "$@" >/dev/null && die "went through, and should say: $want"
  grep -qF -- "$want" "$W/key-set.log" || die "refused without saying '$want'"
  echo "   refused: $want"; }

say "two KMSs: $FROM and $TO"
kms a kms_start; kms b kms_start
"$W/artio-keyringd" -migrate >"$W/migrate.log" 2>&1 || die "applying the schema"
approver a; approver b
target a; A=("${TARGET[@]}"); target b; B=("${TARGET[@]}")
ARTIO_KEYRING_KEK_FILE="$W/kek" ARTIO_KEYRING_KEK_RESTRICTED_FILE="$W/restricted" prepared init "${A[@]}" || die "the first set"
rm "$W/kek" "$W/restricted" # from here the KMS alone has them
start; seal; all_open "on $FROM"

say "who may move it"
fails "the hex files they came from" key_set request-switch -base "$BASE" -dev-allow-unprotected-memory "${B[@]}"
key_set forgotten -base "$BASE" -dev-allow-unprotected-memory || die "recording that the hex files are gone"
key_set request-switch -base "$BASE" -dev-allow-unprotected-memory "${B[@]}" > "$W/request" || die "no request"
fails "not an approval" prepared switch "${B[@]}" -approval "$W/request"
fails "the approver's key" approve a "$W/request" primary
fails "the approver's key" approve a "$W/request" custodian
fails "this request is for the approver" approve b "$W/request"
approve a "$W/request" > "$W/approval" || die "the approver could not approve"
sed 's/^/   /' <<<"$(grep -A28 '^MOVE' "$W/key-set.log" | tail -n 29)"
all_open "nothing has changed"

say "moved to $TO"
kms b kms_pause
fails "did not answer" prepared switch "${B[@]}" -approval "$W/approval"
kms b kms_resume
all_open "after a switch that failed"
prepared switch "${B[@]}" -approval "$W/approval" || die "the switch"
all_open "before the restart, with the keys it holds"
stop; start; all_open "on $TO"
fails "a third one is refused" key_set request-switch -base "$BASE" -dev-allow-unprotected-memory "${A[@]}"
key_set check -base "$BASE" -dev-allow-unprotected-memory | sed 's/^/   /' || die "check"

say "a rotation, with both kept"
kms a kms_pause
fails "possible again when that KMS answers" prepared add -kind operational -custodian "$(identity b custodian)" -previous-custodian "$(identity a custodian)"
key_set check -base "$BASE" -dev-allow-unprotected-memory | grep -q "previous: WARNING" || die "check does not say that the previous KMS is down"
stop; start; all_open "with $FROM down, restarted"
kms a kms_resume
prepared add -kind operational -custodian "$(identity b custodian)" -previous-custodian "$(identity a custodian)" || die "the rotation"
stop; start; all_open "with a new KEK"
cp -R "$BASE" "$W/copy" # what the operator keeps

say "$TO is destroyed, and the vault host with it"
stop; kms b kms_stop
"$W/artio-keyringd" -addr "127.0.0.1:$API" "${DEV[@]}" -kek-set "$BASE/active/current" >"$W/primary.log" 2>&1 && die "started without its KMS"
grep -q "the vault can go back to it" "$W/primary.log" || die "the refusal does not name the way back"
rm -rf "${BASE:?}"; cp -R "$W/copy" "$BASE"
prepared back || die "the way back"
start; all_open "back on $FROM, from the copy"
prepared add -kind restricted -custodian "$(identity a custodian)" || die "a rotation after the way back" # B holds nobody up

say "moved again, and $FROM retired and gone"
rm -rf "$W/b"; kms b kms_start; approver b; target b; B=("${TARGET[@]}")
key_set request-switch -base "$BASE" -dev-allow-unprotected-memory "${B[@]}" > "$W/request" && approve a "$W/request" > "$W/approval" || die "no approval"
prepared switch "${B[@]}" -approval "$W/approval" || die "the second switch"
key_set request-retire -base "$BASE" -dev-allow-unprotected-memory > "$W/request" || die "no request to retire"
fails "this request is for the approver" approve b "$W/request"
approve a "$W/request" > "$W/approval" || die "the approver could not retire"
prepared retire -approval "$W/approval" || die "retiring"
stop; kms a kms_stop
start; all_open "with $FROM retired and gone"
fails "no previous set" prepared back
prepared add -kind operational -custodian "$(identity b custodian)" || die "a rotation after the retirement"
stop; start; all_open "and with a new KEK"
key_set status -base "$BASE" -dev-allow-unprotected-memory | sed 's/^/   /'
say "passed"

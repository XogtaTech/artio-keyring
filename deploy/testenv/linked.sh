#!/usr/bin/env bash
# A linked person, read and erased, through the programs an estate runs: the
# daemon on the primary, a read-only daemon on the standby, and the CLI.
#
#   make dr-up test-linked
#
# On Linux the daemon locks its memory, so run it with `ulimit -l unlimited`.
#
# Values are written before a link, after it and after a second link, with a
# KEK rotation in between. Every one must open by every name of the person on
# both daemons, and none by any name once the person is erased. The demo and
# the CI of the platform never linked anyone, which is how v1.6.4 shipped
# unable to read a linked person back.
set -euo pipefail
cd "$(dirname "$0")/../.."

PRIMARY=${PRIMARY:-artio-keyring-pg-primary}
PORT=${PORT:-5456}
PORT_STANDBY=${PORT_STANDBY:-5457}
API=${API:-18590}
API_STANDBY=${API_STANDBY:-18591}

W=$(mktemp -d)
umask 077
PIDS=()
stop() { [ ${#PIDS[@]} -eq 0 ] || kill "${PIDS[@]}" 2>/dev/null || true; wait 2>/dev/null || true; PIDS=(); }
trap 'stop; docker exec "$PRIMARY" dropdb -U postgres --if-exists --force "${DB:-none}" >/dev/null 2>&1; rm -rf "$W"' EXIT
die() { echo "FAIL $*" >&2; for f in "$W"/*.log; do echo "-- $f"; tail -n 20 "$f"; done >&2 || true; exit 1; }
say() { printf '\n== %s\n' "$*"; }

(cd keyvault && go build -o "$W/artio-keyringd" ./cmd/artio-keyringd)
(cd custodian && go build -o "$W/artio-keyring" ./cmd/artio-keyring)

# A database of its own, since the KEKs are new each run.
RUN=$(date +%s)
DB="linked_$RUN"
docker exec "$PRIMARY" createdb -U postgres "$DB"
db() { echo "postgres://postgres:dev@127.0.0.1:$1/$DB?sslmode=disable&pool_max_conns=8"; }
db "$PORT" > "$W/dsn"; db "$PORT_STANDBY" > "$W/dsn-standby"
for s in kek1 kek2 restricted token capability; do openssl rand -hex 32 > "$W/$s"; done

export ARTIO_KEYRING_API_TOKEN_FILE="$W/token" ARTIO_KEYRING_RESTRICTED_CAPABILITY_FILE="$W/capability"
export ARTIO_KEYRING_URI="http://127.0.0.1:$API" ARTIO_ALLOW_LOOPBACK_HTTP=1

serve() { # serve <kek file> <kek version> [prior file]: both daemons
  stop
  local prior=()
  if [ -n "${3:-}" ]; then
    echo "1:$(cat "$3")" > "$W/prior"
    prior=(ARTIO_KEYRING_KEK_PRIOR_FILE="$W/prior")
  fi
  env ${prior[@]+"${prior[@]}"} ARTIO_KEYRING_KEK_FILE="$1" ARTIO_KEYRING_KEK_RESTRICTED_FILE="$W/restricted" \
    ARTIO_KEYRING_DSN_FILE="$W/dsn" "$W/artio-keyringd" -addr "127.0.0.1:$API" -kek-version "$2" \
    -dev-allow-plaintext -dev-allow-unprotected-memory >"$W/primary.log" 2>&1 & PIDS+=($!)
  ready "$API"
  env ${prior[@]+"${prior[@]}"} ARTIO_KEYRING_KEK_FILE="$1" \
    ARTIO_KEYRING_DSN_FILE="$W/dsn-standby" "$W/artio-keyringd" -addr "127.0.0.1:$API_STANDBY" -kek-version "$2" \
    -dev-allow-plaintext -dev-allow-unprotected-memory >"$W/standby.log" 2>&1 & PIDS+=($!)
  ready "$API_STANDBY"
}
ready() {
  for _ in $(seq 1 60); do curl -sf "http://127.0.0.1:$1/readyz" >/dev/null && return; sleep 0.5; done
  die "the daemon on :$1 is not ready"
}
post() { # post <port> <path> <body>: the answer, then its status on a line of its own
  curl -s -w '\n%{http_code}' "http://127.0.0.1:$1$2" -H "authorization: Bearer $(cat "$W/token")" \
    -H "x-restricted-capability: $(cat "$W/capability")" -H 'content-type: application/json' -d "$3"
}

A=mainframe:400; B=patient:1234; M1=MC:70400; M2=MC:80500
EVERYONE=("$A" "$B" "$M1" "$M2")
VALUES=(); PLAINS=()
seal() { # seal <subject> <plain>
  local out; out=$(post "$API" /v1/encrypt "{\"dataset\":\"d\",\"subjects\":[\"$1\"],\"values\":[\"$2\"]}")
  [ "${out##*$'\n'}" = 200 ] || die "encrypting $2: $out"
  VALUES+=("$(sed -n 's/.*"values":\["\([^"]*\)".*/\1/p' <<<"$out")"); PLAINS+=("$2")
  echo "   $2"
}
link() { "$W/artio-keyring" link -subject "$1" -master "$2" -authority MDM -reference M-1 -evidence-dir "$W/evidence" | sed 's/^/   /'; }
expect() { # expect <status>: every value by every name on both daemons
  local n=0 port name i out
  for port in "$API" "$API_STANDBY"; do
    for name in "${EVERYONE[@]}"; do
      for i in "${!VALUES[@]}"; do
        for _ in $(seq 1 40); do # the standby replays a moment later
          out=$(post "$port" /v1/decrypt "{\"subjects\":[\"$name\"],\"values\":[\"${VALUES[$i]}\"]}")
          [ "${out##*$'\n'}" = "$1" ] && break
          [ "$port" = "$API" ] && break
          sleep 0.25
        done
        [ "${out##*$'\n'}" = "$1" ] || die "'${PLAINS[$i]}' read as $name on :$port: $out, want $1"
        if [ "$1" = 200 ]; then
          grep -qF "\"${PLAINS[$i]}\"" <<<"$out" || die "'${PLAINS[$i]}' read as $name on :$port came back as $out"
        fi
        n=$((n + 1))
      done
    done
  done
  echo "   $n reads, all $1"
}

ARTIO_KEYRING_DSN_FILE="$W/dsn" "$W/artio-keyringd" -migrate -dev-allow-plaintext >"$W/migrate.log" 2>&1 || die "applying the schema"

say "two source identifiers, linked in steps"
serve "$W/kek1" 1
seal "$A" "a before the link"
seal "$B" "b before the link"
link "$A" "$M1"
seal "$A" "a after the link"
link "$M1" "$M2"
link "$B" "$M1"
seal "$B" "b after both links"
expect 200

say "a KEK rotation, and the old KEK gone"
serve "$W/kek2" 2 "$W/kek1"
cat > "$W/approval.json" <<JSON
{"Request":{"From":1,"To":2},"Repository":"example/keyring-ops","PullRequest":1,"Requester":"alice",
 "Merged":true,"MergeCommit":"9f3ac40b9f3ac40b9f3ac40b9f3ac40b9f3ac40b",
 "Approvals":[{"Reviewer":"bob","Commit":"9f3ac40b9f3ac40b9f3ac40b9f3ac40b9f3ac40b"},
              {"Reviewer":"carol","Commit":"9f3ac40b9f3ac40b9f3ac40b9f3ac40b9f3ac40b"}]}
JSON
"$W/artio-keyring" rotate -from 1 -authorization "$W/approval.json" | sed 's/^/   /'
serve "$W/kek2" 2
expect 200

say "erased by one name"
"$W/artio-keyring" erase -subject "$B" -reason "DSR-$RUN" -evidence-dir "$W/evidence" | sed "s|$W/||; s/^/   /"
expect 410

say "passed"

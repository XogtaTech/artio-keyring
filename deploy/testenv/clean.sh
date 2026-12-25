#!/usr/bin/env bash
# artio-keyringd clean on a real pair, with a program of its own on each side: what is left of
# erased keys goes from the files and the log of both, and the evidence says so. Whether it is
# true is looked at from outside, byte by byte, with the wrapped keys themselves.
#
#   make dr-up test-clean            IMAGE=postgres:18-alpine for the other version
set -euo pipefail
cd "$(dirname "$0")/../.."
PRIMARY=${PRIMARY:-artio-keyring-pg-primary} STANDBY=${STANDBY:-artio-keyring-pg-standby} PORT=${PORT:-5456} API=${API:-18093}
DATA=/var/lib/postgresql/data CONF=/run/artio-keyring-clean/postgresql.conf
W=$(mktemp -d); PID=""
trap '[ -z "$PID" ] || kill "$PID" 2>/dev/null; docker exec -e PGOPTIONS="-c synchronous_commit=local" "$PRIMARY" dropdb -U postgres --if-exists --force "$DB" >/dev/null 2>&1 || true; docker exec -e PGOPTIONS="-c synchronous_commit=local" "$PRIMARY" dropuser -U postgres --if-exists "$DB" >/dev/null 2>&1 || true; rm -rf "$W"' EXIT
say() { printf '\n== %s\n' "$*"; }
die() { echo "FAIL $*" >&2; tail -n 25 "$W/primary.log" "$W/standby.log" 2>/dev/null | cut -c1-400 >&2; exit 1; }
DB="clean_$(date +%s)"
q() { docker exec "$PRIMARY" psql -U postgres -d "$DB" -qAtX -v ON_ERROR_STOP=1 -c "$1"; }
r() { docker exec "$STANDBY" psql -U postgres -d "$DB" -qAtX -c "$1"; }

say "the vault"
arch=$(docker exec "$PRIMARY" uname -m); case $arch in aarch64 ) arch=arm64 ;; x86_64 ) arch=amd64 ;; esac
(cd keyvault && go build -o "$W/artio-keyringd" ./cmd/artio-keyringd && (cd ../custodian && go build -o "$W/artio-keyring" ./cmd/artio-keyring) && CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -o "$W/clean" ./cmd/artio-keyringd)
docker exec "$PRIMARY" createdb -U postgres "$DB"
echo "postgres://postgres:dev@127.0.0.1:$PORT/$DB?sslmode=disable&pool_max_conns=8" >"$W/dsn"
for s in kek restricted token capability; do openssl rand -hex 32 >"$W/$s"; done
chmod 600 "$W"/*; chmod 700 "$W/artio-keyringd" "$W/artio-keyring" "$W/clean"
export ARTIO_KEYRING_DSN_FILE="$W/dsn" ARTIO_KEYRING_KEK_FILE="$W/kek" ARTIO_KEYRING_KEK_RESTRICTED_FILE="$W/restricted" \
  ARTIO_KEYRING_API_TOKEN_FILE="$W/token" ARTIO_KEYRING_RESTRICTED_CAPABILITY_FILE="$W/capability"
"$W/artio-keyringd" -migrate >"$W/migrate.log" 2>&1 || { cat "$W/migrate.log"; die "applying the schema"; }
start() {
  "$W/artio-keyringd" -addr "127.0.0.1:$API" -dev-allow-plaintext -dev-allow-unprotected-memory "$@" >"$W/daemon.log" 2>&1 & PID=$!
  for _ in $(seq 60); do curl -sf "http://127.0.0.1:$API/readyz" >/dev/null && return; kill -0 "$PID" 2>/dev/null || break; sleep 0.5; done
  cat "$W/daemon.log"; die "the daemon is not ready"
}
stop() { kill "$PID"; wait "$PID" 2>/dev/null || true; PID=""; }
post() { curl -s --fail-with-body "http://127.0.0.1:$API$1" -H "authorization: Bearer $(cat "$W/token")" -H "x-restricted-capability: $(cat "$W/capability")" -H 'content-type: application/json' -d "$2"; }
people() { # people <from> <to> [<retention class>]
  python3 -c "
import json, sys
s = ['customer:%06d' % i for i in range($1, $2)]
print(json.dumps({'dataset': 'd', 'subjects': s, 'values': ['v'] * len(s), **({'retention_class': '${3:-}'} if '${3:-}' else {})}))" >"$W/body"
  post /v1/encrypt "@$W/body" >/dev/null || die "minting"; }
erase() { # erase <number>...: again for a while, as it is paused until a standby that came back has applied something
  local i n; for i in "$@"; do
    for n in $(seq 20); do post /v1/erase "{\"subject\":\"$(printf 'customer:%06d' "$i")\",\"reason\":\"test\"}" >"$W/erased" && break; [ "$n" -lt 20 ] || die "erasing $i: $(cat "$W/erased")"; sleep 1; done
  done; }

# Both servers: the file for the log's settings, the program, and a login that may answer.
docker exec "$PRIMARY" psql -U postgres -qc "CREATE ROLE $DB LOGIN PASSWORD 'answers' CONNECTION LIMIT 2"
q "GRANT EXECUTE ON FUNCTION clean_answered(bigint, int, text, text, pg_lsn, jsonb) TO $DB"
for c in "$PRIMARY" "$STANDBY"; do
  docker exec -u root "$c" sh -c "mkdir -p /run/artio-keyring-clean && chown postgres /run/artio-keyring-clean && rm -f $CONF
    grep -q artio-keyring-clean $DATA/postgresql.conf || printf \"wal_compression = off\nwal_keep_size = 512MB\nmin_wal_size = 512MB\ninclude_if_exists = '$CONF'\n\" >>$DATA/postgresql.conf"
  docker cp -q "$W/clean" "$c:/usr/local/bin/keyring-clean"
  docker exec "$c" psql -U postgres -qAtc "SELECT pg_reload_conf()" >/dev/null
done
echo "postgres://$DB:answers@$PRIMARY:5432/$DB?sslmode=disable" >"$W/answer"
docker cp -q "$W/answer" "$STANDBY:/tmp/answer"; docker exec -u root "$STANDBY" sh -c 'chown postgres /tmp/answer; chmod 600 /tmp/answer'

side() { docker exec -u postgres "$1" keyring-clean clean -data-dir $DATA -local "host=/var/run/postgresql user=postgres dbname=$DB" -primary-dsn-file /tmp/answer -settings $CONF "${@:2}"; }
clean() { # clean [<flag>...]: both sides; its exit is the primary's
  local rc=0
  side "$STANDBY" -wait-run 60s >"$W/standby.log" 2>&1 & local other=$!
  sleep 1; side "$PRIMARY" "$@" >"$W/primary.log" 2>&1 || rc=$?
  wait $other || { [ $rc != 0 ] || die "the standby's side ended with a failure"; }
  for c in "$PRIMARY" "$STANDBY"; do
    ! docker exec "$c" test -e $CONF || die "$c keeps the settings for the log"
    [ "$(docker exec "$c" psql -U postgres -qAtc 'SHOW wal_keep_size')" = 512MB ] || die "$c does not keep its log"
  done
  return $rc
}
why() { sed -n 's/.*"why":"\([^"]*\)".*/\1/p' "$W/primary.log" | tail -n 1; }
pends() { # pends <what> <words>
  local rc=0; clean "${@:3}" || rc=$?
  [ $rc = 3 ] && why | grep -q -- "$2" || die "$1: exit $rc, $(why)"
  echo "   pending: $(why | cut -c1-190)"; }
cleans() { clean "${@:2}" || die "$1: $(why)"; }

# The wrapped keys themselves, before they are erased, for a look from outside.
remember() { q "SELECT encode(dek_ct, 'hex') FROM $1 WHERE dek_ct IS NOT NULL AND subject_id IN ($2)" >"$W/keys"; [ -s "$W/keys" ] || die "no keys to look for"; }
look() { # look <when> <wanted>: from the files of each side as they are
  local c got; docker exec "$PRIMARY" psql -U postgres -qc CHECKPOINT; sleep 1; docker exec "$STANDBY" psql -U postgres -qc CHECKPOINT
  for c in "$PRIMARY" "$STANDBY"; do
    rm -rf "${W:?}/data"; mkdir "$W/data"; docker exec -u root "$c" tar -C $DATA -cf - . 2>/dev/null | tar -C "$W/data" -xf - 2>/dev/null || true
    got=$("$W/look" "$W/data" "$W/keys"); echo "   $1, ${c##*-}: $got"
    [ "$2" = any ] || [ "$got" = "$2" ] || die "$1: on ${c##*-} there are $got"
  done; }
cat >"$W/look.go" <<'G'
package main

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

func main() {
	want := map[[23]byte]int{}
	f, _ := os.Open(os.Args[2])
	for s, n := bufio.NewScanner(f), 0; s.Scan(); n++ {
		k, _ := hex.DecodeString(s.Text())
		for i := 0; i+23 <= len(k); i++ {
			want[[23]byte(k[i:])] = n
		}
	}
	seen := map[bool]map[int]bool{true: {}, false: {}}
	_ = filepath.WalkDir(os.Args[1], func(p string, d fs.DirEntry, _ error) error {
		if c, err := os.ReadFile(p); err == nil {
			for i := 0; i+23 <= len(c); i++ {
				if n, ok := want[[23]byte(c[i:])]; ok {
					seen[strings.Contains(p, "pg_wal")][n] = true
				}
			}
		}
		return nil
	})
	fmt.Printf("%d in the files, %d in the log\n", len(seen[false]), len(seen[true]))
}
G
go build -o "$W/look" "$W/look.go"
NONE="0 in the files, 0 in the log"
gone() { [ "$(q "SELECT count(*) FROM erasure_event WHERE live_store_gone_at IS NULL") $(q "SELECT count(*) FROM erased_note")" = "0 0" ] || die "$1: $(q "SELECT count(*) FROM erasure_event WHERE live_store_gone_at IS NULL") erasures wait, $(q "SELECT count(*) FROM erased_note") notes stay"; }
some() { local i out=""; for i in "$@"; do out="$out,'$(printf 'customer:%06d' "$i")'"; done; echo "${out#,}"; }

start; people 0 20000; people 20000 24000 aml
for c in "$PRIMARY" "$STANDBY"; do docker exec "$c" psql -U postgres -qc CHECKPOINT; done # so that it is in the files too
say "a copy that is there is not made anew at each load"
was=$(q "SELECT md5(string_agg(dek_ct::text, ',' ORDER BY subject_id)) FROM retained_copy"); people 20000 24000 aml
[ "$was" = "$(q "SELECT md5(string_agg(dek_ct::text, ',' ORDER BY subject_id)) FROM retained_copy")" ] || die "a load made the retained copies anew"

say "erased, and gone from both sides"
ids=(5 77 5000 5001 5002 9999 12345 19999 20001 23999)
remember subject "$(some "${ids[@]}")"; erase "${ids[@]}"
look "erased" any; cleans "the first run"; look "after the run" "$NONE"; gone "the first run"
[ "$(r "SELECT count(*) FROM erasure_event WHERE live_store_gone_at IS NOT NULL")" = 10 ] || die "the standby does not have the evidence"
cleans "a run with nothing to do"; [ "$(q "SELECT why FROM clean_run ORDER BY id DESC LIMIT 1")" = "nothing to do" ] || die "it did something: $(why)"

say "a purged copy, and many in a row, which leaves pages without any row"
remember retained_copy "SELECT subject_id FROM retained_copy WHERE subject_id < 'customer:021500'"
q "UPDATE retained_copy SET expires_at = now() - interval '1 day' WHERE subject_id < 'customer:021500'"
post /v1/purge '{"reason":"expired"}' >/dev/null || die "purging"
cleans "after a purge"; look "after the run" "$NONE"; gone "after a purge"
echo "   $(wc -l <"$W/keys" | tr -d ' ') copies"

say "while people are added and read all the time"
cat >"$W/load.sql" <<'X'
\set i random(1, 2000000000)
\set j random(0, 19999)
INSERT INTO subject (subject_id, canonical_id, key_id, dek_ct, dek_version) VALUES ('load:' || :i, 'load:' || :i, 'k', substr(sha256(:i::text::bytea) || sha256('b'), 1, 60), 1) ON CONFLICT DO NOTHING;
UPDATE subject SET key_id = key_id WHERE subject_id = 'customer:' || lpad(:j::text, 6, '0');
X
docker cp -q "$W/load.sql" "$PRIMARY:/tmp/load.sql"; remember subject "$(some 300 301 14000)"; erase 300 301 14000
docker exec "$PRIMARY" pgbench -U postgres -n -f /tmp/load.sql -c 4 -T 600 "$DB" >/dev/null 2>&1 & load=$!
sleep 1; rc=0; clean || rc=$?; docker exec "$PRIMARY" pkill pgbench || true; wait $load 2>/dev/null || true
[ $rc = 0 ] || die "under load: $(why)"
grep -o '"changed_meanwhile":[0-9]*' "$W/primary.log" | sort -u | tr '\n' ' '; echo; look "under load" "$NONE"; gone "under load"

say "what keeps it pending"
remember subject "$(some 400)"; erase 400
docker stop "$STANDBY" >/dev/null; rc=0; side "$PRIMARY" >"$W/primary.log" 2>&1 || rc=$?
[ $rc = 3 ] && why | grep -q "no standby is in sync" || die "with the standby away: exit $rc, $(why)"; echo "   pending: $(why)"
docker start "$STANDBY" >/dev/null; docker exec -u root "$STANDBY" sh -c 'mkdir -p /run/artio-keyring-clean && chown postgres /run/artio-keyring-clean'
until [ "$(docker exec "$PRIMARY" psql -U postgres -qAtc "SELECT count(*) FROM pg_stat_replication WHERE sync_state = 'sync'")" = 1 ]; do sleep 0.5; done
docker exec -d "$PRIMARY" psql -U postgres -d "$DB" -qc "BEGIN ISOLATION LEVEL REPEATABLE READ" -c "SELECT 1 FROM vault_state" -c "SELECT pg_sleep(30)"; sleep 1
pends "an old transaction" "can still see what was erased: pid" -wait-readers 2s
docker exec "$PRIMARY" psql -U postgres -qAtc "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE query LIKE 'SELECT pg_sleep%'" >/dev/null
q "CREATE TABLE planted AS SELECT '\\x00'::bytea || decode('$(cat "$W/keys")', 'hex') AS b"
pends "the bytes in a live row" "planted, row (0,1)"; q "DROP TABLE planted"
cleans "and then"; look "then" "$NONE"; gone "what kept it pending"

say "cut in the middle"
for at in "searched" "overwritten" "through the log"; do
  id=$((id0 = ${id0:-500} + 1)); remember subject "$(some $id)"; erase $id
  side "$STANDBY" -wait-run 60s >"$W/standby.log" 2>&1 & other=$!
  side "$PRIMARY" >"$W/primary.log" 2>&1 & here=$!
  for _ in $(seq 600); do grep -q "\"msg\":\"$at" "$W/primary.log" && break; kill -0 $here 2>/dev/null || break; sleep 0.05; done
  for c in "$PRIMARY" "$STANDBY"; do docker exec -u root "$c" pkill -9 keyring-clean || true; done; wait $here $other 2>/dev/null || true
  [ "$(q "SELECT count(*) FROM erasure_event WHERE live_store_gone_at IS NULL")" = 1 ] || { echo "   ($at: it was through already)"; continue; }
  cleans "after a cut at '$at'"; look "cut at '$at', and run again" "$NONE"; gone "after a cut"
done

say "erased by a release that wrote no notes"
remember subject "$(some 600 601)"; erase 600 601
q "UPDATE erasure_event SET noted = false WHERE live_store_gone_at IS NULL" ; q "DELETE FROM erased_note"; q "DELETE FROM clean_whole"
cleans "without notes"; look "after the run" "$NONE"; gone "without notes"

say "a KEK from before a rotation"
stop; for k in kek restricted; do echo "1:$(cat "$W/$k")" >"$W/$k-prior"; openssl rand -hex 32 >"$W/$k"; chmod 600 "$W/$k" "$W/$k-prior"; done
export ARTIO_KEYRING_KEK_PRIOR_FILE="$W/kek-prior" ARTIO_KEYRING_KEK_RESTRICTED_PRIOR_FILE="$W/restricted-prior"; start -kek-version 2
cat >"$W/approval" <<'JSON'
{"Request":{"From":1,"To":2},"Repository":"example/ops","PullRequest":1,"Requester":"alice","Merged":true,"MergeCommit":"9f3ac40b9f3ac40b9f3ac40b9f3ac40b9f3ac40b",
 "Approvals":[{"Reviewer":"bob","Commit":"9f3ac40b9f3ac40b9f3ac40b9f3ac40b9f3ac40b"},{"Reviewer":"carol","Commit":"9f3ac40b9f3ac40b9f3ac40b9f3ac40b9f3ac40b"}]}
JSON
sed 's|"Request":{|"Request":{"Vault":"/restricted",|' "$W/approval" >"$W/approval-restricted"
q "DELETE FROM subject WHERE subject_id LIKE 'load:%'" # which have no real key
for k in operational restricted; do a="$W/approval"; [ $k = operational ] || a="$W/approval-restricted"
  ARTIO_KEYRING_URI="http://127.0.0.1:$API" ARTIO_ALLOW_LOOPBACK_HTTP=1 "$W/artio-keyring" rotate -kind $k -from 1 -authorization "$a" >"$W/rotated" 2>&1 || { cat "$W/rotated"; die "rotating the $k KEK"; }; done
remember subject "$(some 700)"; erase 700
pends "the older KEK is held" "still holds a KEK from before a rotation"; look "of the newest form nothing is left" "$NONE"
stop; unset ARTIO_KEYRING_KEK_PRIOR_FILE ARTIO_KEYRING_KEK_RESTRICTED_PRIOR_FILE; start -kek-version 2; cleans "without the older KEK"; gone "without the older KEK"

say "answers that do not count"
remember subject "$(some 800)"; erase 800
run=$(q "INSERT INTO clean_run (system_id, timeline, last_note) SELECT system_identifier, left(pg_walfile_name(pg_current_wal_lsn()), 8), 0 FROM pg_control_system() RETURNING id")
q "INSERT INTO clean_ask VALUES ($run, 1, 'search', pg_current_wal_insert_lsn())"
says() { # says <from which side> <words of the refusal> <run> <system> <timeline> <place>
  local got; got=$(docker exec -e PGPASSWORD=answers "$1" psql "host=$PRIMARY user=$DB dbname=$DB" -qAtXc "SELECT clean_answered($3, 1, $4, $5, $6, '[]')" 2>&1) && die "taken: $2"
  grep -q -- "$2" <<<"$got" && echo "   refused: $2" || die "refused with other words: $got"; }
sys="'$(q "SELECT system_identifier FROM pg_control_system()")'" now="'$(q "SELECT pg_current_wal_insert_lsn()")'::pg_lsn"
says "$STANDBY" "is not the one at work" $((run - 1)) "$sys" "'00000001'" "$now"
says "$STANDBY" "on timeline 00000001" "$run" "$sys" "'00000002'" "$now"
says "$STANDBY" "and the answer of 7" "$run" "'7'" "'00000001'" "$now"
says "$STANDBY" "was asked for" "$run" "$sys" "'00000001'" "'0/1'"
says "$PRIMARY" "does not come from the standby" "$run" "$sys" "'00000001'" "$now"
docker exec -e PGPASSWORD=answers "$STANDBY" psql "host=$PRIMARY user=$DB dbname=$DB" -qAtXc "SELECT count(*) FROM subject" >/dev/null 2>&1 && die "the login that answers may read people"

say "a failover in the middle"
side "$STANDBY" -wait-run 60s >"$W/standby.log" 2>&1 & other=$!
side "$PRIMARY" >"$W/primary.log" 2>&1 & here=$!
until grep -q '"msg":"searched"' "$W/primary.log"; do kill -0 $here 2>/dev/null || die "it ended before: $(why)"; sleep 0.02; done
docker exec "$STANDBY" psql -U postgres -qAtc "SELECT pg_promote()" >/dev/null
rc=0; wait $here || rc=$?; wait $other && die "the standby's side did not notice"
[ $rc != 0 ] && [ "$(q "SELECT count(*) FROM erasure_event WHERE live_store_gone_at IS NULL")" = 1 ] || die "evidence, across a failover: exit $rc"
[ "$(r "SELECT count(*) FROM erasure_event WHERE live_store_gone_at IS NULL")" = 1 ] || die "evidence on the new primary"
echo "   no evidence: $(why | cut -c1-150)"
stop
echo; echo "passed: $(q "SELECT count(*) || ' runs, ' || count(*) FILTER (WHERE outcome = 'clean') || ' clean' FROM clean_run")"

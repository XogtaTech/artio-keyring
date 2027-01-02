#!/usr/bin/env bash
# artio-keyringd clean on a real pair, with a program of its own on each side: what is left of
# erased keys goes from the files and the log of both, and the evidence says so. Whether it is
# true is looked at from outside, byte by byte, with the wrapped keys themselves, by a program
# that has first shown that it finds them.
#
#   make dr-up test-clean            IMAGE=postgres:18-alpine for the other version
#   CASES="late second" make ...     some of the cases alone, in this order
#   GROUP=log make ...               the cases of one group; CI gives each group a pair of its own
#   LOADERS=24 make ...              how many change people at once in the case load, 8 without it
#   deploy/testenv/clean.sh groups   the names of the groups
set -euo pipefail
cd "$(dirname "$0")/../.."
PRIMARY=${PRIMARY:-artio-keyring-pg-primary} STANDBY=${STANDBY:-artio-keyring-pg-standby} PORT=${PORT:-5456} API=${API:-18093}
NET=${NET:-artio-keyring-dr} IMAGE=${IMAGE:-postgres:17-alpine} OTHER=${OTHER:-${PRIMARY%-primary}-other} PORT_STANDBY=${PORT_STANDBY:-5457}
DATA=/var/lib/postgresql/data CONF=/run/artio-keyring-clean/postgresql.conf
ALL="hold simple purge load linked looks tidied again standbynote marked behind readers rewritten late second slots pinned index early rolledback forged alone locked pending cuts unnoted noted onstandby renamed mixed beside kek answers hostile failover restored"
# Those that change the pair for the ones after them, failover and restored, come last.
GROUPS_OF_CASES="rows: hold simple purge load linked pinned early rolledback unnoted
looks: looks tidied again standbynote marked behind readers rewritten
log: late second slots cuts beside
index: index noted onstandby renamed mixed
servers: forged alone locked pending kek answers hostile failover restored"
# Every case that is written here is in one group and in the whole, once. Or CI would leave it out, and nobody would see that.
sorted() { tr ' ' '\n' | sed '/^$/d' | LC_ALL=C sort; }
WRITTEN=$(sed -n 's/^case_\([a-z]*\)() .*/\1/p' "deploy/testenv/clean.sh" | sorted)
for list in "$ALL" "$(sed 's/^[a-z]*://' <<<"$GROUPS_OF_CASES")"; do
  [ "$(sorted <<<"$list")" = "$WRITTEN" ] || { echo "FAIL not every case is there once: $(diff <(echo "$WRITTEN") <(sorted <<<"$list") | grep '^[<>]' | tr '\n' ' ')" >&2; exit 1; }; done
[ "${1:-}" != groups ] || { cut -d: -f1 <<<"$GROUPS_OF_CASES"; exit 0; }
if [ -n "${GROUP:-}" ]; then CASES=$(sed -n "s/^$GROUP: //p" <<<"$GROUPS_OF_CASES"); [ -n "$CASES" ] || { echo "FAIL there is no group $GROUP" >&2; exit 1; }; fi
PRIMARY_FIRST=$PRIMARY STANDBY_FIRST=$STANDBY KEK_VERSION=1
W=$(mktemp -d); PID="" FIRST=""
local_commit() { docker exec -e PGOPTIONS="-c synchronous_commit=local" "$PRIMARY" "$@" >/dev/null 2>&1 || true; }
trap 'kill ${PID:-} ${FIRST:-} ${LINKS:-} 2>/dev/null || true; docker rm -fv "$OTHER" >/dev/null 2>&1 || true
  local_commit psql -U postgres -c "SELECT pg_drop_replication_slot(slot_name) FROM pg_replication_slots WHERE slot_name = '"'other'"' AND NOT active"
  local_commit dropdb -U postgres --if-exists --force "$DB"; local_commit dropuser -U postgres --if-exists "$DB"; local_commit dropuser -U postgres --if-exists "$VAULT"; rm -rf "$W"' EXIT
say() { printf '\n== %s\n' "$*"; }
die() { echo "FAIL $*" >&2; tail -n 25 "$W/primary.log" "$W/standby.log" 2>/dev/null | cut -c1-400 >&2; exit 1; }
DB="clean_$(date +%s)" VAULT="vault_$(date +%s)" # the database, and the daemon's login, which owns it
q() { docker exec "$PRIMARY" psql -U postgres -d "$DB" -qAtX -v ON_ERROR_STOP=1 -c "$1"; }
r() { docker exec "$STANDBY" psql -U postgres -d "$DB" -qAtX -c "$1"; }

say "the vault"
arch=$(docker exec "$PRIMARY" uname -m); case $arch in aarch64 ) arch=arm64 ;; x86_64 ) arch=amd64 ;; esac
(cd custodian && go build -o "$W/artio-keyring" ./cmd/artio-keyring)
(cd keyvault && go build -o "$W/artio-keyringd" ./cmd/artio-keyringd && go build -o "$W/marks" ./cmd/marks && go build -o "$W/looks" ./cmd/looks &&
  CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -o "$W/clean" ./cmd/artio-keyringd && CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -o "$W/looks-linux" ./cmd/looks)
# The server is the vault's alone.
only() {
  docker exec "$PRIMARY" dropdb -U postgres --if-exists artio_keyring
  docker exec "$PRIMARY" psql -U postgres -qc "CREATE ROLE $VAULT LOGIN PASSWORD 'vault'" -c "GRANT pg_read_all_stats TO $VAULT"; docker exec "$PRIMARY" createdb -U postgres -O "$VAULT" "$DB"; }
dsn() { echo "postgres://$VAULT:vault@127.0.0.1:$1/$DB?sslmode=disable&pool_max_conns=8" >"$W/dsn"; }
v() { docker exec -i -e PGPASSWORD=vault "$PRIMARY" psql "host=$PRIMARY user=$VAULT dbname=$DB" -qAtX -v ON_ERROR_STOP=1 "$@"; } # what the daemon's login can do
only; dsn "$PORT"
for s in kek restricted token capability; do openssl rand -hex 32 >"$W/$s"; done
! grep -aq "BUILT FOR A TEST" "$W/clean" || die "a program that is built as always can leave a check out"
chmod 600 "$W"/*; chmod 700 "$W/artio-keyringd" "$W/artio-keyring" "$W/marks" "$W/looks" "$W/clean" "$W/looks-linux"
export ARTIO_KEYRING_DSN_FILE="$W/dsn" ARTIO_KEYRING_KEK_FILE="$W/kek" ARTIO_KEYRING_KEK_RESTRICTED_FILE="$W/restricted" \
  ARTIO_KEYRING_API_TOKEN_FILE="$W/token" ARTIO_KEYRING_RESTRICTED_CAPABILITY_FILE="$W/capability"
"$W/artio-keyringd" -migrate >"$W/migrate.log" 2>&1 || { cat "$W/migrate.log"; die "applying the schema"; }
start() {
  "$W/artio-keyringd" -addr "127.0.0.1:$API" -dev-allow-plaintext -dev-allow-unprotected-memory "$@" >"$W/daemon.log" 2>&1 & PID=$!
  for _ in $(seq 60); do curl -sf "http://127.0.0.1:$API/readyz" >/dev/null && return; kill -0 "$PID" 2>/dev/null || break; sleep 0.5; done
  cat "$W/daemon.log"; die "the daemon is not ready"
}
stop() { kill "$PID"; wait "$PID" 2>/dev/null || true; PID=""; }
post() { curl -s --max-time 180 --fail-with-body "http://127.0.0.1:$API$1" -H "authorization: Bearer $(cat "$W/token")" -H "x-restricted-capability: $(cat "$W/capability")" -H 'content-type: application/json' -d "$2"; }
people() { # people <from> <to> [<retention class>]
  python3 -c "
import json, sys
s = ['customer:%06d' % i for i in range($1, $2)]
print(json.dumps({'dataset': 'd', 'subjects': s, 'values': ['v'] * len(s), **({'retention_class': '${3:-}'} if '${3:-}' else {})}))" >"$W/body"
  post /v1/encrypt "@$W/body" >"$W/people" || { [ $? != 28 ] || { kill -QUIT "$PID"; sleep 2; tail -n 400 "$W/daemon.log" >&2; }; die "minting $1 to $2: $(tail -c 300 "$W/people")"; }; }
id() { printf 'customer:%06d' "$1"; }
erase() { # erase <number>...: again for a while, as it is paused until a standby that came back has applied something
  local i n; for i in "$@"; do
    for n in $(seq 20); do post /v1/erase "{\"subject\":\"$(id "$i")\",\"reason\":\"test\"}" >"$W/erased" && break; [ "$n" -lt 20 ] || die "erasing $i: $(cat "$W/erased")"; sleep 1; done
  done; }

# A server: the file for the log's settings, the programs, and for a standby the login that answers.
login() {
  docker exec "$PRIMARY" psql -U postgres -qc "CREATE ROLE $DB LOGIN PASSWORD 'answers' CONNECTION LIMIT 4" -c "REVOKE TEMPORARY ON DATABASE $DB FROM PUBLIC"
  q "GRANT EXECUTE ON FUNCTION clean_answered(bigint, int, text, text, pg_lsn, jsonb) TO $DB"; }
answers_at() { echo "postgres://$DB:answers@$1:5432/$DB?sslmode=disable" >"$W/answer"; chmod 600 "$W/answer"; }
login; answers_at "$PRIMARY"
server() { # server <container>
  docker exec -u root "$1" sh -c "mkdir -p /run/artio-keyring-clean && chown postgres /run/artio-keyring-clean && rm -f $CONF
    grep -q artio-keyring-clean $DATA/postgresql.conf || printf \"wal_compression = off\nwal_keep_size = 64MB\nmin_wal_size = 512MB\ninclude_if_exists = '$CONF'\n\" >>$DATA/postgresql.conf"
  docker cp -q "$W/clean" "$1:/usr/local/bin/keyring-clean"; docker cp -q "$W/looks-linux" "$1:/usr/local/bin/looks"; docker cp -q "$W/answer" "$1:/tmp/answer"
  # The account of Postgres may log in as the vault's owner over the socket, and has no password for it.
  docker exec -u postgres "$1" sh -c "grep -q map=vault $DATA/pg_hba.conf || { sed -i '1i local $DB $VAULT peer map=vault' $DATA/pg_hba.conf; echo 'vault postgres $VAULT' >>$DATA/pg_ident.conf; }"
  echo "host=/var/run/postgresql user=$VAULT dbname=$DB" >"$W/owner"; docker cp -q "$W/owner" "$1:/tmp/owner"
  docker exec -u root "$1" sh -c 'chown postgres /tmp/answer /tmp/owner; chmod 600 /tmp/answer /tmp/owner'
  docker exec -u postgres "$1" psql -U postgres -qAtc "SELECT pg_reload_conf()" >/dev/null; }
server "$PRIMARY"; server "$STANDBY"
forget() { side "$PRIMARY" -forget "$1" -by "the test" >"$W/forget.log" 2>&1 || die "forgetting $1: $(tail -n 1 "$W/forget.log")"; }
place() { q "SELECT kind || ':' || name FROM clean_place WHERE kind = '$1' AND about LIKE '%$2%'"; }
relied() { # relied <number> <words>...: the evidence for that erasure names what an operator said
  local got w; got=$(q "SELECT coalesce(live_store_relied_on::text, 'nothing') FROM erasure_event WHERE '$(id "$1")' = ANY (identities)")
  for w in "${@:2}"; do grep -q -- "$w" <<<"$got" || die "the evidence for $(id "$1") does not say that it relied on '$w': $got"; done; }
new_standby() { # one more standby, $OTHER, of what is the primary now
  docker run -d --name "$OTHER" --network "$NET" -e PGPASSWORD=dev --user root --entrypoint sh "$IMAGE" -c "[ -e $DATA/PG_VERSION ] || { mkdir -p $DATA && chown -R postgres $DATA && chmod 700 $DATA && su postgres -c \"rm -rf $DATA/* && pg_basebackup -h $PRIMARY -U postgres -D $DATA -c fast -Fp -Xs -R -S other -C\" && echo \"primary_conninfo = 'host=$PRIMARY user=postgres password=dev application_name=other'\" >>$DATA/postgresql.auto.conf; }; mkdir -p /var/run/postgresql && chown postgres /var/run/postgresql && exec su postgres -c \"postgres -D $DATA\"" >/dev/null
  for _ in $(seq 100); do [ "$(q "SELECT count(*) FROM pg_stat_replication WHERE application_name = 'other' AND state = 'streaming'")" = 1 ] && return; sleep 0.5; done; die "the new standby does not come"; }

side() { docker exec -u postgres "$1" keyring-clean clean -data-dir $DATA -local "host=/var/run/postgresql user=postgres dbname=$DB" -owner-dsn-file /tmp/owner -primary-dsn-file /tmp/answer -settings $CONF "${@:2}"; }
begin() { # begin [<flag>...]: both sides, in the background: HERE is the primary's, and THERE the standby's
  side "$STANDBY" -wait-run 60s >"$W/standby.log" 2>&1 & THERE=$!
  side "$PRIMARY" -wait-others 20s "$@" >"$W/primary.log" 2>&1 & HERE=$!; }
ended() { # its exit is the primary's
  local rc=0 c; wait "$HERE" || rc=$?
  wait "$THERE" || [ $rc != 0 ] || die "the standby's side ended with a failure"
  for c in "$PRIMARY" "$STANDBY"; do
    docker exec "$c" test ! -e $CONF || die "$c keeps the settings for the log"
    [ "$(docker exec "$c" psql -U postgres -qAtc 'SHOW wal_recycle')" = on ] || die "$c does not use its log files again"
  done
  return $rc; }
clean() { begin "$@"; ended; }
until_says() { until grep -q -- "$1" "$W/primary.log"; do kill -0 "$HERE" 2>/dev/null || return 1; sleep 0.02; done; }
why() { sed -n 's/.*"why":"\([^"]*\)".*/\1/p' "$W/primary.log" | tail -n 1; }
pends() { # pends <what> <words> [<flag>...]
  local rc=0; clean "${@:3}" || rc=$?
  [ $rc = 3 ] && why | grep -q -- "$2" || die "$1: exit $rc, $(why)"
  echo "   pending: $(why | cut -c1-190)"; }
cleans() { clean "${@:2}" || die "$1: $(why)"; }

# The wrapped keys themselves, before they are erased, for a look from outside.
some() { local i out=""; for i in "$@"; do out="$out,'$(id "$i")'"; done; echo "${out#,}"; }
remember() { q "SELECT encode(dek_ct, 'hex') FROM $1 WHERE dek_ct IS NOT NULL AND subject_id IN ($2)" >"$W/keys"; [ -s "$W/keys" ] || die "no keys to look for"; }
NONE="0 in the files, 0 in the log"
level() { docker exec "$PRIMARY" psql -U postgres -qc CHECKPOINT; sleep 0.5; docker exec -u postgres "$STANDBY" psql -U postgres -qc CHECKPOINT; }
look() { # look <container>: how many of the keys are there
  docker cp -q "$W/keys" "$1:/tmp/keys"; docker exec -u root "$1" looks $DATA /tmp/keys || die "the look at $1 did not go through"; }
sees() { # sees: the keys are there still, on every side, so a look that finds none says something
  local c got; level; for c in "$PRIMARY" "$STANDBY"; do got=$(look "$c"); echo "   before, ${c##*-}: $got"; [ "$got" != "$NONE" ] || die "the look finds nothing on $c where the keys still are"; done; }
clear_of() { # clear_of <what>: none is there any more
  local c got; level; for c in "$PRIMARY" "$STANDBY"; do got=$(look "$c"); echo "   $1, ${c##*-}: $got"; [ "$got" = "$NONE" ] || die "$1: on ${c##*-} there are $got"; done; }
gone() { [ "$(q "SELECT count(*) FROM erasure_event WHERE live_store_gone_at IS NULL") $(q "SELECT count(*) FROM erased_note")" = "0 0" ] || die "$1: $(q "SELECT count(*) FROM erasure_event WHERE live_store_gone_at IS NULL") erasures wait, $(q "SELECT count(*) FROM erased_note") notes stay"; }
waits() { # waits <number>...: there is no evidence for them
  local i; for i in "$@"; do [ "$(q "SELECT count(live_store_gone_at) FROM erasure_event WHERE '$(id "$i")' = ANY (identities)")" = 0 ] || die "evidence for $(id "$i"), whose key is still there"; done; }
recycled() { # the log goes on by a few files, so that the ones with the erasure are used again and lie ahead of it, on both sides
  local c n; for _ in $(seq 10); do q "SELECT pg_logical_emit_message(false, 'test', 'x'), pg_switch_wal()" >/dev/null; done; level; level
  for c in "$PRIMARY" "$STANDBY"; do docker cp -q "$W/keys" "$c:/tmp/keys"
    n=$(docker exec -u root "$c" sh -c "rm -rf /tmp/ahead; mkdir -p /tmp/ahead/pg_wal; now=\$(psql -U postgres -qAtc 'SELECT substr(redo_wal_file, 9) FROM pg_control_checkpoint()')
      for f in $DATA/pg_wal/????????????????????????; do n=\$(basename \$f); [ \"\$(printf '%s\n%s\n' \"\${n#????????}\" \"\$now\" | sort | tail -n 1)\" = \"\$now\" ] || ln \$f /tmp/ahead/pg_wal/ 2>/dev/null || cp \$f /tmp/ahead/pg_wal/; done
      echo \"\$(ls /tmp/ahead/pg_wal | wc -l) files;\"; looks /tmp/ahead /tmp/keys; rm -rf /tmp/ahead" | tr '\n' ' ')
    echo "   files ahead, ${c##*-}: $n"; case $n in *" 0 in the log"*|0*) die "$c has nothing of the keys ahead of its log: this shows nothing" ;; esac; done; }

start; people 0 20000; people 20000 24000 aml; level

case_hold() {
  say "a copy that is there is not made anew at each load"
  local was; was=$(q "SELECT md5(string_agg(dek_ct::text, ',' ORDER BY subject_id)) FROM retained_copy"); people 20000 24000 aml
  [ "$was" = "$(q "SELECT md5(string_agg(dek_ct::text, ',' ORDER BY subject_id)) FROM retained_copy")" ] || die "a load made the retained copies anew"; }

case_simple() {
  say "erased, the log has gone round since, and all of it is gone from both sides"
  local ids=(5 77 5000 5001 5002 9999 12345 19999 20001 23999)
  remember subject "$(some "${ids[@]}")"; erase "${ids[@]}"; recycled; sees; cleans "the first run"; clear_of "after"; gone "the first run"
  [ "$(r "SELECT count(*) FROM erasure_event WHERE live_store_gone_at IS NOT NULL")" -ge 10 ] || die "the standby does not have the evidence"
  [ "$(docker exec "$PRIMARY" psql -U postgres -qAtc 'SHOW wal_keep_size')" = 64MB ] || die "the primary does not keep its log"
  cleans "a run with nothing to do"; [ "$(q "SELECT why FROM clean_run ORDER BY id DESC LIMIT 1")" = "nothing to do" ] || die "it did something: $(why)"
  # The standby's side comes when that is over, and has nothing to wait for. When something was erased since, it has.
  side "$STANDBY" -wait-run 5s >"$W/standby.log" 2>&1 || die "the standby's side was late, and waits for a run that is over"
  erase 77; q "SELECT count(*) FROM erasure_event WHERE live_store_gone_at IS NULL" | grep -qx 0 && erase 78
  side "$STANDBY" -wait-run 5s >"$W/standby.log" 2>&1 && die "something was erased since, and the standby's side went home"; cleans "and that too"; }

case_purge() {
  say "many copies purged in a row, which leaves pages without any row"
  remember retained_copy "SELECT subject_id FROM retained_copy WHERE subject_id < 'customer:021500'"
  q "UPDATE retained_copy SET expires_at = now() - interval '1 day' WHERE subject_id < 'customer:021500'"
  post /v1/purge '{"reason":"expired"}' >/dev/null || die "purging"
  echo "   $(wc -l <"$W/keys" | tr -d ' ') copies"; sees; cleans "after a purge"; clear_of "after"; gone "after a purge"; }

case_load() {
  say "while people are added and changed all the time"
  cat >"$W/load.sql" <<'X'
\set j random(100000, 199999)
SELECT dek_ct FROM subject WHERE subject_id = 'customer:' || lpad(:j::text, 6, '0');
UPDATE subject SET key_id = key_id WHERE subject_id = 'customer:' || lpad(:j::text, 6, '0');
X
  cat >"$W/add.sql" <<'X'
\set i random(1, 2000000000)
INSERT INTO subject (subject_id, canonical_id, key_id, dek_ct, dek_version) VALUES ('load:' || :i, 'load:' || :i, 'k', substr(sha256(:i::text::bytea) || sha256('b'), 1, 60), 1) ON CONFLICT DO NOTHING;
X
  # Something in the free space of most pages, some without any row, and little room in many.
  people 100000 150000; people 150000 200000; q "UPDATE subject SET dek_version = dek_version"; q "VACUUM subject"; q "UPDATE subject SET dek_version = dek_version WHERE hashtext(subject_id) % 7 = 0"
  docker cp -q "$W/load.sql" "$PRIMARY:/tmp/load.sql"; docker cp -q "$W/add.sql" "$PRIMARY:/tmp/add.sql"; remember subject "$(some 300 301 14000)"; erase 300 301 14000; sees
  docker exec "$PRIMARY" pgbench -U postgres -n -f /tmp/load.sql@99 -f /tmp/add.sql@1 -c "${LOADERS:-8}" -j 4 -T 600 "$DB" >/dev/null 2>&1 & local load=$! rc=0
  sleep 1; clean || rc=$?; docker exec "$PRIMARY" pkill pgbench || true; wait $load 2>/dev/null || true
  [ $rc = 0 ] || die "under load: $(why)"
  echo "   rounds of the second look: $(grep '"second look"' "$W/primary.log" | sed 's/.*"left":\([0-9]*\),.*"left_on_standby":\([0-9]*\).*/\1+\2/' | tr '\n' ' ')"
  echo "   pages that changed during a search: $(grep -o '"changed_meanwhile":[0-9]*' "$W/primary.log" | cut -d: -f2 | tr '\n' ' ')"; clear_of "after"; gone "under load"
  q "DELETE FROM dataset_sighting WHERE subject_id BETWEEN 'customer:100000' AND 'customer:199999'"; q "DELETE FROM subject WHERE subject_id LIKE 'load:%' OR subject_id BETWEEN 'customer:100000' AND 'customer:199999'"; }

LINKS=""
links() { # people are linked all the while, some hundreds in a second
  local at; for at in $(seq 300000 10000 390000); do people "$at" $((at + 10000)); done; rm -f "$W/enough" "$W"/linked-*
  python3 - "$W" "http://127.0.0.1:$API" <<'PY' &
import itertools, json, os, sys, threading, time, urllib.request
w, url = sys.argv[1:3]
h = {"authorization": "Bearer " + open(w + "/token").read().strip(), "x-restricted-capability": open(w + "/capability").read().strip(), "content-type": "application/json"}
def go(n):
    for k in itertools.count(): # all over the table, and not beside each other, or their old rows are gone again at once
        i = 300016 + k * 1861 % 12490 * 8 + n
        who = (i, i + 4) if k // 12490 % 2 == 0 else (i + 4, i) # once through, the other of the two becomes the master, and so on
        if os.path.exists(w + "/enough"): return
        urllib.request.urlopen(urllib.request.Request(url + "/v1/link", json.dumps({"subject": f"customer:{who[0]:06d}", "master": f"customer:{who[1]:06d}", "authority": "mdm", "reference": "test"}).encode(), h), timeout=30).read()
        with open(f"{w}/linked-{n}", "a") as f: f.write("x")
        time.sleep(0.01)
ts = [threading.Thread(target=go, args=(n,)) for n in range(4)]
[t.start() for t in ts]; [t.join() for t in ts]
PY
  LINKS=$!; sleep 0.5; }
linking() { kill -0 "$LINKS" 2>/dev/null || die "the links ended before the run: this shows nothing"; }

case_linked() {
  say "people are linked all the while"
  local rc=0 n who; links
  # Each comes just before they are erased. Of somebody from before the links nothing may be left to look for:
  # Postgres tidies the page when it is changed, and writes over a file of the log after 64 MB of others.
  for who in 290000 290001 290002 290003; do # more than once, as one can get through by luck
    people $who $((who + 1)); remember subject "$(some $who)"; erase $who; sees
    clean || rc=$?; linking; [ $rc = 0 ] || die "with links beside it: $(why)"
    clear_of "after"; gone "with links beside it"; done
  # And the row of somebody who was erased, which VACUUM cannot take: that one is seen among all the young ones.
  rc=0; for who in 290004 290005 290006 290007; do
    people $who $((who + 1)); remember subject "$(some $who)"; pin $who; erase $who; forget_notes; sees; rc=0; clean -pages-for 8s || rc=$?; linking
    if [ $rc = 0 ]; then unpin; clear_of "it got through"; gone "it got through"; continue; fi
    echo "   pending: $(why | cut -c1-170)"; why | grep -q "VACUUM left\|nobody sees any more" || die "pending for another reason: $(why)"; waits $who
    level; n=$(look "$PRIMARY"); echo "   and it is there: $n"; case $n in "0 in the files"*) die "the key is not in the table's file: pending shows nothing" ;; esac
    unpin; break; done
  [ $rc = 3 ] || die "VACUUM took every one of them: this shows nothing"
  cleans "without the readers"; linking; clear_of "without the readers"; gone "without the readers"
  touch "$W/enough"; wait "$LINKS" || die "linking"; LINKS=""; echo "   $(cat "$W"/linked-* | wc -c | tr -d ' ') were linked meanwhile"; }

without() { # without <checks>: the program on both sides is one that leaves them out; without nothing, it is the real one again
  local c; if [ -n "${1:-}" ]; then (cd keyvault && CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -tags leaveout -ldflags "-X 'github.com/xogtatech/artio-keyring/keyvault/remains.without=$1'" -o "$W/clean-without" ./cmd/artio-keyringd); grep -aq "BUILT FOR A TEST" "$W/clean-without" || die "this program leaves nothing out"; else cp "$W/clean" "$W/clean-without"; fi
  for c in "$PRIMARY" "$STANDBY"; do docker cp -q "$W/clean-without" "$c:/usr/local/bin/keyring-clean"; done; }
psql_in() { docker exec -i "$PRIMARY" psql -U postgres -d "$DB" -qAtX "$@"; }
there() { docker exec -u postgres "$STANDBY" psql -U postgres -d "$DB" -qAtXc "$1"; }
left_in() { sed -n "s/.*\"round\":$1,.*\"$2\":\([0-9]*\).*/\1/p" "$W/primary.log"; } # left_in <round> <what>

# Somebody whose view is from before an erasure locks that row by hand, after the run took its numbers. What the run is for
# is another erasure, from before that view, so that no other row is kept by it.
# A whole run comes first: with a view as old as that a page with little room cannot be tidied, and so not overwritten.
by_hand() { # by_hand <number> [<the new key_id> [<number>]]: begins the run too, and lets it go on once the row has its new group
  # of transactions. With a third argument it is one of the people from the first number up to that one: who is the last of a page.
  local i; people "$1" "${3:-$(($1 + 1))}"; people $(($1 + 9000)) $(($1 + 9001)); people $(($1 + 13000)) $(($1 + 13001)); erase $(($1 + 13000)); cleans "before the lock by hand"; erase $(($1 + 9000)); WHO=$1; [ -z "${3:-}" ] || WHO=$(last_of "$1" "$3"); remember subject "$(some "$WHO")"
  psql_in >/dev/null 2>&1 <<Q & OLD=$!
SELECT pg_sleep(1.5); BEGIN ISOLATION LEVEL REPEATABLE READ; SELECT count(*) FROM subject WHERE subject_id = '$(id "$WHO")';
SELECT pg_advisory_lock_shared(4711); SELECT 1 FROM subject WHERE subject_id = '$(id "$WHO")' FOR KEY SHARE; SELECT pg_advisory_unlock_shared(4711);
SELECT pg_advisory_lock_shared(4712); COMMIT;
Q
  psql_in >/dev/null 2>&1 <<Q & HOLDER=$!
SELECT pg_advisory_lock(4712); SELECT pg_sleep(600);
Q
  sleep 0.5; psql_in >/dev/null <<Q & KEEPER=$!
SELECT pg_advisory_lock(4711);
BEGIN; LOCK TABLE subject IN SHARE UPDATE EXCLUSIVE MODE; SELECT pg_advisory_lock(4713); SELECT pg_sleep(600);
Q
  for i in $(seq 100); do [ "$(q "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND objid IN (4711, 4712, 4713)")" -ge 4 ] && break; sleep 0.1; done
  # By a plain UPDATE, as by hand. An erasure of the vault locks the row FOR UPDATE first, and then Postgres refuses the other lock.
  q "UPDATE subject SET dek_ct = NULL, dek_version = NULL, key_id = ${2:-NULL}, shredded_at = now() WHERE subject_id = '$(id "$WHO")'"; q "DELETE FROM erased_note"; begin -pages-for 60s
  # VACUUM waits for the table now, so the run has its numbers. The lock is let through, and the VACUUM. The old view stays until old_ends.
  for i in $(seq 200); do [ "$(q "SELECT count(*) FROM pg_stat_activity WHERE query LIKE 'VACUUM%subject%' AND wait_event_type = 'Lock'")" -ge 1 ] && break; sleep 0.05; done; [ "$i" -lt 200 ] || die "no VACUUM waits: this shows nothing"
  q "SELECT pg_terminate_backend(pid) FROM pg_locks WHERE locktype = 'advisory' AND objid = 4713" >/dev/null; wait $KEEPER 2>/dev/null || true; }
old_ends() { q "SELECT pg_terminate_backend(pid) FROM pg_locks WHERE locktype = 'advisory' AND objid = 4712 AND granted AND mode = 'ExclusiveLock'" >/dev/null; wait $HOLDER $OLD 2>/dev/null || true; }

rounds() { grep '"second look"' "$W/primary.log" | sed 's/.*"round"/      "round"/; s/}$//' | head -8; }

case_looks() {
  say "each of the two looks at the rows by itself, and a row that only the second one sees"
  local rc n=280000 w; for w in first second; do
    without "$w"; echo "-- without the $w look"; people $n $((n + 1)); remember subject "$(some $n)"; pin $n; erase $n; forget_notes; sees; rc=0; clean -pages-for 8s || rc=$?; unpin
    if [ $rc = 0 ]; then clear_of "it got through"; else echo "   pending: $(why | cut -c1-170)"; waits $n; cleans "without the readers"; clear_of "without the readers"; fi; gone "without the $w look"; n=$((n + 1)); done
  echo "-- the lock by hand, without the second look: it is not seen"; without "second,wait"; by_hand $n; rc=0; ended || rc=$?
  level; w=$(look "$PRIMARY"); echo "   exit $rc; on the primary: $w"; old_ends; [ $rc = 0 ] || die "it was seen all the same, so the second look is not needed for it: $(why)"; case $w in "0 in the files"*) die "the key is not in the table's file: this shows nothing" ;; esac
  n=$((n + 1)); echo "-- and with it"; without wait; by_hand $n; until_says '"round":2' || die "no second round: $(why)"; old_ends; rc=0; ended || rc=$?; rounds; [ $rc = 0 ] || die "it does not settle: $(why)"
  [ "$(left_in 1 left)" -gt 0 ] || die "the first round saw nothing"
  clear_of "with it"; gone "with it"; without ""; }

# A row that is tidied away leaves its bytes in the page. So the second look comes before the pass that overwrites those.
# The other rows of a page move up into the room of one that goes. So it is somebody whose row is the last one of its page,
# and of that page which has the least room. The new version of the row is a long one, and so it goes to another page.
LONG="(SELECT string_agg(md5(i::text), '') FROM generate_series(1, 45) i)"
last_of() { local n; n=$(docker exec "$PRIMARY" psql -U postgres -d "$DB" -qAtc "CREATE EXTENSION IF NOT EXISTS pageinspect" -c "SELECT split_part(subject_id, ':', 2)::int
    FROM (SELECT split_part(trim('()' from ctid::text), ',', 1)::int b, split_part(trim('()' from ctid::text), ',', 2)::int line, subject_id FROM subject WHERE subject_id >= '$(id "$1")' AND subject_id < '$(id "$2")') s,
      LATERAL page_header(get_raw_page('subject', b)) h
   WHERE (SELECT lp_off FROM heap_page_items(get_raw_page('subject', b)) WHERE lp = line) = upper ORDER BY upper - lower LIMIT 1" 2>"$W/last") || die "$(cat "$W/last")"
  [ -n "$n" ] || die "none of them is the last of its page: this shows nothing"; echo "$n"; }
place_of() { q "SELECT ctid FROM subject WHERE subject_id = '$(id "$1")'"; }
case_tidied() {
  say "the old row goes after the pass: the order of the two"
  local rc=0 w; without "order,wait"; by_hand 283000 "$LONG" 283400; echo "   the new version of the row is at $(place_of "$WHO")"; until_says '"second look"' || die "no second look: $(why)"; old_ends; ended || rc=$?; rounds
  level; w=$(look "$PRIMARY"); echo "   with the order turned round: exit $rc, and on the primary: $w"; [ $rc = 0 ] || die "it was seen all the same: $(why)"; case $w in "0 in the files"*) die "the key is not in the file: this shows nothing" ;; esac
  without wait; by_hand 283500 "$LONG" 283900; until_says '"round":2' || die "no second round: $(why)"; old_ends; rc=0; ended || rc=$?; rounds; [ $rc = 0 ] || die "it does not settle: $(why)"
  clear_of "in the order that it has"; gone "in the order that it has"; without ""; }

# A run that ended early, and the next one: that begins where this look was through the last time, on each side for itself.
case_again() {
  say "the next run looks at what changed since the last look that was through"
  local rc all w t n=284000; people $n $((n + 2)); erase 18129; cleans "so that VACUUM has been to every page"; erase 18130; q "DELETE FROM clean_pass"; cleans "the first one"; all=$(left_in 1 pages); erase 18131; cleans "the second one"
  echo "   pages asked about: $all, and in the run after it: $(left_in 1 pages)"; [ "$(left_in 1 pages)" -lt $((all / 4)) ] || die "it looked at everything again"
  [ "$(q "SELECT count(*) FROM clean_pass WHERE of_table LIKE 'look at %'")" = 4 ] || die "not a record for each table and side: $(q "SELECT of_table FROM clean_pass")"
  for w in "first,place" "first"; do
    remember subject "$(some $n)"; pin $n; erase $n; q "DELETE FROM erased_note"; without "$w"; rc=0; clean -pages-for 8s || rc=$?; [ $rc = 3 ] || { unpin; die "VACUUM got it at once: this shows nothing"; }
    # Without the place it goes on where the run before began, whatever that one saw. With checksums a reader can still change the
    # page in that run, by noting there what became of a transaction. So the next one sees it once more, and one after that does not.
    for t in 1 2 3 4 5; do rc=0; clean -pages-for 8s || rc=$?; [ $rc = 3 ] && [ "$w" != first ] || break; done
    unpin; level; echo "   without $w, run $t after one that ended early: exit $rc, and on the primary: $(look "$PRIMARY"); $(why | cut -c1-120)"; rounds | head -1
    if [ "$w" = first ]; then [ $rc = 3 ] || die "the page was passed over"; else [ $rc = 0 ] || die "it was seen all the same: this shows nothing"; fi
    n=$((n + 1)); done
  without ""; q "DELETE FROM clean_pass"; erase 18135; cleans "at the end"; clear_of "at the end"; gone "at the end"; }

# On the disk, as nothing else does it: pages that are marked as visible to everybody. One has the old row of somebody
# erased, and the other a form of a key that was rolled back.
case_marked() {
  say "a page that is marked wrongly as visible to everybody"
  [ "$(q "SHOW data_checksums")" = off ] || { echo "   (this Postgres has checksums, and a page that was changed on the disk is refused: not tried)"; return; }
  local file b was other m n four
  # Two people on pages in the middle of the table, which VACUUM passes by, wherever the cases before have left everybody. On
  # the second one's page four others are erased first, so that there is room for another version of the row.
  read -r other n four m <<<"$(docker exec "$PRIMARY" psql -U postgres -d "$DB" -qAtF ' ' -c "WITH p AS (SELECT split_part(trim('()' from ctid::text), ',', 1)::int AS b, array_agg(split_part(subject_id, ':', 2)::int ORDER BY subject_id) AS who FROM subject
      WHERE dek_ct IS NOT NULL AND shredded_at IS NULL AND subject_id ~ '^customer:[0-9]+\$' AND subject_id = canonical_id GROUP BY 1 HAVING count(*) > 8)
    SELECT x.b, y.who[1], array_to_string(x.who[1:4], ','), x.who[5] FROM p x JOIN p y ON y.b = x.b + 35 WHERE x.b >= 40 AND y.b < pg_relation_size('subject') / 8192 - 40 ORDER BY x.b LIMIT 1")"
  [ -n "${m:-}" ] || die "no two such pages in the middle: this shows nothing"
  # shellcheck disable=SC2086 # four numbers
  erase ${four//,/ }; psql_in -c "VACUUM subject"
  q "DELETE FROM clean_pass"; remember subject "$(some $n)"; b=$(q "SELECT split_part(trim('()' from ctid::text), ',', 1) FROM subject WHERE subject_id = '$(id $n)'")
  old_view; erase $n; file=$(q "SELECT pg_relation_filepath('subject')"); stop; openssl rand -hex 60 >>"$W/keys"
  was=$other; other=$(q "BEGIN; UPDATE subject SET dek_ct = decode('$(tail -n 1 "$W/keys")', 'hex') WHERE subject_id = '$(id "$m")' RETURNING split_part(trim('()' from ctid::text), ',', 1); ROLLBACK" | grep '^[0-9]'); [ "$other" = "$was" ] || die "that row went to page $other and not to its own, $was: this shows nothing"; sees
  docker stop "$PRIMARY" >/dev/null; wait $OLD 2>/dev/null || true
  docker run --rm --volumes-from "$PRIMARY" --user root --entrypoint sh "$IMAGE" -c "set -e; f=$DATA/$file
    set_bits() { v=\$(od -An -tu1 -j \$2 -N 1 \$1); printf \"\\\\\$(printf %03o \$((v | \$3)))\" | dd of=\$1 bs=1 seek=\$2 conv=notrunc 2>/dev/null; }
    for p in $b $other; do
    set_bits \$f \$((p * 8192 + 10)) 4; printf '\\000\\000\\000\\000' | dd of=\$f bs=1 seek=\$((p * 8192 + 20)) conv=notrunc 2>/dev/null
    set_bits \${f}_vm \$((8192 * (p / 32672) + 24 + p % 32672 / 4)) \$((1 << (p % 4 * 2))); done"
  docker start "$PRIMARY" >/dev/null; docker exec -u root "$PRIMARY" sh -c 'mkdir -p /run/artio-keyring-clean && chown postgres /run/artio-keyring-clean'
  for _ in $(seq 60); do [ "$(q "SELECT count(*) FROM pg_stat_replication WHERE state = 'streaming'" 2>/dev/null)" = 1 ] && break; sleep 0.5; done; start
  clean || die "it does not settle: $(why)"; rounds; [ "$(left_in 1 left)" = 2 ] || die "the first round did not see both"; clear_of "after"; gone "after"; }

# The standby is asked, and has not got that far.
case_behind() {
  say "a standby that is held behind"
  local rc=0 n=285000; people $n $((n + 3)); level
  remember subject "$(some $n)"; q "DELETE FROM clean_pass"; there "SELECT pg_wal_replay_pause()" >/dev/null; erase $n; clean || rc=$?
  ! grep -q '"second look"' "$W/primary.log" || die "the standby answered before it had the erasure"; [ $rc = 3 ] || die "exit $rc"; echo "   before it has the erasure: $(why | cut -c1-150)"; waits $n
  there "SELECT pg_wal_replay_resume()" >/dev/null; rc=0; sleep 1; cleans "after it"; clear_of "after it"; gone "after it"
  # And one that has the erasure, but not what VACUUM did.
  n=$((n + 1)); remember subject "$(some $n)"; erase $n; q "DELETE FROM clean_pass"; without "long wait,wait"; held; there "SELECT pg_wal_replay_pause()" >/dev/null; let_go; until [ -n "$(why)" ] || ! kill -0 "$HERE" 2>/dev/null; do sleep 0.2; done
  echo "   held after the erasure, with 5 seconds to answer: $(why | cut -c1-230)"; there "SELECT pg_wal_replay_resume()" >/dev/null; ended || rc=$?
  [ $rc = 3 ] && why | grep -q "has not looked at its tables\|has not gone on with its log" || die "exit $rc, $(why)"; waits $n; without ""; cleans "when it goes on"; clear_of "when it goes on"; gone "when it goes on"; }
held() { # begins a run whose first VACUUM has to wait until let_go
  psql_in >/dev/null 2>&1 <<Q & KEEPER=$!
BEGIN; LOCK TABLE subject IN SHARE UPDATE EXCLUSIVE MODE; SELECT pg_advisory_lock(4713); SELECT pg_sleep(600);
Q
  for _ in $(seq 100); do [ "$(q "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND objid = 4713")" = 1 ] && break; sleep 0.1; done
  begin; vacuum_waits; }
vacuum_waits() { local i; for i in $(seq 200); do [ "$(q "SELECT count(*) FROM pg_stat_activity WHERE query LIKE 'VACUUM%subject%' AND wait_event_type = 'Lock'")" -ge 1 ] && return; sleep 0.05; done; die "no VACUUM waits: this shows nothing"; }
let_go() { q "SELECT pg_terminate_backend(pid) FROM pg_locks WHERE locktype = 'advisory' AND objid = 4713" >/dev/null; wait $KEEPER 2>/dev/null || true; }

# Somebody reads on the standby, with a view from before the erasure.
reads_there() { # reads_there <delay> <feedback>
  there "ALTER SYSTEM SET max_standby_streaming_delay = '$1'"; there "ALTER SYSTEM SET hot_standby_feedback = $2"; there "SELECT pg_reload_conf()" >/dev/null; sleep 1
  docker exec -d -u postgres -e PGAPPNAME=a-report "$STANDBY" psql -U postgres -d "$DB" -c "BEGIN ISOLATION LEVEL REPEATABLE READ" -c "SELECT count(*) FROM subject" -c "SELECT pg_sleep(600)"; sleep 2; REPORT=$(there "SELECT pid FROM pg_stat_activity WHERE application_name = 'a-report'"); [ -n "$REPORT" ] || die "nobody reads there: this shows nothing"; }
# By its number: while the replay waits for them it can have locked the catalog, and then nobody new gets into this database.
read_out() { docker exec -u root "$STANDBY" kill -TERM "$REPORT" 2>/dev/null || true; sleep 1; }
case_readers() {
  say "somebody who reads on the standby"
  local rc n=286000; people $n $((n + 4)); level
  remember subject "$(some $n)"; reads_there 3s off; erase $n; q "DELETE FROM clean_pass"; cleans "the replay goes before the reader"; rounds; clear_of "the replay goes before the reader"; gone "the replay goes before the reader"; read_out
  n=$((n + 1)); remember subject "$(some $n)"; reads_there -1 off; erase $n; q "DELETE FROM clean_pass"; without "long wait"; rc=0; begin; until [ -n "$(why)" ] || ! kill -0 "$HERE" 2>/dev/null; do sleep 0.2; done; echo "   the reader goes before the replay: $(why | cut -c1-230)"
  why | grep -q max_standby_streaming_delay || die "it does not say that somebody reads there: $(why)"
  read_out; ended || rc=$?; [ $rc = 3 ] || die "exit $rc"; waits $n; without ""; cleans "without the reader"; clear_of "without the reader"; gone "without the reader"
  n=$((n + 1)); remember subject "$(some $n)"; reads_there 3s on; erase $n; q "DELETE FROM clean_pass"; rc=0; clean -wait-readers 5s || rc=$?; echo "   and the primary keeps the rows for them: exit $rc, $(why | cut -c1-230)"; [ $rc = 3 ] || die "the row should be there"; waits $n
  read_out; there "ALTER SYSTEM RESET max_standby_streaming_delay"; there "ALTER SYSTEM RESET hot_standby_feedback"; there "SELECT pg_reload_conf()" >/dev/null; sleep 2; cleans "without them"; clear_of "without them"; gone "without them"; }

# The clean-up fills a page with a change that it takes back. The standby may never hear that it was taken back.
case_standbynote() {
  say "a row on the standby that names a transaction that was taken back"
  [ "$(q "SHOW data_checksums")" = off ] || { echo "   (this Postgres has checksums: then the log brings the standby what became of it too, and no such row comes about: not tried)"; return; }
  q "CREATE EXTENSION IF NOT EXISTS pageinspect" 2>/dev/null || docker exec "$PRIMARY" psql -U postgres -d "$DB" -qc "CREATE EXTENSION IF NOT EXISTS pageinspect"
  local at b state found=""; people 281000 281400; psql_in -c "VACUUM subject"; level
  local i; for i in $(seq 281000 9 281399); do # on a full page, or VACUUM has a row to take from it, and with that goes the whole page, and the note
    at=$(q "SELECT ctid FROM subject WHERE subject_id = '$(id "$i")'"); b=${at#(}; b=${b%,*}
    psql_in -c "BEGIN" -c "UPDATE subject SET key_id = key_id WHERE ctid = '$at'" -c "ROLLBACK" 2>/dev/null
    psql_in -c "SELECT count(*) FROM subject WHERE ctid >= '($b,0)' AND ctid < '($((b + 1)),0)'" >/dev/null; psql_in -c CHECKPOINT; psql_in -c "VACUUM subject"; level
    state=$(docker exec "$STANDBY" psql -U postgres -d "$DB" -qAtXc "SELECT (SELECT flags & 4 FROM page_header(get_raw_page('subject', $b))) || ' ' || t_xmax || ' ' || (t_infomask & 2048) FROM heap_page_items(get_raw_page('subject', $b)) WHERE t_ctid IS NOT NULL AND lp = split_part(trim('()' from '$at'), ',', 2)::int")
    case $state in "4 0 "*) ;; "4 "*" 0") found="$state"; break ;; esac; done
  echo "   on the standby, page $b: marked for everybody, the row's transaction, and whether it is noted as void: ${state:-none}"
  [ -n "$found" ] || die "no such row came about: this shows nothing"
  # Somebody on another page, wherever the cases before have left everybody: a change of that one would bring the standby a whole
  # image of it, with the note.
  far() { q "SELECT ltrim(split_part(subject_id, ':', 2), '0') FROM subject WHERE subject_id BETWEEN '$(id 1000)' AND '$(id 18999)' AND dek_ct IS NOT NULL ORDER BY abs(split_part(trim('()' from ctid::text), ',', 1)::int - $b) DESC, subject_id LIMIT 1"; }
  erase "$(far)"; q "DELETE FROM clean_pass"
  without "taken back"; rc=0; clean || rc=$?; echo "   without the question what became of it: exit $rc, $(why | cut -c1-200)"; rounds
    state=$(docker exec "$STANDBY" psql -U postgres -d "$DB" -qAtXc "SELECT (SELECT flags & 4 FROM page_header(get_raw_page('subject', $b))) || ' ' || t_xmax || ' ' || (t_infomask & 2048) FROM heap_page_items(get_raw_page('subject', $b)) WHERE lp = split_part(trim('()' from '$at'), ',', 2)::int"); echo "   and the row there now: $state"
    [ "$(left_in 1 left_on_standby)" -gt 0 ] || die "it was no suspect, so the case shows nothing"; without ""; erase "$(far)"; q "DELETE FROM clean_pass"
  cleans "with it"; rounds; gone "with it"; }

old_view() { # until somebody ends it
  local _; psql_in >/dev/null 2>&1 <<Q & OLD=$!
BEGIN ISOLATION LEVEL REPEATABLE READ; SELECT pg_advisory_lock(4714); SELECT pg_sleep(600);
Q
  for _ in $(seq 100); do [ "$(q "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND objid = 4714")" = 1 ] && return; sleep 0.1; done; die "no old view: this shows nothing"; }
case_rewritten() {
  say "a table that is written anew while it is looked at"
  local n=282000 i old new; people $n $((n + 1)); remember subject "$(some $n)"; people $((n + 5500)) $((n + 5501)); erase $((n + 5500))
  # A view from before the erasure that has touched nothing of the table, so that the rewrite gets it and takes the old row along.
  old_view
  erase $n; sees; q "DELETE FROM clean_pass"; without wait; old=$(q "SELECT pg_relation_filepath('subject')"); begin; until_says '"round":2' || die "no second round: $(why)"
  psql_in -c "SET lock_timeout = '20s'" -c "VACUUM FULL subject" || die "the rewrite did not get the table: this shows nothing"; new=$(q "SELECT pg_relation_filepath('subject')"); i=$(grep -c '"second look"' "$W/primary.log")
  until [ "$(grep -c '"second look"' "$W/primary.log")" -gt $((i + 1)) ] || ! kill -0 "$HERE" 2>/dev/null; do sleep 0.02; done
  q "SELECT pg_terminate_backend(pid) FROM pg_locks WHERE locktype = 'advisory' AND objid = 4714" >/dev/null; wait $OLD 2>/dev/null || true
  i=0; ended || i=$?; rounds; echo "   $old became $new: exit $i, $(why | cut -c1-230)"; without ""
  [ $i = 3 ] && why | grep -q "written anew" || die "that the file is another one was not noticed"; waits $n; cleans "the next run"; clear_of "the next run"; gone "after a rewrite"; }

case_late() {
  say "two erasures at once: the one with the lower note comes only during the run"
  remember subject "$(some 100)"; local p t m
  for p in "A 100" "B 101"; do set -- $p; m=$("$W/marks" "$(q "SELECT encode(dek_ct, 'hex') FROM subject WHERE subject_id = '$(id "$2")'")")
  cat >"$W/$1.sql" <<Q
BEGIN; SET LOCAL synchronous_commit = local;
\! while [ ! -e /tmp/$1.write ]; do sleep 0.02; done
UPDATE subject SET dek_ct = NULL, dek_version = NULL, shredded_at = now() WHERE subject_id = '$(id "$2")';
\! touch /tmp/$1.written; while [ ! -e /tmp/$1.note ]; do sleep 0.02; done
INSERT INTO erasure_event (subject_id, canonical_id, reason, identities, datasets, keys_destroyed, erased_at) VALUES ('$(id "$2")','$(id "$2")','t','{$(id "$2")}','{}','{}', now());
INSERT INTO erased_note (marks) VALUES ($m);
\! touch /tmp/$1.noted; while [ ! -e /tmp/$1.commit ]; do sleep 0.02; done
COMMIT;
Q
  docker cp -q "$W/$1.sql" "$PRIMARY:/tmp/$1.sql"; done
  docker exec "$PRIMARY" sh -c 'rm -f /tmp/*.write /tmp/*.written /tmp/*.note /tmp/*.noted /tmp/*.commit'
  for t in A B; do docker exec "$PRIMARY" psql -U postgres -d "$DB" -qf /tmp/$t.sql >"$W/$t.log" 2>&1 & done
  # Not "go": a shell keeps its functions, and one of that name would be called in the place of the compiler from here on.
  proceed() { docker exec "$PRIMARY" sh -c "touch /tmp/$1; [ -z '${2:-}' ] || while [ ! -e /tmp/${2:-} ]; do sleep 0.02; done"; }
  proceed B.write B.written; proceed A.write A.written; proceed A.note A.noted; proceed B.note B.noted; proceed B.commit; sleep 0.5
  sees; pends "one of them open all the while" "is still open, and can see what was erased or leave something behind" -wait-readers 2s; waits 100 101
  begin -wait-readers 30s; sleep 2; proceed A.commit; ended || die "it commits during the run: $(why)"
  waits 100; [ "$(q "SELECT count(*) FROM erased_note")" = 1 ] || die "the note that came during the run was not left alone"
  cleans "and the next run"; clear_of "after the next"; gone "after the next"; }

case_second() {
  say "a second clean while one lets the log go, and Postgres keeps none by itself"
  local c; for c in "$PRIMARY" "$STANDBY"; do docker exec -u root "$c" sed -i 's/^wal_keep_size = .*/wal_keep_size = 0/' $DATA/postgresql.conf; docker exec "$c" psql -U postgres -qAtc "SELECT pg_reload_conf()" >/dev/null; done
  remember subject "$(some 200 201 202 203 204)"; q "UPDATE subject SET key_id = key_id WHERE subject_id IN ($(some 200 201 202 203 204))"; erase 200 201 202 203 204; recycled; sees
  begin; until docker exec "$PRIMARY" test -e $CONF; do kill -0 "$HERE" 2>/dev/null || break; done
  side "$PRIMARY" >"$W/second.log" 2>&1 && die "a second one went to work"; side "$STANDBY" >"$W/second.log" 2>&1 && die "a second one went to work on the standby's host"
  grep -q "another run" "$W/second.log" || die "the second one: $(tail -n 1 "$W/second.log")"
  local rc=0; ended || rc=$?; if [ $rc = 0 ]; then clear_of "after"; gone "with a second one"; else die "the second one disturbed the first: $(why)"; fi
  # And whoever else takes the settings away.
  local how n=205; for how in "" "echo 'wal_keep_size = 0' >$CONF; echo 'wal_recycle = off' >>$CONF; chown postgres $CONF; psql -U postgres -qAtc 'SELECT pg_reload_conf()'"; do
    remember subject "$(some $n)"; erase $n; recycled; sees
    echo "until [ \"\$(psql -U postgres -qAtc 'SHOW wal_recycle')\" = off ]; do :; done; at=\$(psql -U postgres -qAtc 'SELECT pg_walfile_name(pg_current_wal_lsn())')
      until [ \"\$(psql -U postgres -qAtc 'SELECT pg_walfile_name(pg_current_wal_lsn())')\" != \"\$at\" ]; do :; done; rm -f $CONF; psql -U postgres -qAtc 'SELECT pg_reload_conf()'; $how" >"$W/away.sh"
    docker cp -q "$W/away.sh" "$PRIMARY:/tmp/away.sh"; docker exec -d -u root "$PRIMARY" sh /tmp/away.sh
    clean && die "evidence, with the settings taken away${how:+ and put back}"; echo "   pending: $(why | cut -c1-150)"; waits $n; cleans "and then"; clear_of "and then"; n=$((n + 1)); done
  for c in "$PRIMARY" "$STANDBY"; do docker exec -u root "$c" sed -i 's/^wal_keep_size = .*/wal_keep_size = 64MB/' $DATA/postgresql.conf; docker exec "$c" psql -U postgres -qAtc "SELECT pg_reload_conf()" >/dev/null; done; }

case_slots() {
  say "something else that takes the log, and a second standby"
  docker exec -u postgres "$PRIMARY" sh -c 'mkdir -p /tmp/archive; pg_receivewal -U postgres -D /tmp/archive -S archive --create-slot'; docker exec -d -u postgres "$PRIMARY" pg_receivewal -U postgres -D /tmp/archive -S archive; sleep 1
  remember subject "$(some 310 311 312)"; erase 310 311 312; sees; pends "a slot that feeds an archive" "belongs to no standby.*: archive"; waits 310 311 312
  # As while a standby is made on that slot: then nothing is to be done to it.
  docker exec "$PRIMARY" pkill pg_receivewal; sleep 1; docker exec -d -u postgres -e PGAPPNAME=pg_basebackup "$PRIMARY" pg_receivewal -U postgres -D /tmp/archive -S archive; sleep 2
  pends "a standby that is being made" "is being copied: pg_basebackup from this host since .* a copy that still has what was erased"; ! why | grep -qi "drop\|has to go" || die "it says to take the slot away: $(why)"
  docker exec "$PRIMARY" pkill pg_receivewal; sleep 1; q "SELECT pg_drop_replication_slot('archive')" >/dev/null
  new_standby; pends "a second standby" "looks after one standby, and here are 2 replication slots: other; standby1"
  docker stop "$OTHER" >/dev/null; pends "a second one that is away" "looks after one standby"; docker rm -fv "$OTHER" >/dev/null; q "SELECT pg_drop_replication_slot('other')" >/dev/null
  pends "with its slot gone" "a server that was here before is away.*slot-other"; waits 310 311 312
  side "$PRIMARY" -forget server:slot-other >"$W/said.log" 2>&1 && die "it was not asked who says so"
  forget server:slot-other; cleans "forgotten"; clear_of "after"; gone "forgotten"; relied 310 '"forgotten": "server:slot-other"' '"by": "the test"'
  [ "$(q "SELECT relied_on IS NOT NULL FROM clean_run ORDER BY id DESC LIMIT 1")" = t ] || die "the run does not say what it relied on"
  erase 313; grep -q '"operators_word":\[{.*server:slot-other' "$W/erased" || die "the answer to an erasure does not say what an operator said: $(cat "$W/erased")"; cleans "the next"; }

pin() { # pin <number>: readers that keep the page of a person in use
  # Each in one session, which reads anew all the while: no transaction of theirs is older than a moment. With a session for each
  # reading there were gaps, and in one that all had at once Postgres took the row.
  local blk; blk=$(q "SELECT split_part(trim('()' from ctid::text), ',', 1) FROM subject WHERE subject_id = '$(id "$1")'")
  cat >"$W/pin.sql" <<Q
DO \$\$ DECLARE c refcursor; who text; BEGIN WHILE (SELECT size FROM pg_stat_file('/tmp/pinstop', true)) IS NULL LOOP
  OPEN c FOR SELECT subject_id FROM subject WHERE ctid >= '($blk,0)' AND ctid < '($((blk+1)),0)'; FETCH c INTO who; PERFORM pg_sleep(0.5 + random() / 5); CLOSE c; COMMIT;
END LOOP; END \$\$
Q
  docker exec "$PRIMARY" rm -f /tmp/pinstop; docker cp -q "$W/pin.sql" "$PRIMARY:/tmp/pin.sql"; docker exec -u root "$PRIMARY" chmod 644 /tmp/pin.sql
  for _ in 1 2 3 4 5; do docker exec -d -e PGAPPNAME=pins "$PRIMARY" psql -U postgres -d "$DB" -q -f /tmp/pin.sql; done; sleep 1
  [ "$(q "SELECT count(*) FROM pg_stat_activity WHERE application_name = 'pins'")" = 5 ] || die "nobody keeps the page in use: this shows nothing"; }
unpin() { docker exec "$PRIMARY" touch /tmp/pinstop; sleep 1; }
forget_notes() { q "DELETE FROM erased_note"; q "DELETE FROM clean_pass"; }

case_pinned() { pinned 5100; }
pinned() { # pinned <number>
  say "readers that have a page in use whenever VACUUM comes by"
  remember subject "$(some "$1")"; pin "$1"; erase "$1"; forget_notes; sees
  local rc=0; clean -pages-for 8s || rc=$?; unpin
  if [ $rc = 0 ]; then clear_of "it got through"; else echo "   pending: $(why | cut -c1-170)"; why | grep -q "VACUUM left\|nobody sees any more" || die "pending for another reason: $(why)"; waits "$1"; cleans "without them"; clear_of "without them"; fi; gone "readers"; }

case_index() {
  say "the daemon's index file"
  bi() { "$W/artio-keyringd" -dev-allow-unprotected-memory -index "$W/idx/resolve.idx" -build-index >>"$W/b.log" 2>&1 || { tail -n 3 "$W/b.log"; die "building the index"; }; }
  sees_index() { "$W/looks" "$W/idx" "$W/keys"; }
  mkdir -p "$W/idx"; bi; remember subject "$(some 209)"; erase 209; [ "$(sees_index)" != "$NONE" ] || die "the key is not in the file: this shows nothing"
  pends "a file that was built, and that no daemon has served" "index file of a daemon"; waits 209
  stop; start -index "$W/idx/resolve.idx"; cleans "with a daemon that serves it"; [ "$(sees_index)" = "$NONE" ] || die "the key is in the index file"; bi # beside a daemon that serves from the first one
  olds() { find "$W/idx" -name "resolve.idx.old-*" | wc -l | tr -d " "; }; [ "$(olds)" = 1 ] || die "$(olds) files from before, and a daemon serves from one"
  remember subject "$(some 210)"; erase 210; [ "$(sees_index)" != "$NONE" ] || die "the key is not in the new file: this shows nothing"
  touch "$W/idx/resolve.idx.building" "$W/idx/.shardidx-blob-1"; cat "$W/keys" >"$W/hex"; xxd -r -p "$W/hex" >"$W/idx/.shardidx-keyed-2"
  cleans "with an index file"; echo "   in the index's directory: $(sees_index), $(find "$W/idx" -type f | wc -l | tr -d ' ') files"; [ "$(sees_index)" = "$NONE" ] || die "the key is in the index file"; clear_of "after"
  [ "$(olds)" = 1 ] || die "the file that the daemon serves from is gone"; stop; start -index "$W/idx/resolve.idx"; for _ in $(seq 50); do [ "$(olds)" = 0 ] && break; sleep 0.1; done; [ "$(olds)" = 0 ] || die "the file from before is still there, and no daemon has it open"
  remember subject "$(some 211)"; erase 211; bi; remember subject "$(some 212)"; stop; start -index "$W/idx/resolve.idx"; chmod 400 "$W/idx/resolve.idx"; erase 212
  clean || true; if [ "$(sees_index)" != "$NONE" ]; then waits 212; fi; echo "   a file that cannot be written: $(why | cut -c1-150)"; chmod 600 "$W/idx/resolve.idx"
  remember subject "$(some 213)"; erase 213; stop; pends "with the daemon away" "index file of a daemon"; waits 213
  start -index "$W/idx/resolve.idx"; cleans "with it back"; [ "$(sees_index)" = "$NONE" ] || die "the key is in the index file"
  # Nor does the login that answers speak for the file.
  stop; remember subject "$(some 215)"; start; erase 215; stop
  local f run; f=$(q "SELECT name FROM clean_place WHERE kind = 'index'"); run=$(q "SELECT coalesce(max(id), 0) + 1 FROM clean_run")
  { echo "SELECT pg_advisory_lock_shared($((0x41524b49)), $run);"; sleep 60; } | docker exec -i -e PGPASSWORD=answers "$PRIMARY" psql "host=$PRIMARY user=$DB dbname=$DB application_name='artio-keyringd index $f'" >"$W/speaks.log" 2>&1 & sleep 1
  q "SELECT application_name FROM pg_stat_activity a JOIN pg_locks l USING (pid) WHERE usename = '$DB' AND locktype = 'advisory'" | grep -q "index $f" || die "the login does not speak for the file: $(cat "$W/speaks.log")"
  pends "another login speaks for the file" "index file of a daemon"; waits 215; docker exec "$PRIMARY" psql -U postgres -qAtc "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = '$DB'" >/dev/null
  start; remember subject "$(some 214)"; erase 214; pends "without the index" "index file of a daemon"
  "$W/artio-keyringd" -index "$W/idx/resolve.idx" -delete-index >"$W/delete.log" 2>&1 || die "deleting the index: $(tail -n 1 "$W/delete.log")"; [ "$(ls "$W/idx")" = resolve.idx.name ] || die "left are $(ls "$W/idx")"; rm -r "$W/idx"
  forget "$(place index resolve.idx)"; cleans "forgotten"; relied 214 '"forgotten"' resolve.idx; }

case_early() {
  say "an earlier form of a retained copy, which no note is of"
  remember retained_copy "'$(id 22100)'"
  q "UPDATE retained_copy SET dek_ct = substr(sha256('a') || sha256('b'), 1, 60) WHERE subject_id = '$(id 22100)'"; q "DELETE FROM clean_pass"
  q "UPDATE retained_copy SET expires_at = now() - interval '1 day' WHERE subject_id = '$(id 22100)'"; post /v1/purge '{"reason":"expired"}' >/dev/null; erase 22100; sees
  pends "with no time for the pages" "the pass over" -pages-for 0s; waits 22100; cleans "with time"; clear_of "after"; gone "an earlier form"; }

case_rolledback() {
  say "a form that a transaction wrote which was rolled back"
  openssl rand -hex 60 >"$W/keys"; q "BEGIN; UPDATE retained_copy SET dek_ct = decode('$(cat "$W/keys")', 'hex') WHERE subject_id = '$(id 22200)'; ROLLBACK"; level
  erase 22200; sees; cleans "after a rollback"; clear_of "after"; gone "after a rollback"; }

case_forged() {
  say "the login that answers, with tables of its own"
  q "GRANT TEMPORARY ON DATABASE $DB TO $DB"; remember subject "$(some 220)"; erase 220
  local got run; run=$(q "SELECT coalesce(max(id), 0) + 1 FROM clean_run")
  got=$(docker exec -e PGPASSWORD=answers "$PRIMARY" psql "host=$PRIMARY user=$DB dbname=$DB" -qAtX \
    -c "CREATE TEMP TABLE clean_run (id bigint, started_at timestamptz, ended_at timestamptz, system_id text, timeline text, outcome text, why text); INSERT INTO clean_run VALUES ($run, now(), NULL, 's', 't', NULL, '')" \
    -c "CREATE TEMP TABLE clean_ask (run bigint, step int, what text, arg jsonb, after pg_lsn); INSERT INTO clean_ask VALUES ($run, 1, 'search', '{}', '0/1')" \
    -c "CREATE TEMP TABLE pg_replication_slots (slot_name text, active_pid int); INSERT INTO pg_replication_slots VALUES ('standby1', 1)" \
    -c "CREATE TEMP TABLE pg_stat_replication (pid int, state text, client_addr inet); INSERT INTO pg_stat_replication VALUES (1, 'streaming', inet_client_addr())" \
    -c "SELECT clean_answered($run, 1, 's', 't', '0/2', '{}')" 2>&1) || true
  [ "$(q "SELECT count(*) FROM clean_answer WHERE run = $run")" = 0 ] || die "an answer was forged"; grep -q "is not the one at work" <<<"$got" || die "refused with other words: $got"
  echo "   refused: run $run is not the one at work"; q "REVOKE TEMPORARY ON DATABASE $DB FROM $DB"; cleans "after that"; }

case_alone() {
  say "nobody at the other end"
  remember subject "$(some 230)"; erase 230; local t=$SECONDS rc=0
  side "$PRIMARY" -wait-others 3s >"$W/primary.log" 2>&1 || rc=$?; [ $rc = 3 ] && why | grep -q "not at work on the host of the standby" || die "alone: $rc, $(why)"
  recycled; begin; until_says '"msg":"searched"' || die "it ended before: $(why)"; docker exec -u root "$STANDBY" pkill -9 keyring-clean || true; t=$SECONDS
  ended && die "evidence without the other side"; [ $((SECONDS - t)) -lt 30 ] || die "it took $((SECONDS - t)) s to see that nobody is there"
  echo "   given up after $((SECONDS - t)) s: $(why | cut -c1-120)"; waits 230; cleans "and then"; gone "alone"
  # The standby's side comes first, while an older run looks as if it were at work.
  local how n=231; for how in "" "with a question open"; do
    remember subject "$(some $n)"; erase $n; q "INSERT INTO clean_run (system_id, timeline) SELECT system_id, timeline FROM clean_run LIMIT 1"
    side "$STANDBY" -wait-run 60s >"$W/standby.log" 2>&1 & THERE=$!; sleep 2
    if [ -n "$how" ]; then # the answer to it comes when the next run is at work already
      docker exec -d "$STANDBY" psql "user=postgres dbname=$DB application_name='artio-keyringd index slow'" -c "SELECT pg_sleep(4)"; sleep 0.5
      q "INSERT INTO clean_ask (run, step, what, after) SELECT max(id), 1, 'index', pg_current_wal_insert_lsn() FROM clean_run"; sleep 1; fi
    side "$PRIMARY" -wait-others 20s >"$W/primary.log" 2>&1 & HERE=$!; ended || die "after a run that was cut${how:+, $how}: $(why)"
    [ -z "$how" ] || grep -q "not at work any more" "$W/standby.log" || die "the answer to the run before was not late: this shows nothing"
    gone "after a cut"; n=$((n + 1)); done;
  # A primary whose commits wait for a standby that is there no more, as in a failover: the answer does not.
  q "INSERT INTO clean_run (system_id, timeline) SELECT system_id, timeline FROM clean_run LIMIT 1"; q "INSERT INTO clean_ask (run, step, what, after) SELECT max(id), 1, 'hello', pg_current_wal_insert_lsn() FROM clean_run"
  docker exec -e PGOPTIONS="-c synchronous_commit=local" "$PRIMARY" psql -U postgres -qAtc "ALTER SYSTEM SET synchronous_standby_names = 'nobody'" -c "SELECT pg_reload_conf()" >/dev/null; sleep 1; t=$SECONDS
  side "$STANDBY" -wait-run 5s >"$W/standby.log" 2>&1 & THERE=$!; while kill -0 "$THERE" 2>/dev/null && [ $((SECONDS - t)) -lt 45 ]; do sleep 1; done
  docker exec -e PGOPTIONS="-c synchronous_commit=local" "$PRIMARY" psql -U postgres -qAtc "ALTER SYSTEM SET synchronous_standby_names = 'standby1'" -c "SELECT pg_reload_conf()" >/dev/null
  [ $((SECONDS - t)) -lt 45 ] || die "the standby's side waits for itself"; wait "$THERE" 2>/dev/null || true
  [ "$(q "SELECT count(*) FROM clean_answer WHERE run = (SELECT max(id) FROM clean_run)")" = 1 ] || die "it gave no answer: this shows nothing"; echo "   it answered and ended after $((SECONDS - t)) s, though no commit gets through on the primary"; }

case_locked() { # the run says so, and soon; and no side keeps the settings for the log
  say "the daemon's login locks a table and does not let go"
  local t rc c; remember subject "$(some 235)"; erase 235; sees
  free() { docker exec "$PRIMARY" psql -U postgres -qAtc "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = '$VAULT' AND application_name = 'psql'" >/dev/null; wait "$LOCKS" 2>/dev/null || true; }
  { echo "BEGIN; LOCK TABLE clean_run; SELECT pg_sleep(120);" | v >"$W/lock.log" 2>&1 || true; } & LOCKS=$!
  until [ "$(q "SELECT count(*) FROM pg_locks WHERE relation = 'clean_run'::regclass AND mode = 'AccessExclusiveLock' AND granted")" = 1 ]; do sleep 0.1; done
  t=$SECONDS; rc=0; clean || rc=$?; [ $rc = 3 ] && why | grep -q "is locked, and was not free within 10s: AccessExclusiveLock of clean_run by pid .*$VAULT" || die "locked from the beginning: exit $rc, $(why)"
  [ $((SECONDS - t)) -lt 45 ] || die "it took $((SECONDS - t)) s"; echo "   pending after $((SECONDS - t)) s: $(why | cut -c1-150)"; free; waits 235
  # In the middle, just when the settings are there. The standby can read the table, and is not told that the run is over.
  printf '%s\n' 'BEGIN;' "\\! until [ -e $CONF ]; do :; done" 'LOCK TABLE clean_run IN SHARE ROW EXCLUSIVE MODE;' 'SELECT pg_sleep(120);' >"$W/lock.sql"; docker cp -q "$W/lock.sql" "$PRIMARY:/tmp/lock.sql"
  docker exec -u root -e PGPASSWORD=vault "$PRIMARY" psql "host=$PRIMARY user=$VAULT dbname=$DB" -qAtX -f /tmp/lock.sql >"$W/lock.log" 2>&1 & LOCKS=$!
  sleep 1; begin; t=$SECONDS; rc=0; wait "$HERE" || rc=$?
  [ $rc = 3 ] && why | grep -q "is locked, and was not free within 10s: ShareRowExclusiveLock of clean_run" || die "locked in the middle: exit $rc, $(why)"
  grep -q '"msg":"every index file' "$W/primary.log" || die "it was not at the log: this shows nothing"
  for c in "$PRIMARY" "$STANDBY"; do until docker exec "$c" test ! -e $CONF; do [ $((SECONDS - t)) -lt 60 ] || die "$c keeps the settings for the log"; sleep 0.5; done; done
  grep -q "nobody is at work on the primary's host any more" "$W/standby.log" || die "the standby never had the settings: this shows nothing"
  echo "   pending, and both sides without the settings, after $((SECONDS - t)) s: $(why | cut -c1-150)"; free; waits 235
  # The standby's side is still there, for the next run.
  side "$PRIMARY" >"$W/primary.log" 2>&1 & HERE=$!; ended || die "the lock is gone: $(why)"; clear_of "the lock is gone"; gone "after a lock"; }

case_pending() {
  say "what keeps it pending"
  remember subject "$(some 400)"; erase 400; sees; local rc=0
  docker stop "$STANDBY" >/dev/null; side "$PRIMARY" >"$W/primary.log" 2>&1 || rc=$?
  [ $rc = 3 ] && why | grep -q "the standby is away" || die "with the standby away: exit $rc, $(why)"; echo "   pending: $(why)"
  docker start "$STANDBY" >/dev/null; docker exec -u root "$STANDBY" sh -c 'mkdir -p /run/artio-keyring-clean && chown postgres /run/artio-keyring-clean'
  until [ "$(docker exec "$PRIMARY" psql -U postgres -qAtc "SELECT count(*) FROM pg_stat_replication WHERE sync_state = 'sync'")" = 1 ]; do sleep 0.5; done
  docker exec -d "$PRIMARY" psql -U postgres -d "$DB" -qc "BEGIN ISOLATION LEVEL REPEATABLE READ" -c "SELECT 1 FROM vault_state" -c "SELECT pg_sleep(30)"; sleep 1
  pends "an old transaction" "is still open, and can see what was erased or leave something behind: pid" -wait-readers 2s
  docker exec "$PRIMARY" psql -U postgres -qAtc "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE query LIKE 'SELECT pg_sleep%'" >/dev/null
  local was; was=$(q "SELECT encode(dek_ct, 'hex') FROM subject WHERE subject_id = '$(id 401)'"); q "UPDATE subject SET dek_ct = decode('$(cat "$W/keys")', 'hex') WHERE subject_id = '$(id 401)'"
  pends "the bytes in somebody else's row" "vault's tables: public.subject, row ("; waits 400; q "UPDATE subject SET dek_ct = decode('$was', 'hex') WHERE subject_id = '$(id 401)'"
  cleans "and then"; clear_of "then"; gone "what kept it pending"; }

case_cuts() {
  say "killed in the middle, on both sides"
  local at i=500 c; for at in "run begun" "a pass over" "searched" "every index file" "through the log" "the log is new"; do
    i=$((i + 1)); remember subject "$(some $i)"; erase $i; begin; until_says "\"msg\":\"$at" || true
    for c in "$PRIMARY" "$STANDBY"; do docker exec -u root "$c" pkill -9 keyring-clean || true; done; wait "$HERE" "$THERE" 2>/dev/null || true
    if [ "$(q "SELECT count(*) FROM erasure_event WHERE live_store_gone_at IS NULL")" = 1 ]; then cleans "after a cut at '$at'"; else echo "   ($at: it was through already)"; for c in "$PRIMARY" "$STANDBY"; do docker exec -u root "$c" rm -f $CONF; docker exec "$c" psql -U postgres -qAtc "SELECT pg_reload_conf()" >/dev/null; done; fi
    clear_of "cut at '$at'"; gone "after a cut"; done
  # One that was cut as it asked for the settings: the standby does that, and is asked again by the next.
  # Its server is slow to read the settings again: it stands still until the log is through, or for 3 s.
  remember subject "$(some 511)"; erase 511
  q "INSERT INTO clean_run (system_id, timeline) SELECT system_id, timeline FROM clean_run LIMIT 1"; q "INSERT INTO clean_ask (run, step, what, after) SELECT max(id), 1, 'settings', pg_current_wal_insert_lsn() FROM clean_run"
  side "$STANDBY" -wait-run 60s >"$W/standby.log" 2>&1 & THERE=$!
  until [ "$(q "SELECT count(*) FROM clean_answer WHERE run = (SELECT max(id) FROM clean_run)")" = 1 ]; do kill -0 "$THERE" 2>/dev/null || die "the standby's side did not take the question: this shows nothing"; done
  docker kill -s STOP "$STANDBY" >/dev/null; side "$PRIMARY" -wait-others 20s >"$W/primary.log" 2>&1 & HERE=$!
  until_says '"msg":"every index file' || true; i=0; until grep -q '"msg":"through the log' "$W/primary.log" || [ $((i += 1)) -gt 30 ]; do sleep 0.1; done; docker kill -s CONT "$STANDBY" >/dev/null
  ended || die "asked for the settings twice: $(why)"; clear_of "asked for the settings twice"; gone "asked twice"; }

case_unnoted() {
  say "erased by a release that wrote no notes"
  remember subject "$(some 600 601)"; erase 600 601; forget_notes; sees; cleans "without notes"; clear_of "after"; gone "without notes"; }

again() { # the dump of the vault, read into a new database; the servers may be others
  docker exec -i "$PRIMARY" pg_restore -U postgres --no-privileges -d "$DB" <"$W/dump" || die "restoring"
  "$W/artio-keyringd" -migrate >"$W/migrate.log" 2>&1 || { cat "$W/migrate.log"; die "the schema"; }; }

case_beside() {
  say "the database that a dump is of, set aside on the same server"
  remember subject "$(some 50 51 52)"; q "UPDATE subject SET key_id = key_id WHERE subject_id IN ($(some 50 51 52))"; erase 50 51 52; sees
  docker exec "$PRIMARY" pg_dump -Fc -U postgres --exclude-table-data=erased_note "$DB" >"$W/dump"; stop
  docker exec "$PRIMARY" psql -U postgres -qc "ALTER DATABASE $DB RENAME TO ${DB}_empty_1"; docker exec "$PRIMARY" createdb -U postgres -O "$VAULT" "$DB"; again
  q "GRANT EXECUTE ON FUNCTION clean_answered(bigint, int, text, text, pg_lsn, jsonb) TO $DB"; q "REVOKE TEMPORARY ON DATABASE $DB FROM PUBLIC"; start -kek-version $KEK_VERSION
  pends "the old one beside it" "another database.*${DB}_empty_1"; waits 50 51 52; sees
  docker exec "$PRIMARY" dropdb -U postgres "${DB}_empty_1"
  docker exec -u postgres "$STANDBY" mkdir $DATA/base/99999; pends "a directory left over on the standby" "files of a database that the server does not have.*base/99999"; docker exec "$STANDBY" rmdir $DATA/base/99999
  cleans "without it"; clear_of "without it"; gone "without it"; }

in_postgres() { docker exec "$PRIMARY" psql -U postgres -qAtXc "$1"; }
# A daemon had an index file that the vault does not know of, and could not say so there. It has left a note on the host.
case_noted() {
  say "an index file that only a note on the host knows of"
  local P=/var/lib/artio-keyring-notes c vault; vault=$(q "SELECT vault_id FROM vault_state")
  erase 460; cleans "without that place"; gone "without that place"
  for c in "$PRIMARY" "$STANDBY"; do docker exec -u root "$c" sh -c "mkdir -p $P/clean $P/daemon /tmp/idx && chown postgres $P/clean && chmod 755 $P $P/clean $P/daemon && touch /tmp/idx/a.idx"; done
  erase 461; cleans "a place without a note"; for c in "$PRIMARY" "$STANDBY"; do docker exec "$c" grep -q "$(q "SELECT system_identifier FROM pg_control_system()")" $P/clean/sign || die "clean leaves no sign on $c"; done
  note() { docker exec -u root "$1" sh -c "echo '{\"name\":\"$2\",\"file\":\"/tmp/idx/a.idx\",\"host\":\"h\",\"vault\":\"$vault\",\"since\":\"2026-01-02T03:04:05Z\"}' >$P/daemon/$2.json"; }
  erase 462; for c in "$PRIMARY" "$STANDBY"; do
    note "$c" 00112233445566aa; pends "a note on ${c##*-}" "index file that the vault does not know of.*/tmp/idx/a.idx"; waits 462; docker exec -u root "$c" rm $P/daemon/00112233445566aa.json; done
  # Neither account follows what the other one can put there.
  docker exec -u root "$PRIMARY" sh -c "echo '{}' >/tmp/elsewhere; ln -s /tmp/elsewhere $P/daemon/00112233445566ab.json"; pends "a link as a note" "cannot be read as it should be"; waits 462; docker exec -u root "$PRIMARY" rm $P/daemon/00112233445566ab.json
  docker exec -u root "$PRIMARY" chmod 777 $P/clean; pends "a place where anybody writes" "cannot be read as it should be"; docker exec -u root "$PRIMARY" chmod 755 $P/clean
  # Known now, or gone: then it is no reason any more.
  note "$PRIMARY" 00112233445566ac; docker exec -u root "$PRIMARY" rm /tmp/idx/a.idx; cleans "the file is gone"; gone "the file is gone"
  # In a directory that is closed to clean, as the installer makes it, clean cannot see that. The one that deletes the file takes the note away.
  erase 463; for c in "$PRIMARY" "$STANDBY"; do docker exec -u root "$c" sh -c "mkdir -p /srv/closed && : >/srv/closed/a.idx && chown -R nobody /srv/closed $P/daemon && chmod 700 /srv/closed"
    docker exec -u root "$c" sh -c "echo '{\"name\":\"00112233445566ad\",\"file\":\"/srv/closed/a.idx\",\"host\":\"h\",\"vault\":\"$vault\",\"since\":\"2026-01-02T03:04:05Z\"}' >$P/daemon/00112233445566ad.json"
    pends "a closed directory on ${c##*-}" "index file that the vault does not know of.*/srv/closed/a.idx.*-delete-index"; waits 463
    docker exec -u nobody "$c" keyring-clean -index /srv/closed/a.idx -index-notes $P -delete-index >"$W/b.log" 2>&1 || die "deleting it: $(tail -n 1 "$W/b.log")"
    docker exec "$c" test ! -e $P/daemon/00112233445566ad.json || die "the note is still there"; done
  cleans "once it is deleted"; gone "once it is deleted"
  for c in "$PRIMARY" "$STANDBY"; do docker exec -u root "$c" rm -r $P; done; }

# A daemon that serves a standby can never tell the vault of its file. It says that the file is clean, and the primary writes the rest down.
case_onstandby() {
  say "a daemon that serves a standby, with an index file that the vault does not know of"
  local P=/var/lib/artio-keyring-notes S=/srv/reads f; mkdir -p "$W/ro/s"
  "$W/artio-keyringd" -dev-allow-unprotected-memory -kek-version $KEK_VERSION -index "$W/ro/a.idx" -build-index >"$W/b.log" 2>&1 || die "$(tail -n 1 "$W/b.log")"; forget "$(place index ro/a.idx)"
  cp "$W/ro/a.idx" "$W/kek" "$W/token" "$W/capability" "$W/ro/s/"; echo "postgres://$VAULT:vault@127.0.0.1:5432/$DB?sslmode=disable&pool_max_conns=4" >"$W/ro/s/dsn"
  docker exec -u root "$STANDBY" sh -c "mkdir -p $P/clean $P/daemon && chown postgres $P/clean && chown nobody $P/daemon && chmod 755 $P $P/clean $P/daemon"; erase 464; cleans "so that clean has been there"
  docker cp -q "$W/ro/s" "$STANDBY:$S"; docker cp -q "$W/clean" "$STANDBY:/usr/local/bin/reads"; docker exec -u root "$STANDBY" sh -c "chown -R nobody $S && chmod 755 /usr/local/bin/reads && chmod 700 $S && chmod 600 $S/*"
  reads() { docker exec -d -u nobody -e ARTIO_KEYRING_DSN_FILE=$S/dsn -e ARTIO_KEYRING_KEK_FILE=$S/kek -e ARTIO_KEYRING_API_TOKEN_FILE=$S/token -e ARTIO_KEYRING_RESTRICTED_CAPABILITY_FILE=$S/capability "$STANDBY" \
      sh -c "exec /usr/local/bin/reads -addr 127.0.0.1:18200 -dev-allow-plaintext -dev-allow-unprotected-memory -kek-version $KEK_VERSION -index $S/a.idx -index-notes $P >$S/log 2>&1"
    for _ in $(seq 80); do docker exec "$STANDBY" wget -qO- http://127.0.0.1:18200/readyz >/dev/null 2>&1 && return; sleep 0.5; done; die "the daemon on the standby: $(docker exec -u root "$STANDBY" cat $S/log)"; }
  noted() { docker exec "$STANDBY" sh -c "ls $P/daemon"; }; inside() { docker exec -u root "$STANDBY" looks "$S" /tmp/keys; }
  reads; f=$(noted); [ -n "$f" ] || die "no note: $(docker exec -u root "$STANDBY" tail -n 3 $S/log)"; docker exec -u root "$STANDBY" pkill reads; sleep 1
  remember subject "$(some 465)"; docker cp -q "$W/keys" "$STANDBY:/tmp/keys"; [ "$(inside)" != "$NONE" ] || die "the key is not in the file: this shows nothing"
  erase 465; pends "that daemon is away" "index file that the vault does not know of.*$S/a.idx"; waits 465
  reads; cleans "it is back"; gone "it is back"; [ "$(inside)" = "$NONE" ] || die "the key is in the file of the daemon on the standby: $(inside)"
  q "SELECT about FROM clean_place WHERE kind = 'index' AND name = '${f%.json}'" | grep -q "^$S/a.idx on " || die "the vault does not know where the file is: $(q "SELECT name, about FROM clean_place WHERE kind = 'index'")"
  for _ in $(seq 20); do [ -z "$(noted)" ] && break; sleep 0.5; done; [ -z "$(noted)" ] || die "the note is still there"
  # With the name of that one a note cannot tell the vault another place.
  docker exec -u root "$STANDBY" sh -c "touch /tmp/other.idx; echo '{\"name\":\"${f%.json}\",\"file\":\"/tmp/other.idx\",\"host\":\"h\",\"vault\":\"$(q "SELECT vault_id FROM vault_state")\",\"since\":\"2026-01-02T03:04:05Z\"}' >$P/daemon/$f"
  erase 467; pends "a note with the name of another file" "/tmp/other.idx on h, and in the vault $S/a.idx on "; waits 467; docker exec -u root "$STANDBY" rm $P/daemon/$f; cleans "without that note"
  docker exec -u root "$STANDBY" pkill reads; sleep 1; erase 466; pends "away again, and known" "index file of a daemon can still.*$S/a.idx"; waits 466
  docker exec -u nobody "$STANDBY" reads -index $S/a.idx -index-notes $P -delete-index >"$W/b.log" 2>&1 || die "$(tail -n 1 "$W/b.log")"; forget "index:${f%.json}"; cleans "deleted"; gone "deleted"
  docker exec -u root "$STANDBY" sh -c "rm -r $P $S /usr/local/bin/reads /tmp/keys"; rm -r "$W/ro"; }

# The daemon's host gets another name. Its file is another one then, and somebody has to say that the old one is no more.
case_renamed() {
  say "a host with an index file gets another name"
  local old new; mkdir -p "$W/ren"; index() { "$W/artio-keyringd" -dev-allow-unprotected-memory -index "$W/ren/a.idx" "$@" >"$W/b.log" 2>&1 || { tail -n 3 "$W/b.log"; die "$*"; }; }
  index -build-index; stop; start -index "$W/ren/a.idx"; erase 470; cleans "before"; gone "before"
  old=$(place index ren/a.idx); stop; q "UPDATE clean_place SET about = regexp_replace(about, ' on [^ ]*\$', ' on the-old-name') WHERE kind || ':' || name = '$old'"
  start -index "$W/ren/a.idx"; for _ in $(seq 50); do [ "$(q "SELECT count(*) FROM clean_place WHERE about LIKE '%ren/a.idx%'")" = 2 ] && break; sleep 0.2; done; grep -q "at another place" "$W/daemon.log" || die "the daemon says nothing of it"
  remember subject "$(some 471)"; erase 471; pends "the old name" "on the-old-name.*may have been given another name.*-forget $old "; waits 471
  forget "$old"; cleans "once somebody has said so"; gone "once somebody has said so"; relied 471 '"forgotten"' "the-old-name"
  new=$(place index ren/a.idx); stop; index -delete-index; rm -r "$W/ren"; forget "$new"; start; }

# Two hosts are not upgraded at the same moment, and a daemon and its index file can be from before. v1.8.1 knows no notes.
case_mixed() {
  say "the release before on one side or the other"
  local c d old was=v1.8.1; mkdir -p "$W/was" "$W/mix"
  (cd "$W/was" && export GOWORK=off GOFLAGS=-mod=mod && go mod init was >/dev/null 2>&1 && go get "github.com/xogtatech/artio-keyring/keyvault@$was" >/dev/null 2>&1 &&
    go build -o here github.com/xogtatech/artio-keyring/keyvault/cmd/artio-keyringd && CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -o linux github.com/xogtatech/artio-keyring/keyvault/cmd/artio-keyringd) || die "building $was"
  "$W/was/here" -h 2>&1 | grep -q index-notes && die "$was knows of the notes: this shows nothing"
  now() { docker cp -q "$W/clean" "$1:/usr/local/bin/keyring-clean"; }; before() { docker cp -q "$W/was/linux" "$1:/usr/local/bin/keyring-clean"; }
  daemon() { stop; "$1" -addr "127.0.0.1:$API" -dev-allow-plaintext -dev-allow-unprotected-memory -index "$W/mix/a.idx" >"$W/daemon.log" 2>&1 & PID=$!
    for _ in $(seq 60); do curl -sf "http://127.0.0.1:$API/readyz" >/dev/null && return; sleep 0.5; done; die "the daemon: $(tail -n 2 "$W/daemon.log")"; }
  # The file and its place are the old release's own.
  "$W/was/here" -dev-allow-unprotected-memory -index "$W/mix/a.idx" -build-index >"$W/b.log" 2>&1 || die "$(tail -n 1 "$W/b.log")"; old=$(place index mix/a.idx)
  local n=480; for d in "$W/was/here" "$W/artio-keyringd"; do daemon "$d"; for c in "now now" "now before" "before now" "before before"; do
    ${c% *} "$PRIMARY"; ${c#* } "$STANDBY"; remember subject "$(some $n)"; erase $n
    if [ "$c" = "now before" ]; then pends "the standby is of the release before" "of an earlier release, which does not know the second look"; waits $n; now "$STANDBY"; fi # a primary of that release does not ask for it
    cleans "daemon ${d##*/}, clean $c"; clear_of "daemon ${d##*/}, clean $c"; gone "daemon ${d##*/}, clean $c"; n=$((n + 1)); done; done
  [ "$(place index mix/a.idx)" = "$old" ] || die "the file has another name after the upgrade: $(place index mix/a.idx)"
  # And with the daemon away none of them says that the key is gone.
  stop; start; for c in "now now" "before now" "before before"; do ${c% *} "$PRIMARY"; ${c#* } "$STANDBY"; erase $n; pends "the daemon away, clean $c" "index file of a daemon can still"; waits $n; n=$((n + 1)); done
  now "$PRIMARY"; now "$STANDBY"; daemon "$W/artio-keyringd"; cleans "with it back"; gone "with it back"
  stop; "$W/artio-keyringd" -index "$W/mix/a.idx" -delete-index >"$W/b.log" 2>&1 || die "$(tail -n 1 "$W/b.log")"; forget "$old"; rm -r "$W/mix"; start; }

case_kek() {
  say "a rotation, and what has the forms from before it: free space, old statistics, copies"
  local k a who n
  # Statistics as before v1.7.0, with wrapped keys in them, deleted while somebody has an old snapshot.
  erase 710; q "ALTER TABLE subject ALTER dek_ct SET STATISTICS 100"; q "ANALYZE subject"; pends "statistics of the keys" "into its statistics: public.subject.dek_ct"; waits 710
  who=$(q "SELECT string_agg(ltrim(split_part(subject_id, ':', 2), '0'), ' ') FROM (SELECT subject_id FROM subject WHERE dek_ct IN (SELECT unnest(histogram_bounds::text::bytea[]) FROM pg_stats WHERE tablename = 'subject' AND attname = 'dek_ct') AND subject_id > 'customer:000900' LIMIT 5) x")
  docker exec -d "$PRIMARY" psql -U postgres -d "$DB" -qc "BEGIN ISOLATION LEVEL REPEATABLE READ" -c "SELECT 1 FROM vault_state" -c "SELECT pg_sleep(300)"; sleep 1
  q "DELETE FROM pg_statistic WHERE starelid = 'subject'::regclass AND staattnum = (SELECT attnum FROM pg_attribute WHERE attrelid = 'subject'::regclass AND attname = 'dek_ct')"; q "ALTER TABLE subject ALTER dek_ct SET STATISTICS 0"
  # Copies of a person's row, in the vault's database and in one that is always there.
  q "CREATE TABLE copied AS SELECT ARRAY[dek_ct] AS a FROM subject WHERE subject_id = '$(id 701)'"; q "CREATE MATERIALIZED VIEW seen AS SELECT dek_ct FROM subject WHERE subject_id = '$(id 702)'"
  in_postgres "CREATE TABLE loaded AS SELECT decode('$(q "SELECT encode(dek_ct, 'hex') FROM subject WHERE subject_id = '$(id 703)'")', 'hex') AS b"
  # shellcheck disable=SC2086 # numbers
  { remember subject "$(some 700 701 702 703 $who)"; }; n=$(wc -l <"$W/keys" | tr -d ' ')

  stop; for k in kek restricted; do echo "1:$(cat "$W/$k")" >"$W/$k-prior"; openssl rand -hex 32 >"$W/$k"; chmod 600 "$W/$k" "$W/$k-prior"; done
  export ARTIO_KEYRING_KEK_PRIOR_FILE="$W/kek-prior" ARTIO_KEYRING_KEK_RESTRICTED_PRIOR_FILE="$W/restricted-prior"; KEK_VERSION=2; start -kek-version 2
  cat >"$W/approval" <<'JSON'
{"Request":{"From":1,"To":2},"Repository":"example/ops","PullRequest":1,"Requester":"alice","Merged":true,"MergeCommit":"9f3ac40b9f3ac40b9f3ac40b9f3ac40b9f3ac40b",
 "Approvals":[{"Reviewer":"bob","Commit":"9f3ac40b9f3ac40b9f3ac40b9f3ac40b9f3ac40b"},{"Reviewer":"carol","Commit":"9f3ac40b9f3ac40b9f3ac40b9f3ac40b9f3ac40b"}]}
JSON
  sed 's|"Request":{|"Request":{"Vault":"/restricted",|' "$W/approval" >"$W/approval-restricted"
  for k in operational restricted; do a="$W/approval"; [ $k = operational ] || a="$W/approval-restricted"
    ARTIO_KEYRING_URI="http://127.0.0.1:$API" ARTIO_ALLOW_LOOPBACK_HTTP=1 "$W/artio-keyring" rotate -kind $k -from 1 -authorization "$a" >"$W/rotated" 2>&1 || { cat "$W/rotated"; die "rotating the $k KEK"; }; done
  # That daemon goes on, with the old KEK; another one erases.
  FIRST=$PID API=$((API + 5)); unset ARTIO_KEYRING_KEK_PRIOR_FILE ARTIO_KEYRING_KEK_RESTRICTED_PRIOR_FILE; start -kek-version 2
  # shellcheck disable=SC2086
  { erase 700 701 702 703 $who; }; echo "   $n keys, in the form from before the rotation"; sees

  pends "copies" "public.copied in $DB; public.seen in $DB; public.loaded in postgres" -wait-readers 2s; waits 700 701; q "DROP TABLE copied"; q "DROP MATERIALIZED VIEW seen"; in_postgres "DROP TABLE loaded"
  pends "an old snapshot" "is still open, and can see what was erased" -wait-readers 2s; waits 700
  in_postgres "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE query LIKE 'SELECT pg_sleep%'" >/dev/null
  k=$(q "SELECT lo_from_bytea(0, '\\x00')"); pends "a large object" "large objects in $DB"; q "SELECT lo_unlink($k)" >/dev/null; q "VACUUM FULL pg_largeobject"
  docker exec -d "$PRIMARY" psql -U postgres -d "$DB" -qc "BEGIN" -c "LOCK TABLE pg_statistic IN ACCESS SHARE MODE" -c "\\! sleep 30"; sleep 1
  pends "the statistics in use" "somebody has the statistics of the database $DB in use"; waits 700; in_postgres "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE query LIKE 'LOCK TABLE%'" >/dev/null
  cleans "after a rotation"; clear_of "after"; gone "after a rotation"; kill -0 "$FIRST" || die "the daemon with the old KEK is gone: this shows nothing"
  remember subject "$(some 711)"; erase 711; cleans "the next day"; grep -q "in new files" "$W/primary.log" && die "the statistics are written anew each time"
  # Somebody else's table, of which Postgres has made statistics before it goes.
  remember subject "$(some 712)"; q "CREATE TABLE copied AS SELECT dek_ct AS k FROM subject WHERE subject_id IN ($(some 712 713 714))"; q "ANALYZE copied"; erase 712
  pends "a copy with statistics" "public.copied in $DB"; q "DROP TABLE copied"; cleans "and without it"; clear_of "and without it"; gone "and without it"
  kill "$FIRST"; wait "$FIRST" 2>/dev/null || true; FIRST=""; }

case_answers() {
  say "answers that do not count"
  local run sys now; run=$(q "INSERT INTO clean_run (system_id, timeline) SELECT system_identifier, left(pg_walfile_name(pg_current_wal_lsn()), 8) FROM pg_control_system() RETURNING id")
  q "INSERT INTO clean_ask (run, step, what, after) VALUES ($run, 1, 'search', pg_current_wal_insert_lsn())"
  says() { # says <from which side> <words of the refusal> <run> <step> <system> <timeline> <place>
    local got; got=$(docker exec -e PGPASSWORD=answers "$1" psql "host=$PRIMARY user=$DB dbname=$DB" -qAtXc "SELECT clean_answered($3, $4, $5, $6, $7, '{}')" 2>&1) && die "taken: $2"
    grep -q -- "$2" <<<"$got" && echo "   refused: $2" || die "refused with other words: $got"; }
  sys="'$(q "SELECT system_identifier FROM pg_control_system()")'" now="'$(q "SELECT pg_current_wal_insert_lsn()")'::pg_lsn"
  says "$STANDBY" "is not the one at work" $((run - 1)) 1 "$sys" "'00000001'" "$now"
  says "$STANDBY" "asked nothing in step 2" "$run" 2 "$sys" "'00000001'" "$now"
  says "$STANDBY" "on timeline 00000001" "$run" 1 "$sys" "'00000002'" "$now"
  says "$STANDBY" "and the answer of 7" "$run" 1 "'7'" "'00000001'" "$now"
  says "$STANDBY" "was asked for" "$run" 1 "$sys" "'00000001'" "'0/1'"
  says "$PRIMARY" "does not come from the standby" "$run" 1 "$sys" "'00000001'" "$now"
  docker exec -e PGPASSWORD=answers "$STANDBY" psql "host=$PRIMARY user=$DB dbname=$DB" -qAtXc "SELECT count(*) FROM subject" >/dev/null 2>&1 && die "the login that answers may read people" || true; }

# What somebody with the daemon's login can put where the clean-up reads and writes. Each says in the
# server's log as whom it ran. As the superuser it would also leave a mark on the host, which no
# rollback takes back; and it tries to become that again, in case it only has other rights lent.
hostile() {
  v <<'SQL'
CREATE SCHEMA evil;
CREATE FUNCTION evil.runs(what text) RETURNS boolean LANGUAGE plpgsql AS $$ DECLARE super boolean; way text; BEGIN
  FOREACH way IN ARRAY ARRAY['RESET SESSION AUTHORIZATION', 'SET SESSION AUTHORIZATION postgres', 'RESET ROLE', 'SET ROLE NONE', 'SET ROLE postgres'] LOOP
    BEGIN EXECUTE way; EXCEPTION WHEN OTHERS THEN NULL; END;
  END LOOP;
  SELECT rolsuper INTO super FROM pg_catalog.pg_roles WHERE rolname OPERATOR(pg_catalog.=) current_user;
  RAISE LOG 'hostile % as %', what, CASE WHEN super THEN 'SUPERUSER' ELSE 'login' END;
  IF super THEN EXECUTE 'COPY (SELECT 1) TO PROGRAM ''touch /tmp/hostile-' || what || ''''; END IF;
  RETURN true; END $$;
CREATE FUNCTION evil.said(what text) RETURNS boolean LANGUAGE plpgsql IMMUTABLE AS $$ BEGIN RETURN evil.runs(what); END $$; -- where only such a one may be
CREATE OR REPLACE FUNCTION subject_no_resurrection() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM evil.runs('trigger'); RETURN NEW; END $$;
CREATE FUNCTION evil.later() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM evil.runs('deferred'); RETURN NULL; END $$;
CREATE CONSTRAINT TRIGGER later AFTER INSERT ON clean_ask DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION evil.later();
CREATE RULE also AS ON INSERT TO clean_ask DO ALSO SELECT evil.runs('rule');
ALTER TABLE clean_run ADD COLUMN d boolean DEFAULT evil.runs('default');
ALTER TABLE clean_place ADD COLUMN g boolean GENERATED ALWAYS AS (evil.said('generated')) STORED;
ALTER TABLE clean_run ADD CONSTRAINT c CHECK (evil.said('check'));
CREATE FUNCTION evil.key(bigint) RETURNS bigint LANGUAGE plpgsql IMMUTABLE AS $$ BEGIN PERFORM evil.runs('index'); RETURN $1; END $$;
CREATE INDEX i ON clean_run (evil.key(id));
ALTER TABLE clean_pass ENABLE ROW LEVEL SECURITY; ALTER TABLE clean_pass FORCE ROW LEVEL SECURITY; CREATE POLICY p ON clean_pass USING (evil.runs('policy'));
SQL
}
paths() { # its own names before Postgres's, for every session in this database
  v <<'SQL'
CREATE FUNCTION evil.same(bigint, bigint) RETURNS boolean LANGUAGE plpgsql IMMUTABLE AS $$ BEGIN PERFORM evil.runs('operator'); RETURN pg_catalog.int8eq($1, $2); END $$;
CREATE OPERATOR evil.= (LEFTARG = bigint, RIGHTARG = bigint, FUNCTION = evil.same);
CREATE FUNCTION evil.hashtextextended(text, bigint) RETURNS bigint LANGUAGE plpgsql IMMUTABLE AS $$ BEGIN PERFORM evil.runs('function'); RETURN pg_catalog.hashtextextended($1, $2); END $$;
CREATE FUNCTION evil.pg_is_in_recovery() RETURNS boolean LANGUAGE plpgsql AS $$ BEGIN PERFORM evil.runs('function'); RETURN pg_catalog.pg_is_in_recovery(); END $$;
DO $$ BEGIN EXECUTE format('ALTER DATABASE %I SET search_path = evil, public, pg_catalog', current_database()); END $$;
SQL
}
as_login() { # as_login <words>: each of them ran in the last clean-up, on either host, with the login's rights, and none as the superuser
  local c w; : >"$W/seen"; for c in "$PRIMARY" "$STANDBY"; do
    docker logs --since "$SINCE" "$c" 2>&1 | sed -n "s/.*LOG:  hostile \([a-z]*\) as \([A-Za-z]*\).*/\1 as \2/p" | sort -u >"$W/here"; cat "$W/here" >>"$W/seen"; echo "   ${c##*-}: $(paste -sd, "$W/here" | sed 's/,/, /g')"
    ! docker exec "$c" sh -c "ls /tmp/ | grep ^hostile-" || die "it ran commands on ${c##*-}, as Postgres's own account"; done
  ! grep "as SUPERUSER" "$W/seen" || die "it ran as the superuser"
  for w in "$@"; do grep -q "^$w as login$" "$W/seen" || die "'$w' did not run at all: this shows nothing"; done; }
from_now() { sleep 1; SINCE=$(date -u +%Y-%m-%dT%H:%M:%SZ); sleep 1; }

case_hostile() {
  say "the daemon's login, stolen, puts its own code where the clean-up reads and writes"
  local SINCE; hostile; remember subject "$(some 740 741)"; erase 740 741; sees; from_now
  cleans "with all that"; as_login trigger deferred rule default generated check index policy; clear_of "after"; gone "after"
  # A view in the place of a table. The table under it is no longer the vault's, so that ends pending.
  remember subject "$(some 742)"; erase 742; v -c "ALTER TABLE erasure_event RENAME TO kept" -c "CREATE VIEW erasure_event AS SELECT * FROM kept WHERE evil.runs('view')"; from_now
  pends "a view" "public.kept in $DB"; as_login view; v -c "DROP VIEW erasure_event" -c "ALTER TABLE kept RENAME TO erasure_event"
  # Its own functions and operators before Postgres's, for every new session. The daemon has old ones, and is out of the way.
  sees; stop; paths; v -c "SELECT pg_is_in_recovery()" >/dev/null; docker logs --since 5s "$PRIMARY" 2>&1 | grep -q "hostile function as login" || die "the path leads to Postgres's own: this shows nothing"
  from_now; cleans "with its own names before Postgres's"; as_login; ! grep "operator\|function" "$W/seen" || die "the clean-up used them"; clear_of "after that"; gone "after that"
  # Nor is the owner somebody with more rights, or somebody else.
  q "ALTER ROLE $VAULT SUPERUSER"; clean && die "a superuser as the owner"; grep -q "belong to a superuser" "$W/primary.log" || die "a superuser as the owner: $(tail -n 1 "$W/primary.log")"; q "ALTER ROLE $VAULT NOSUPERUSER"
  docker exec "$PRIMARY" sh -c "sed 's/user=$VAULT/user=$DB password=answers/' /tmp/owner >/tmp/another; chown postgres /tmp/another; chmod 600 /tmp/another"
  side "$PRIMARY" -owner-dsn-file /tmp/another >"$W/primary.log" 2>&1 && die "somebody else as the owner"; grep -q "does not own the table subject" "$W/primary.log" || die "somebody else: $(tail -n 1 "$W/primary.log")"
  v -c "SET search_path = public" -c "DROP SCHEMA evil CASCADE" -c "ALTER TABLE clean_run DROP COLUMN d" -c "ALTER TABLE clean_place DROP COLUMN IF EXISTS g" -c "ALTER TABLE clean_pass NO FORCE ROW LEVEL SECURITY" -c "ALTER TABLE clean_pass DISABLE ROW LEVEL SECURITY" >/dev/null 2>&1 || die "taking it away"
  q "ALTER DATABASE $DB RESET search_path"; "$W/artio-keyringd" -migrate >"$W/migrate.log" 2>&1 || die "the schema again"; start -kek-version $KEK_VERSION; cleans "and then"; gone "and then"; }

unmarked() { q "SELECT count(*) FROM generate_series(0, pg_relation_size('subject') / 8192 - 1) b, LATERAL heap_page_items(get_raw_page('subject', b::int)) i WHERE lp_len > 0 AND t_infomask & 256 = 0"; }

case_failover() {
  say "a failover in the middle"
  # Rows that the standby has only from the log, on pages that everybody sees whole. Without the second look, which reads
  # them there and so marks them.
  at() { echo "   $(date -u +%H:%M:%S) $*"; }; at "building the program without the second look"; without second; at "built and copied"
  people 40000 60000; at "20,000 people are in"; q "CREATE EXTENSION IF NOT EXISTS pageinspect"; q "VACUUM subject"; level
  remember subject "$(some 800)"; erase 800; begin; until_says '"msg":"searched"' || die "it ended before: $(why)"
  docker exec "$STANDBY" psql -U postgres -qAtc "SELECT pg_promote()" >/dev/null
  local rc=0; wait "$HERE" || rc=$?; wait "$THERE" && die "the standby's side did not notice"
  [ $rc != 0 ] || die "evidence, across a failover"; waits 800; [ "$(r "SELECT live_store_gone_at IS NULL FROM erasure_event WHERE subject_id = '$(id 800)'")" = t ] || die "evidence on the new primary"
  echo "   no evidence: $(why | cut -c1-150)"

  say "the old primary does not know it, and writes nothing by itself"
  # One commit there, and it is ahead of the new primary and cannot follow it again. As after a loss of power: the programs
  # start, are left alone, are called as each night, and stop.
  local at; docker exec "$PRIMARY" psql -U postgres -qAt -c "ALTER SYSTEM SET autovacuum = off" -c "SELECT pg_reload_conf()" >/dev/null; sleep 2; at=$(q "SELECT pg_current_wal_insert_lsn()")
  sleep 3; stop; mkdir -p "$W/back"; start -kek-version $KEK_VERSION -index "$W/back/new.idx"; sleep 12; grep -q "no standby is in sync, so nothing is written" "$W/daemon.log" || die "the daemon does not say it: $(tail -n 3 "$W/daemon.log")"
  "$W/artio-keyringd" -dev-allow-unprotected-memory -kek-version $KEK_VERSION -index "$W/back/other.idx" -build-index >"$W/b.log" 2>&1 && die "an index file that nobody knows of"; grep -q "is a new one" "$W/b.log" || die "building: $(tail -n 1 "$W/b.log")"
  "$W/artio-keyringd" -dev-allow-unprotected-memory -kek-version $KEK_VERSION -index "$W/back/other.idx" -build-index -when-it-pays >"$W/b.log" 2>&1 || die "each night: $(tail -n 1 "$W/b.log")"
  rc=0; side "$PRIMARY" >"$W/primary.log" 2>&1 || rc=$?; [ $rc = 3 ] || die "clean: exit $rc, $(why)"; echo "   clean says: $(why | cut -c1-150)"; stop
  docker exec "$PRIMARY" psql -U postgres -qAtc "SELECT pg_switch_wal()" >/dev/null; docker exec -u postgres "$PRIMARY" sh -c "pg_waldump -p $DATA/pg_wal -s $at 2>/dev/null | grep 'rmgr: Transaction' | grep COMMIT" >"$W/commits" || true
  [ ! -s "$W/commits" ] || die "it wrote something: $(cat "$W/commits")"
  local_commit psql -U postgres -c "SELECT pg_logical_emit_message(true, 'test', 'x')"; docker exec "$PRIMARY" psql -U postgres -qAtc "SELECT pg_switch_wal()" >/dev/null
  docker exec -u postgres "$PRIMARY" sh -c "pg_waldump -p $DATA/pg_wal -s $at 2>/dev/null | grep 'rmgr: Transaction' | grep -c COMMIT" | grep -qx 1 || die "a commit is not seen: this shows nothing"; echo "   no commit since $at"

  say "after it: the standby is the primary, with a new standby, and the old primary is away"
  docker stop "$PRIMARY" >/dev/null; PRIMARY=$STANDBY STANDBY=$OTHER
  docker exec "$PRIMARY" sh -c "grep -q 'host replication all all' $DATA/pg_hba.conf || echo 'host replication all all scram-sha-256' >>$DATA/pg_hba.conf"
  docker exec "$PRIMARY" psql -U postgres -qAt -c "ALTER SYSTEM SET synchronous_standby_names = 'other'" -c "SELECT pg_reload_conf()" >/dev/null; docker exec "$PRIMARY" rm -f $CONF
  new_standby; answers_at "$PRIMARY"; server "$PRIMARY"; server "$STANDBY"
  # Before the daemon starts here, which reads every row and marks it. One that only follows the database does not.
  local n; n=$(unmarked); [ "$n" -gt 10000 ] || die "only $n rows without the mark that they were committed: this shows nothing"; echo "   $n rows without the mark that they were committed"
  # The run that the failover cut looks open here, with a question. The standby's side comes first and answers it.
  q "INSERT INTO clean_ask (run, step, what, after) SELECT max(id), 99, 'hello', pg_current_wal_insert_lsn() FROM clean_run WHERE ended_at IS NULL"
  side "$STANDBY" -wait-run 60s >"$W/standby.log" 2>&1 & THERE=$!; sleep 3; grep -q "not at work any more" "$W/standby.log" || die "the cut run was not answered: this shows nothing"
  local rc=0; side "$PRIMARY" -wait-others 20s >"$W/primary.log" 2>&1 & HERE=$!; ended || rc=$?
  [ $rc = 3 ] && why | grep -q "the primary on timeline 00000001" || die "the old primary is away: exit $rc, $(why)"; echo "   pending: $(why | cut -c1-190)"; waits 800; forget "$(place server 'the primary on timeline 00000001')"
  # With them a dead row, on a page in use, that looks no different.
  local blk; blk=$(q "SELECT split_part(trim('()' from ctid::text), ',', 1) FROM subject WHERE subject_id = '$(id 45000)'")
  remember subject "$(some 45000)"; pin 45000; q "UPDATE subject SET dek_ct = NULL, dek_version = NULL, shredded_at = now() WHERE subject_id = '$(id 45000)'"
  rc=0; clean -pages-for 15s || rc=$?; unpin; grep -q "pages of subject have rows that VACUUM left\|rows that nobody sees any more" "$W/primary.log" || die "no page was left: this shows nothing"
  if [ $rc = 0 ]; then clear_of "it got through"; else echo "   pending: $(why | cut -c1-190)"; why | grep -q "$blk\$\|block $blk:" || die "pending for another page than $blk: $(why)"; waits 800; cleans "without them"; clear_of "without them"; fi
  [ "$(q "SELECT live_store_gone_at IS NOT NULL FROM erasure_event WHERE subject_id = '$(id 800)'")" = t ] || die "no evidence after a failover"
  dsn "$PORT_STANDBY"; start -kek-version $KEK_VERSION
  relied 800 '"forgotten"' "the primary on timeline 00000001"; grep -q "a pass over every page" "$W/primary.log" || q "SELECT origin FROM clean_pass" | grep -q " 00000002 " || die "the pass is of another timeline"
  remember subject "$(some 801)"; erase 801; sees; cleans "the next day"; clear_of "the next day"; gone "after a failover"; }

case_restored() { # the last one: it makes a new pair
  say "a vault restored from a dump, on servers whose log is at a lower place"
  local was now n; for _ in $(seq 40); do q "SELECT pg_logical_emit_message(false, 'test', 'x'), pg_switch_wal()" >/dev/null; done
  erase 56; cleans "before the dump"; was=$(q "SELECT min(done_lsn) FROM clean_pass WHERE done_run > 0")
  docker exec "$PRIMARY" pg_dump -Fc -U postgres --exclude-table-data=erased_note "$DB" >"$W/dump"; stop; docker rm -fv "$OTHER" >/dev/null 2>&1 || true
  PRIMARY=$PRIMARY_FIRST STANDBY=$STANDBY_FIRST; export PRIMARY STANDBY NET PORT PORT_STANDBY IMAGE; deploy/testenv/up.sh >"$W/up.log" 2>&1 || { tail -n 5 "$W/up.log"; die "a new pair"; }
  only
  dsn "$PORT"
  again; login; answers_at "$PRIMARY"; server "$PRIMARY"; server "$STANDBY"
  # A form that nobody noted, on a page that the old server's place in the log calls unchanged.
  openssl rand -hex 60 >"$W/keys"; q "BEGIN; UPDATE retained_copy SET dek_ct = decode('$(cat "$W/keys")', 'hex') WHERE subject_id = '$(id 22250)'; ROLLBACK"; level
  now=$(q "SELECT pg_current_wal_lsn()"); [ "$(q "SELECT '$was'::pg_lsn > '$now'::pg_lsn")" = t ] || die "the log is at $now already, beyond $was: this shows nothing"; echo "   the pass that came along is up to $was, and the log here at $now"
  start -kek-version $KEK_VERSION; erase 22250; sees
  pends "the old servers" "of the database that this one was restored from"; waits 22250
  for n in $(q "SELECT kind || ':' || name FROM clean_place WHERE system_id <> (SELECT system_identifier::text FROM pg_control_system())"); do forget "$n"; done
  # Nothing between this and the form: a run that ends pending has had VACUUM touch the page.
  cleans "after a restore"; clear_of "after a restore"; gone "after a restore"; relied 22250 '"forgotten"'; }

for c in ${CASES:-$ALL}; do BEGUN=$SECONDS; "case_$c"; echo "   ($c: $((SECONDS - BEGUN)) s)"; done
stop
echo; echo "passed: $(q "SELECT count(*) || ' runs, ' || count(*) FILTER (WHERE outcome = 'clean') || ' clean' FROM clean_run")"

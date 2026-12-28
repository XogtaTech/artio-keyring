#!/bin/sh
# A primary with a synchronous standby, which is the only configuration in
# which Artio Keyring will mint a key.
#
# Every test until this script existed ran with -skip-replication-gate, so the
# gate itself had never been exercised against a real standby. A gate nobody
# has seen refuse is a gate nobody knows works.
#
# The primary starts WITHOUT synchronous_standby_names: with it set and no
# standby connected, every commit blocks — including the ones pg_basebackup
# needs to make.
set -eu

NET=${NET:-artio-keyring-dr}
PRIMARY=${PRIMARY:-artio-keyring-pg-primary}
STANDBY=${STANDBY:-artio-keyring-pg-standby}
VOLUME=${VOLUME:-artio-keyring-standby-data}
PORT=${PORT:-5456}
PORT_STANDBY=${PORT_STANDBY:-5457}
IMAGE=${IMAGE:-postgres:17-alpine}

say() { printf "\n\033[1m%s\033[0m\n" "$*"; }

"$(dirname "$0")"/down.sh >/dev/null 2>&1 || true

say "network"
docker network create "$NET" >/dev/null

say "primary on :$PORT"
docker run -d --name "$PRIMARY" --network "$NET" \
  -e POSTGRES_PASSWORD=dev -e POSTGRES_DB=artio_keyring -e PGDATA=/var/lib/postgresql/data -p "127.0.0.1:$PORT":5432 \
  "$IMAGE" \
  -c wal_level=replica -c max_wal_senders=8 -c hot_standby=on \
  -c synchronous_commit=on >/dev/null
printf "waiting for primary"
for _ in $(seq 1 60); do
  docker exec "$PRIMARY" pg_isready -h 127.0.0.1 -U postgres -q 2>/dev/null && break
  printf "."; sleep 1
done
echo " ready"

# The official image's pg_hba has no replication entry.
docker exec "$PRIMARY" sh -c \
  "echo 'host replication all all scram-sha-256' >> /var/lib/postgresql/data/pg_hba.conf"
docker exec "$PRIMARY" psql -U postgres -q -c "SELECT pg_reload_conf();" >/dev/null

say "base backup"
docker volume create "$VOLUME" >/dev/null
docker run --rm --network "$NET" -e PGPASSWORD=dev -v "$VOLUME":/data "$IMAGE" \
  sh -c "rm -rf /data/* && \
    pg_basebackup -h $PRIMARY -U postgres -D /data -Fp -Xs -R -S standby1 -C >/dev/null && \
    echo \"primary_conninfo = 'host=$PRIMARY user=postgres password=dev application_name=standby1'\" \
      >> /data/postgresql.auto.conf"
# The basebackup ran as root; the standby runs as postgres.
docker run --rm -v "$VOLUME":/d "$IMAGE" \
  sh -c 'chown -R postgres:postgres /d && chmod 0700 /d'

# A daemon of its own can run beside it, which locks its memory.
say "standby on :$PORT_STANDBY"
docker run -d --name "$STANDBY" --network "$NET" --user postgres --ulimit memlock=-1 -e PGDATA=/var/lib/postgresql/data \
  -v "$VOLUME":/var/lib/postgresql/data -p "127.0.0.1:$PORT_STANDBY":5432 "$IMAGE" >/dev/null
printf "waiting for standby"
for _ in $(seq 1 60); do
  docker exec "$STANDBY" pg_isready -h 127.0.0.1 -U postgres -q 2>/dev/null && break
  printf "."; sleep 1
done
echo " ready"

say "enforcing synchronous commit"
# Now, and only now, that a standby is streaming.
docker exec "$PRIMARY" psql -U postgres -q \
  -c "ALTER SYSTEM SET synchronous_standby_names = 'standby1';" >/dev/null
docker exec "$PRIMARY" psql -U postgres -q -c "SELECT pg_reload_conf();" >/dev/null

printf "waiting for standby to reach sync state"
for _ in $(seq 1 30); do
  state=$(docker exec "$PRIMARY" psql -U postgres -tA \
    -c "SELECT sync_state FROM pg_stat_replication WHERE application_name='standby1'" 2>/dev/null || true)
  [ "$state" = "sync" ] && break
  printf "."; sleep 1
done
echo " ${state:-none}"

say "state"
docker exec "$PRIMARY" psql -U postgres -tA -c \
  "SELECT 'synchronous_commit=' || current_setting('synchronous_commit')
        || ' standby_names=' || current_setting('synchronous_standby_names')"
docker exec "$PRIMARY" psql -U postgres -tA -c \
  "SELECT '  ' || application_name || ' ' || sync_state || ' (write_lag ' ||
          coalesce(write_lag::text,'-') || ', flush_lag ' ||
          coalesce(flush_lag::text,'-') || ')' FROM pg_stat_replication"

cat <<EOF

  The DSN is a secret (it carries the password): give it as a file. Secrets
  come from files by default; a plain ARTIO_KEYRING_* variable is refused.

    umask 077
    echo 'postgres://postgres:dev@localhost:$PORT/artio_keyring?sslmode=disable' > dsn
    ARTIO_KEYRING_DSN_FILE=\$PWD/dsn ARTIO_KEYRING_KEK_FILE=… ARTIO_KEYRING_API_TOKEN_FILE=… \\
      artio-keyringd -dev-allow-plaintext

  artio-keyringd will mint against this. To watch the gate refuse:
    docker stop $STANDBY     # new subjects now get 503; known ones still resolve
    docker start $STANDBY
EOF

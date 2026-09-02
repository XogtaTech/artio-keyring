#!/bin/zsh
# Tear the replicated pair down. Nothing here holds state worth keeping.
set -u
NET=${NET:-keyring-dr}
PRIMARY=${PRIMARY:-keyring-pg-primary}
STANDBY=${STANDBY:-keyring-pg-standby}
VOLUME=${VOLUME:-keyring-standby-data}

docker rm -f "$STANDBY" "$PRIMARY" >/dev/null 2>&1 || true
docker volume rm -f "$VOLUME" >/dev/null 2>&1 || true
docker network rm "$NET" >/dev/null 2>&1 || true
echo "torn down"

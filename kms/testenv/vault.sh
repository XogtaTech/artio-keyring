# shellcheck shell=bash disable=SC2034
# HashiCorp Vault Transit, for a script that tests a service with a real KMS.
# The script sources this file or ranger-kms.sh, which define the same things,
# and that is all that differs from one KMS to another. It sets, first:
#
#   W                           a new, empty directory of its own
#   KMS_KEYS=(a b)              the KMS keys it wants
#   KMS_GRANTS=("who a create" "who b open")   who may do what with them; each
#                               who gets $W/<who>.env, the environment its
#                               identity needs, one VAR=value to a line
#   die                         a function that ends the script
#
# and it finds here:
#
#   KMS_NAME, KMS_DENIED        the provider's name; what a denial says in a log
#   kms_name <key>              the key as the provider names it
#   kms_start, kms_stop         starts it with those keys and grants; removes it
#   kms_live_tests              runs the provider's conformance suite; from kms/
#   kms_pause, kms_resume       an outage
#   kms_rollover <key>          a new version of the key
#   kms_audited <log>           checks the KMS's own log against a service's
VAULT=${VAULT:-artio-kms-test-vault}
VAULT_PORT=${VAULT_PORT:-18594}
LOCALKMS=${LOCALKMS:-artio-kms-test-aws}
LOCALKMS_PORT=${LOCALKMS_PORT:-18595}
VAULT_IMAGE=hashicorp/vault@sha256:dfa48c2fa2b0099ccb47681ec5c4804bf5aec9d6879ecfee07ad4b92a5427ad6 # 2.2.2
LOCALKMS_IMAGE=nsmithuk/local-kms@sha256:360d7377b6f3687c89a622236791e4fa3f7316366267b437829edbdfa8a5fc60 # 3

KMS_NAME=vault-transit
KMS_DENIED="permission denied"
kms_name() { echo "transit/$1"; }

# v runs the vault command as root in the container.
v() { docker exec -i -e VAULT_ADDR=https://127.0.0.1:8200 -e VAULT_CACERT=/tmp/vault-ca.pem \
  -e "VAULT_TOKEN=$(cat "$W/root-token")" "$VAULT" vault "$@"; }

vault_ready() {
  for _ in $(seq 1 60); do
    docker cp "$VAULT:/tmp/vault-ca.pem" "$W/vault-ca.pem" >/dev/null 2>&1 &&
      curl -sf --cacert "$W/vault-ca.pem" "https://127.0.0.1:$VAULT_PORT/v1/sys/health" >/dev/null && return
    sleep 0.5
  done
  docker logs --tail 20 "$VAULT" >&2; die "Vault is not up"
}

kms_start() {
  local k g who key right
  kms_stop
  openssl rand -hex 16 > "$W/root-token"
  docker run -d --name "$VAULT" --cap-add IPC_LOCK -p "127.0.0.1:$VAULT_PORT:8200" \
    -e "VAULT_DEV_ROOT_TOKEN_ID=$(cat "$W/root-token")" "$VAULT_IMAGE" \
    server -dev -dev-tls -dev-tls-cert-dir=/tmp -dev-tls-san=127.0.0.1 -dev-listen-address=0.0.0.0:8200 >/dev/null
  vault_ready
  v audit enable file file_path=/tmp/audit.log >/dev/null
  v auth enable approle >/dev/null
  v secrets enable transit >/dev/null
  for k in "${KMS_KEYS[@]}"; do v write -f "transit/keys/$k" >/dev/null; done
  for g in "${KMS_GRANTS[@]}"; do
    read -r who key right <<<"$g"
    case $right in create) right=encrypt ;; open) right=decrypt ;; *) die "no such right: $g" ;; esac
    echo "path \"transit/$right/$key\" { capabilities = [\"update\"] }" >> "$W/$who.policy"
  done
  for g in "$W"/*.policy; do
    who=$(basename "$g" .policy)
    v policy write "$who" - < "$g" >/dev/null
    v write "auth/approle/role/$who" token_policies="$who" token_ttl=10s >/dev/null
    v write -f -field=secret_id "auth/approle/role/$who/secret-id" > "$W/$who.secret-id"
    cat > "$W/$who.env" <<ENV
VAULT_ADDR=https://127.0.0.1:$VAULT_PORT
VAULT_CACERT=$W/vault-ca.pem
VAULT_ROLE_ID=$(v read -field=role_id "auth/approle/role/$who/role-id")
VAULT_SECRET_ID_FILE=$W/$who.secret-id
ENV
  done
}

kms_live_tests() { # and an AWS KMS emulator, which has nothing else to test it with
  docker run -d --name "$LOCALKMS" -p "127.0.0.1:$LOCALKMS_PORT:8080" "$LOCALKMS_IMAGE" >/dev/null
  ARTIO_KEYRING_TEST_VAULT_ADDR="https://127.0.0.1:$VAULT_PORT" ARTIO_KEYRING_TEST_VAULT_CACERT="$W/vault-ca.pem" \
    ARTIO_KEYRING_TEST_VAULT_TOKEN="$(cat "$W/root-token")" \
    ARTIO_KEYRING_TEST_AWS_KMS_ENDPOINT="http://127.0.0.1:$LOCALKMS_PORT" \
    go test ./vaulttransit ./awskms -run TestLive -v -count=1
}

kms_pause() { docker pause "$VAULT" >/dev/null; }
kms_resume() { docker unpause "$VAULT" >/dev/null; vault_ready; }
kms_rollover() { v write -f "transit/keys/$1/rotate" >/dev/null; }
kms_audited() { # every request id the service logged is in Vault's audit
  local id n=0
  docker exec "$VAULT" cat /tmp/audit.log > "$W/vault-audit"
  while read -r id; do
    grep -q "$id" "$W/vault-audit" || die "Vault's audit has no request $id"; n=$((n + 1))
  done < <(sed -n 's/.*key custody.*kms_request_id"\{0,1\}[:=]"\{0,1\}\([0-9a-f-]\{30,\}\).*/\1/p' "$1")
  [ "$n" -gt 0 ] || die "$1 has no request id"
}
kms_stop() { docker rm -fv "$VAULT" "$LOCALKMS" >/dev/null 2>&1 || true; }

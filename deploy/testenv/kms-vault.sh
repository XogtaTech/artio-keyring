# shellcheck shell=bash disable=SC2034
# HashiCorp Vault Transit, for kms.sh, which sources this. What a provider's
# file defines is all that differs from one KMS to another:
#
#   KMS_NAME, KMS_OP, KMS_RES   the -kek-custody name and the two KMS keys
#   KMS_DENIED                  what a refused identity's log line says
#   kms_start                   starts it; writes $W/{custodian,primary,standby}.env
#   kms_live_tests              runs the provider's conformance suite
#   kms_pause, kms_resume       an outage
#   kms_rollover                a new version of the operational KMS key
#   kms_audited                 checks the KMS's own log against the daemon's
#   kms_stop                    removes it
VAULT=${VAULT:-artio-keyring-kms-vault}
VAULT_PORT=${VAULT_PORT:-18594}
LOCALKMS=${LOCALKMS:-artio-keyring-kms-aws}
LOCALKMS_PORT=${LOCALKMS_PORT:-18595}
VAULT_IMAGE=hashicorp/vault@sha256:dfa48c2fa2b0099ccb47681ec5c4804bf5aec9d6879ecfee07ad4b92a5427ad6 # 2.2.2
LOCALKMS_IMAGE=nsmithuk/local-kms@sha256:360d7377b6f3687c89a622236791e4fa3f7316366267b437829edbdfa8a5fc60 # 3

KMS_NAME=vault-transit KMS_OP=transit/keyring-operational KMS_RES=transit/keyring-restricted
KMS_DENIED="permission denied"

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

identity() { # identity <name> <path>...: an AppRole that may use those paths
  local name=$1 p; shift
  for p in "$@"; do echo "path \"transit/$p\" { capabilities = [\"update\"] }"; done | v policy write "$name" - >/dev/null
  v write "auth/approle/role/$name" token_policies="$name" token_ttl=5m >/dev/null
  v write -f -field=secret_id "auth/approle/role/$name/secret-id" > "$W/$name.secret-id"
  cat > "$W/$name.env" <<ENV
VAULT_ADDR=https://127.0.0.1:$VAULT_PORT
VAULT_CACERT=$W/vault-ca.pem
VAULT_ROLE_ID=$(v read -field=role_id "auth/approle/role/$name/role-id")
VAULT_SECRET_ID_FILE=$W/$name.secret-id
ENV
}

kms_start() {
  kms_stop
  openssl rand -hex 16 > "$W/root-token"
  docker run -d --name "$VAULT" --cap-add IPC_LOCK -p "127.0.0.1:$VAULT_PORT:8200" \
    -e "VAULT_DEV_ROOT_TOKEN_ID=$(cat "$W/root-token")" "$VAULT_IMAGE" \
    server -dev -dev-tls -dev-tls-cert-dir=/tmp -dev-tls-san=127.0.0.1 -dev-listen-address=0.0.0.0:8200 >/dev/null
  vault_ready
  v audit enable file file_path=/tmp/audit.log >/dev/null
  v auth enable approle >/dev/null
  v secrets enable transit >/dev/null
  v write -f "transit/keys/${KMS_OP#transit/}" >/dev/null
  v write -f "transit/keys/${KMS_RES#transit/}" >/dev/null
  identity custodian encrypt/keyring-operational encrypt/keyring-restricted decrypt/keyring-operational # decrypt to wrap again
  identity primary decrypt/keyring-operational decrypt/keyring-restricted
  identity standby decrypt/keyring-operational
}

kms_live_tests() {
  docker run -d --name "$LOCALKMS" -p "127.0.0.1:$LOCALKMS_PORT:8080" "$LOCALKMS_IMAGE" >/dev/null
  (cd kms && ARTIO_KEYRING_TEST_VAULT_ADDR="https://127.0.0.1:$VAULT_PORT" ARTIO_KEYRING_TEST_VAULT_CACERT="$W/vault-ca.pem" \
    ARTIO_KEYRING_TEST_VAULT_TOKEN="$(cat "$W/root-token")" \
    ARTIO_KEYRING_TEST_AWS_KMS_ENDPOINT="http://127.0.0.1:$LOCALKMS_PORT" \
    go test ./vaulttransit ./awskms -run TestLive -v -count=1)
}

kms_pause() { docker pause "$VAULT" >/dev/null; }
kms_resume() { docker unpause "$VAULT" >/dev/null; vault_ready; }
kms_rollover() { v write -f "transit/keys/${KMS_OP#transit/}/rotate" >/dev/null; }
kms_audited() { # every request id the primary logged is in Vault's audit
  local id n=0
  docker exec "$VAULT" cat /tmp/audit.log > "$W/vault-audit"
  while read -r id; do
    grep -q "$id" "$W/vault-audit" || die "Vault's audit has no request $id"; n=$((n + 1))
  done < <(sed -n 's/.*"msg":"key custody".*"kms_request_id":"\([^"]\{1,\}\)".*/\1/p' "$W/primary.log")
  [ "$n" -gt 0 ] || die "the primary logged no request id"
}
kms_stop() { docker rm -f "$VAULT" "$LOCALKMS" >/dev/null 2>&1 || true; }

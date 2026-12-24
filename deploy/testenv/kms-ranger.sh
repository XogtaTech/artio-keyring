# shellcheck shell=bash disable=SC2034
# Ranger KMS, for kms.sh, which sources this; kms-vault.sh says what each
# function is for. RANGER_DIR=<dir> uses a Ranger that is already up.
KMS_NAME=ranger-kms KMS_OP=keyring-operational KMS_RES=keyring-restricted
KMS_DENIED="not allowed to do 'DECRYPT_EEK'"
KMS_PORT=${KMS_PORT:-18596}

kms_start() {
  if [ -z "${RANGER_DIR:-}" ]; then
    R=$W/ranger
    deploy/testenv/ranger.sh up "$R"
  else
    R=$(cd "$RANGER_DIR" && pwd)
  fi
  local name
  for name in custodian primary standby; do
    cat > "$W/$name.env" <<ENV
RANGER_KMS_URL=https://localhost:$KMS_PORT/kms
RANGER_KMS_CACERT=$R/ca.pem
RANGER_KMS_PRINCIPAL=keyring-$name@RANGER.TEST
RANGER_KMS_KEYTAB=$R/keyring-$name.keytab
KRB5_CONFIG=$R/krb5.conf
ENV
  done
}

kms_live_tests() {
  (cd kms && ARTIO_KEYRING_TEST_RANGER_DIR="$R" ARTIO_KEYRING_TEST_RANGER_URL="https://localhost:$KMS_PORT/kms" \
    go test ./rangerkms -run TestLive -v -count=1)
}

kms_pause() { deploy/testenv/ranger.sh pause; }
kms_resume() { deploy/testenv/ranger.sh resume; sleep 2; }
kms_rollover() { deploy/testenv/ranger.sh rollover "$KMS_OP"; }

audited() { # audited <user> <access> <key> <0 or 1>
  local i
  for i in $(seq 1 30); do
    deploy/testenv/ranger.sh audit > "$W/ranger-audit"
    grep "\"reqUser\":\"$1\"" "$W/ranger-audit" | grep "\"access\":\"$2\"" | grep "\"resource\":\"$3\"" | grep -q "\"result\":$4" && return
    sleep 1
  done
  die "Ranger's audit does not have $1 $2 $3 with result $4 ($i s)"
}
kms_audited() {
  audited keyring-custodian generateeek "$KMS_OP" 1
  audited keyring-primary decrypteek "$KMS_OP" 1
  audited keyring-primary decrypteek "$KMS_RES" 1
  audited keyring-standby decrypteek "$KMS_OP" 1
}

kms_stop() { [ -n "${RANGER_DIR:-}" ] || deploy/testenv/ranger.sh down; }

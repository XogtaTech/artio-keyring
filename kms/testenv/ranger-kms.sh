# shellcheck shell=bash disable=SC2034
# Ranger KMS, for a script that tests a service with a real KMS; vault.sh says
# what each name is. RANGER_DIR=<dir> uses a Ranger that `ranger.sh up <dir>`
# started and leaves it up.
KMS_NAME=ranger-kms
KMS_DENIED="not allowed to do 'DECRYPT_EEK'"
KMS_PORT=${KMS_PORT:-18596}
kms_name() { echo "$1"; }

RANGER=$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)/ranger.sh
ranger() { bash "$RANGER" "$@"; }

kms_start() {
  local k g who key right grants
  if [ -z "${RANGER_DIR:-}" ]; then
    R=$W/ranger
    ranger up "$R"
  else
    R=$(cd "$RANGER_DIR" && pwd)
  fi
  for k in "${KMS_KEYS[@]}"; do
    grants=()
    for g in "${KMS_GRANTS[@]}"; do
      read -r who key right <<<"$g"
      [ "$key" = "$k" ] || continue
      # Whoever creates a data key opens it too: generating returns only the
      # encrypted one.
      case $right in create) right=generateeek,decrypteek ;; open) right=decrypteek ;; *) die "no such right: $g" ;; esac
      grants+=("$who=$right")
      cat > "$W/$who.env" <<ENV
RANGER_KMS_URL=https://localhost:$KMS_PORT/kms
RANGER_KMS_CACERT=$R/ca.pem
RANGER_KMS_PRINCIPAL=$who@RANGER.TEST
RANGER_KMS_KEYTAB=$R/$who.keytab
KRB5_CONFIG=$R/krb5.conf
ENV
    done
    ranger grant "$R" "$k" "${grants[@]}"
  done
  sleep 5 # the KMS asks Ranger for its policies every two seconds here
}

kms_live_tests() {
  ARTIO_KEYRING_TEST_RANGER_DIR="$R" ARTIO_KEYRING_TEST_RANGER_URL="https://localhost:$KMS_PORT/kms" \
    go test ./rangerkms -run TestLive -v -count=1
}

kms_pause() { ranger pause; }
kms_resume() { ranger resume; sleep 2; }
kms_rollover() { ranger rollover "$1"; }

kms_audited() { # each key the service opened is in Ranger's audit, allowed
  local key n=0 found
  while read -r key; do
    found=no
    for _ in $(seq 1 30); do
      ranger audit > "$W/ranger-audit"
      grep '"access":"decrypteek"' "$W/ranger-audit" | grep "\"resource\":\"$key\"" | grep -q '"result":1' && { found=yes; break; }
      sleep 1
    done
    [ "$found" = yes ] || die "Ranger's audit does not have $key opened"
    n=$((n + 1))
  done < <(sed -n 's/.*key custody.*kms_key"\{0,1\}[:=]"\{0,1\}\([A-Za-z0-9_-]*\).*/\1/p' "$1" | sort -u)
  [ "$n" -gt 0 ] || die "$1 has no use of a KMS key"
}

kms_stop() { [ -n "${RANGER_DIR:-}" ] || ranger down; }

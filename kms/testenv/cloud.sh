# shellcheck shell=bash disable=SC2034
# A cloud's KMS, simulated on this machine (kms/kmstest/cloudfake), for a script
# that tests a service with one; vault.sh says what each name is. A file of each
# cloud's name beside this one sets CLOUD and reads it. It is a server written from the vendor's documentation: a run
# shows what the service does with it, and nothing of the cloud itself.
KMS_NAME=$CLOUD
FAKE_REGION=${FAKE_REGION:-us-west-2} FAKE_ACCOUNT=${FAKE_ACCOUNT:-111122223333}
case $CLOUD in
  gcp-kms) FAKE_KMS=google KMS_DENIED="cloudkms.cryptoKeyVersions.useToDecrypt' denied" ;;
  azure-keyvault) FAKE_KMS=azure KMS_DENIED=ForbiddenByRbac ;;
  aws-kms) FAKE_KMS=aws KMS_DENIED=AccessDeniedException ;;
  *) die "no such cloud: $CLOUD" ;;
esac
FAKE=$W/fake

kms_name() {
  case $CLOUD in aws-kms) echo "arn:aws:kms:$FAKE_REGION:$FAKE_ACCOUNT:key/$1" ;; *) echo "$1" ;; esac
}

kms_start() {
  local who key right
  mkdir "$FAKE"
  for g in "${KMS_GRANTS[@]}"; do
    read -r who key right <<<"$g"
    echo "$who $key $right" >> "$FAKE/grants"
  done
  (cd kms && go test -c -o "$FAKE/server" ./kmstest/cloudfake)
  # Not a child of the script's own, which waits for all of those.
  ( (CLOUDFAKE_DIR="$FAKE" CLOUDFAKE_KMS="$FAKE_KMS" CLOUDFAKE_REGION="$FAKE_REGION" CLOUDFAKE_ACCOUNT="$FAKE_ACCOUNT" "$FAKE/server" -test.run '^TestServe$' -test.timeout 0 \
    >"$W/fake.log" 2>&1; echo $? > "$FAKE/status") &)
  for _ in $(seq 1 100); do [ -e "$FAKE/ready" ] && break; sleep 0.1; done
  [ -e "$FAKE/ready" ] || die "the simulated KMS is not up"
  cp "$FAKE"/*.env "$W/"
}

kms_live_tests() { :; } # the providers' own tests run with go test

kms_pause() { kill -STOP "$(cat "$FAKE/pid")"; } # it takes connections and says nothing
kms_resume() { kill -CONT "$(cat "$FAKE/pid")"; }
kms_rollover() {
  : > "$FAKE/rollover.$1"
  for _ in $(seq 1 100); do [ -e "$FAKE/rollover.$1" ] || return 0; sleep 0.1; done
  die "no new version of $1"
}

kms_audited() { # every use the service logged as allowed is in the KMS's audit, and no secret is in its log
  local id key n=0
  while IFS=' ' read -r key id; do
    case $CLOUD in # Cloud KMS names no request
      gcp-kms) grep -q "/cryptoKeys/$key:decrypt 200 " "$FAKE/audit" || die "the audit does not have $key opened" ;;
      *) grep -q " 200 $id\$" "$FAKE/audit" || die "the audit has no request $id" ;;
    esac
    n=$((n + 1))
  done < <(sed -n '/"outcome":"ok"/s/.*"kms_key":"\([^"]*\)".*"kms_request_id":"\([^"]*\)".*/\1 \2/p' "$1")
  [ "$n" -gt 0 ] || die "$1 has no use of a KMS key"
  [ -s "$FAKE/secrets" ] || die "no secrets to look for"
  ! grep -qFf "$FAKE/secrets" "$1" || die "$1 holds a credential or a token"
}

kms_stop() { # a request that the vendor's documentation does not have fails the run here
  [ -e "$FAKE/pid" ] || return 0
  kill -CONT "$(cat "$FAKE/pid")" 2>/dev/null || true
  : > "$FAKE/stop"
  for _ in $(seq 1 100); do [ -e "$FAKE/status" ] && break; sleep 0.1; done
  [ "$(cat "$FAKE/status" 2>/dev/null)" = 0 ] && return 0
  cat "$W/fake.log" >&2
  kill -KILL "$(cat "$FAKE/pid")" 2>/dev/null || true
  exit 1
}

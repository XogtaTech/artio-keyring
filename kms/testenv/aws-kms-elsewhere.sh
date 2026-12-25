# shellcheck shell=bash disable=SC2034
# aws-kms in another account and another region, with keys of the same names: what a
# move between two accounts has to tell apart. cloud.sh says what it is.
CLOUD=aws-kms FAKE_REGION=eu-central-1 FAKE_ACCOUNT=444455556666
# shellcheck source=kms/testenv/cloud.sh
. "$(dirname -- "${BASH_SOURCE[0]}")/cloud.sh"

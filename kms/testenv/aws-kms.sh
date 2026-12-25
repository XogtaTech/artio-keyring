# shellcheck shell=bash disable=SC2034
# aws-kms, simulated on this machine: cloud.sh says what that is.
CLOUD=aws-kms
# shellcheck source=kms/testenv/cloud.sh
. "$(dirname -- "${BASH_SOURCE[0]}")/cloud.sh"

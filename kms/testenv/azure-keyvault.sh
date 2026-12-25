# shellcheck shell=bash disable=SC2034
# azure-keyvault, simulated on this machine: cloud.sh says what that is.
CLOUD=azure-keyvault
# shellcheck source=kms/testenv/cloud.sh
. "$(dirname -- "${BASH_SOURCE[0]}")/cloud.sh"

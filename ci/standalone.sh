#!/bin/sh
# Each module as somebody else gets it: with GOWORK=off, so from its own go.mod and the released versions that it names, and
# not from what lies beside it here. ci/check.sh runs with the workspace, and does not notice a go.mod that names an older
# module than the code needs.
#
#   ci/standalone.sh              # what can be said before the modules are tagged
#   ci/standalone.sh --released   # for a release: every module named has to be the one here
#
# With ARTIO_KEYRING_TEST_DSN it also makes a vault with the program that was built so, takes somebody in and erases them.
set -eu

released=no; [ "${1:-}" != --released ] || released=yes
root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
cd "$root"
export GOWORK=off GOFLAGS=-mod=readonly
w=$(mktemp -d)
trap 'rm -rf "$w"' EXIT

own=$(go -C core list -m) && own=${own%/core}
rc=0
for m in $(find . -name go.mod -not -path '*/vendor/*' -not -path '*/.claude/*' -exec dirname {} \; | sort); do
	echo "== $m"
	if grep -n '^replace\|^	*.* => ' "$m/go.mod"; then echo "$m/go.mod has a replace, which counts for nobody else" >&2; exit 1; fi
	# Does it name the modules as they are here? Without the programs, which no other module takes. If not, the code
	# here may need one that is not tagged yet: then its tests would be of an older one.
	behind=""
	for p in $(go -C "$m" list -deps -test -f '{{with .Module}}{{if not .Main}}{{.Path}}@{{.Version}}{{end}}{{end}}' ./... | sort -u | grep "^$own/" || true); do
		n=${p%@*}; n=${n#"$own/"}
		d=$(go -C "$m" mod download -json "${p}" | sed -n 's/^	"Dir": "\(.*\)",*$/\1/p')
		diff -rq --exclude='*_test.go' --exclude=testenv --exclude=LICENSE --exclude='go.*' --exclude=cmd "$d" "$n" >"$w/diff" || behind="$behind ${p#"$own/"}"
	done
	to=; ! go -C "$m" list -f '{{if eq .Name "main"}}x{{end}}' ./... | grep -q x || to="-o $w/"
	# shellcheck disable=SC2086 # two words, or none
	go -C "$m" build $to ./... 2>"$w/err" || { cat "$w/err" >&2; echo "$m does not build with what its go.mod names" >&2; rc=1; continue; }
	if [ -z "$behind" ]; then
		go -C "$m" vet ./...
		go -C "$m" test ./... -count=1 -timeout=600s
	elif [ "$released" = yes ]; then
		echo "$m names$behind, which is not what is here. Tag that module first, and name it in $m/go.mod" >&2; rc=1
	else
		echo "   it builds. Its tests are for the modules here, and it names$behind: they run once those are tagged and named"
	fi
done
[ $rc = 0 ] || exit 1

echo "== the program, from the released modules"
go -C keyvault build -o "$w/artio-keyringd" ./cmd/artio-keyringd
if [ -n "${ARTIO_KEYRING_TEST_DSN:-}" ]; then
	# The program locks its memory, as it must with keys in it, and refuses to start where it may not. A runner's limit is low.
	# Where this cannot be raised, the test says so and fails.
	[ "$(uname)" != Linux ] || sudo -n prlimit --pid $$ --memlock=unlimited:unlimited 2>/dev/null || true
	GOWORK="" ARTIO_KEYRING_PROGRAM="$w/artio-keyringd" go -C keyvault test ./cmd/artio-keyringd -count=1 -v -run '^TestTheProgramMakesAVaultAndErases$' >"$w/out" 2>&1 || { cat "$w/out" >&2; exit 1; }
	grep -- '^--- PASS: TestTheProgramMakesAVaultAndErases' "$w/out" || { cat "$w/out" >&2; echo "it did not run" >&2; exit 1; }
else
	echo "   ARTIO_KEYRING_TEST_DSN names no Postgres, so no vault was made with it"
fi

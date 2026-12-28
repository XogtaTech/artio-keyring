#!/bin/sh
# Everything Artio Keyring claims, checked in one command.
#
# The claims are about keys and their destruction: that a rotation moves every
# subject exactly once and can be interrupted anywhere, that an erased subject
# stays erased, that a key version is never reused. Those were tested and never
# gated — this repository had no workflow and no script, so the tests held only
# on the days somebody ran them.
#
#   ci/check.sh
#
# What it does not cover is printed at the end. That list is the point as much
# as the checks are: a gate that quietly covers less than the reader assumes is
# how a guarantee turns back into a habit.
set -eu

root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
cd "$root"

# Every module in the repository, found rather than listed, so a module added
# without being named here is still gated. Vendored trees and leftover
# worktrees are not ours to check.
modules=$(find . -name go.mod \
	-not -path '*/vendor/*' -not -path '*/third_party/*' \
	-not -path '*/node_modules/*' -not -path '*/.claude/*' \
	-exec dirname {} \; | sort)

for m in $modules; do
	echo "== $m"
	(
		cd "$m"
		unformatted=$(gofmt -l . | grep -vE 'vendor/|third_party/' || true)
		if [ -n "$unformatted" ]; then
			echo "gofmt would rewrite:" >&2
			echo "$unformatted" >&2
			exit 1
		fi
		go vet ./...
		# Into a temporary directory when there is anything to write: `go build
		# ./...` puts a binary beside every main package, and some of those
		# binaries are committed, so the gate left the working tree dirty every
		# time it ran. A module with no main package writes nothing and takes
		# the plain form, because -o wants somewhere to put something.
		if go list -f '{{if eq .Name "main"}}x{{end}}' ./... | grep -q x; then
			go build -o "$(mktemp -d)/" ./...
		else
			go build ./...
		fi
		go test ./... -race -count=1 -timeout=600s
	)
done

# Who may read and change a vault's key directory is a matter of accounts, so these tests need root to
# give files away. They change nothing outside their own temporary directory.
echo "== as root"
if [ "$(uname)" = Linux ] && { [ "$(id -u)" = 0 ] || [ "${CI:-}" = true ]; }; then
	as=; [ "$(id -u)" = 0 ] || as="sudo -n"
	bins=$(mktemp -d)
	chmod 755 "$bins" # the tests start themselves again as another account
	(cd kms && CGO_ENABLED=0 go test -c -o "$bins/set" ./set)
	(cd kms && CGO_ENABLED=0 go test -c -o "$bins/kms" .)
	(cd core && CGO_ENABLED=0 go test -c -o "$bins/secretenv" ./secretenv)
	# Once with a TMPDIR that a group writes, as on a build host: the tests have to find another place, and
	# may not change that one.
	shared=$(mktemp -d); $as chgrp 1 "$shared"; $as chmod 775 "$shared"
	out=$(cd "$bins" && $as env TMPDIR="$shared" ./set 2>&1) || { echo "$out" >&2; exit 1; }
	[ "$($as stat -c %a "$shared")" = 775 ] || { echo "the tests changed the mode of TMPDIR" >&2; exit 1; }
	$as rm -r "$shared"
	for t in "set TestAsRootForAService" "set TestAsRootInOneThatWasTheServices" "set TestAsRootInADirectoryOfTheServices" "kms TestALoginOfRoots" "secretenv TestASecretOfRoots"; do
		out=$(cd "$bins" && $as "./${t% *}" -test.v -test.run "^${t#* }\$" 2>&1) || { echo "$out" >&2; exit 1; }
		echo "$out" | grep -- "^--- PASS: ${t#* } " || { echo "$out" >&2; echo "${t#* } did not run" >&2; exit 1; }
	done
	rm -r "$bins"
	roots=ran
fi

echo "== each module by itself, with GOWORK=off"
sh ci/standalone.sh

echo "== whether a merge is proved"
out=$(bash ci/proved-test.sh) || { echo "$out" >&2; exit 1; }
echo "$out" | tail -n 1

echo "== shared proxy rule vectors"
# testdata/proxy-conformance.json is a copy of artio-ingest's
# docs/proxy-conformance.json, the test vectors of the estate's one outbound
# proxy rule (artio-ingest docs/PROXY.md), which internal/netproxy (client
# and custodian) is tested against. The copy must equal artio-ingest's, so the
# implementations cannot drift apart. An unreachable or missing upstream file
# fails the check: it is never a pass.
vectors_ref=${ARTIO_INGEST_PROXY_VECTORS_REF:-main}
upstream=$(mktemp)
if ! curl -fsSL --retry 3 --retry-delay 5 -o "$upstream" \
	"https://raw.githubusercontent.com/XogtaTech/artio-ingest/$vectors_ref/docs/proxy-conformance.json"; then
	echo "could not read artio-ingest's docs/proxy-conformance.json at $vectors_ref; the shared proxy vectors were not checked" >&2
	exit 1
fi
diff -u "$upstream" testdata/proxy-conformance.json || {
	echo "testdata/proxy-conformance.json differs from artio-ingest's docs/proxy-conformance.json at $vectors_ref; copy it and make internal/netproxy (client and custodian) pass it" >&2
	exit 1
}
rm -f "$upstream"

cat <<'GAPS'

== passed. what this gate does not cover:

  - Postgres. The store's tests run against whatever ARTIO_KEYRING_TEST_DSN
    names and are skipped when it names nothing, so a green run here may
    have checked the in-memory paths alone. CI sets it.
  - A KMS. The live tests of kms skip here; make test-kms runs them
    and the daemon against a real Vault Transit and an AWS KMS emulator, and
    CI runs that. AWS KMS, Google Cloud KMS and Azure Key Vault are checked
    here, and with the daemon in make test-clouds, against simulated servers
    alone; make live-kms is the check of the
    real ones, by hand, and CI never runs it.
  - Destruction as an operator sees it. That a shredded key is gone from the
    database is tested; that it is gone from every backup and replica is a
    property of the estate, not of this repository.
GAPS
[ -n "${roots:-}" ] || echo "  - Root's directories. Those tests need root on Linux, and were skipped here."

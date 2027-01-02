#!/bin/sh
# Every fuzz test of the repository for a short fixed time, each from the seeds in its file. That shows that none of them is
# broken and that the nearest wrong inputs are refused; a longer run is by hand:
#
#   FUZZTIME=5m ci/fuzz.sh
#   FUZZTIME=5m ci/fuzz.sh core/envelope
set -eu

cd "$(dirname -- "$0")/.."
files=$(grep -rl --include='*_test.go' '^func Fuzz' "${1:-.}" | sort)
found=0
for f in $files; do
	dir=$(dirname "$f")
	names=$(sed -n 's/^func \(Fuzz[A-Za-z0-9_]*\)(.*/\1/p' "$f")
	for name in $names; do
		echo "== $dir $name"
		(cd "$dir" && go test -run '^$' -fuzz "^$name\$" -fuzztime "${FUZZTIME:-10s}" -fuzzminimizetime 5s .)
		found=$((found + 1))
	done
done
[ "$found" -gt 0 ] || { echo "there is no fuzz test here" >&2; exit 1; }
echo "$found fuzz tests, ${FUZZTIME:-10s} each"

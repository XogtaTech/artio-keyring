#!/usr/bin/env bash
# ci/proved.sh with a stand-in for gh, which answers from files: one merge that was proved, and each way in which one
# is not. Needs jq.
set -euo pipefail
cd "$(dirname "$0")"
d=$(mktemp -d); trap 'rm -rf "$d"' EXIT
mkdir "$d/bin" "$d/good"
# gh api repos/x/y/<path>[?...] [--paginate] --jq <filter>: the file of that path, "/" as "_". No file is GitHub's refusal.
cat >"$d/bin/gh" <<'EOF'
#!/usr/bin/env bash
path=${2#repos/x/y/} query=${2#*\?}; path=${path%%\?*}; shift 2
while [ $# -gt 0 ]; do case $1 in --jq) filter=$2; shift 2 ;; *) shift ;; esac; done
[ "$path" != "commits/$HEAD/check-runs" ] || [[ "$query" == *filter=all* ]] || path=latest-only
jq -r "$filter" "$ANSWERS/${path//\//_}" 2>/dev/null
EOF
chmod 755 "$d/bin/gh"
export PATH="$d/bin:$PATH" GITHUB_REPOSITORY=x/y ANSWERS=$d/now
SHA=$(printf 'a%.0s' {1..40}) BEFORE=$(printf 'b%.0s' {1..40}) HEAD=$(printf 'c%.0s' {1..40}); export HEAD
g=$d/good
checks=$g/commits_${HEAD}_check-runs merge=$g/git_commits_$SHA
echo "{\"tree\":{\"sha\":\"t\"},\"parents\":[{\"sha\":\"$BEFORE\"},{\"sha\":\"$HEAD\"}]}" >"$merge"
echo "[{\"number\":7,\"merged_at\":\"x\",\"merge_commit_sha\":\"$SHA\",\"head\":{\"sha\":\"$HEAD\"},\"base\":{\"ref\":\"main\"}}]" | tee "$g/commits_${SHA}_pulls" >"$g/commits_${HEAD}_pulls"
echo '[{"event":"committed"},{"event":"ready_for_review"},{"event":"merged"}]' >"$g/issues_7_timeline"
echo '{"tree":{"sha":"t"}}' >"$g/git_commits_$HEAD"
echo '{"behind_by":0}' >"$g/compare_$BEFORE...$HEAD"
echo '{"protection":{"required_status_checks":{"contexts":["scan","ci-required"]}}}' >"$g/branches_main"
run() { echo "{\"started_at\":\"2026-01-01T00:0$1:00Z\",\"app\":{\"slug\":\"${4:-github-actions}\"},\"status\":\"$([ "$3" = null ] && echo in_progress || echo completed)\",\"conclusion\":\"$3\",\"name\":\"$2\"}" | sed 's/"null"/null/'; }
runs() { jq -s '{check_runs: .}'; }
# A draft first: the long test skipped, ci-required red; then ready, and all green.
{ run 1 scan success; run 1 "long (1)" success; run 1 "long" skipped; run 1 ci-required failure; run 3 ci-required success; } | runs >"$checks"
n=0 fails=0
try() { # try <true|false> <what> <file of the good case> <what to put there, or "gone"> [<name of a check>]
	rm -rf "$ANSWERS"; cp -R "$g" "$ANSWERS"
	if [ "$4" = gone ]; then rm "$ANSWERS/${3##*/}"; elif [ -n "$3" ]; then printf '%s\n' "$4" >"$ANSWERS/${3##*/}"; fi
	: >"$d/output"; local got; got=$(GITHUB_OUTPUT=$d/output ./proved.sh "${COMMIT-$SHA}" "${5:-ci-required}")
	n=$((n + 1))
	if [ "$(cat "$d/output")" = "proved=$1" ] && [[ "$got" == "proved=$1: "* ]]; then echo "ok   $2 (${got#*: })"; else echo "FAIL $2: $got"; fails=1; fi
}
more() { { jq -c '.check_runs[]' "$checks"; "$@"; } | runs; } # the good checks and one more
but() { jq "$2" "$1"; }
try true "the same files, and all green" "" ""
try true "a check that is named" "" "" "long (1)"
try false "a check that is named and did not run" "" "" "long (2)"
try false "a check that is named and was skipped" "" "" long
COMMIT=main try false "no commit" "" ""
try false "one parent" "$merge" "$(but "$merge" '.parents |= .[:1]')"
try false "three parents" "$merge" "$(but "$merge" '.parents += .parents[:1]')"
try false "other files than the head's" "$g/git_commits_$HEAD" '{"tree":{"sha":"u"}}'
try false "the head lacked something of main" "$g/compare_$BEFORE...$HEAD" '{"behind_by":1}'
try false "merged into another branch" "$g/commits_${SHA}_pulls" "$(but "$g/commits_${SHA}_pulls" '.[0].base.ref = "other"')"
try false "no pull request" "$g/commits_${SHA}_pulls" '[]'
try false "two pull requests with this head" "$g/commits_${HEAD}_pulls" "$(but "$g/commits_${HEAD}_pulls" '. + .')"
try false "its base was changed once" "$g/issues_7_timeline" '[{"event":"committed"},{"event":"base_ref_changed"},{"event":"merged"}]'
try false "its base was changed by GitHub" "$g/issues_7_timeline" '[{"event":"committed"},{"event":"automatic_base_change_succeeded"},{"event":"merged"}]'
try false "ci-required red at last" "$checks" "$(more run 4 ci-required failure)"
try false "ci-required cancelled once" "$checks" "$(more run 2 ci-required cancelled)"
try false "a check red once and green after" "$checks" "$(more run 0 scan failure)"
try false "a check still at work" "$checks" "$(more run 4 other null)"
try false "a check red that nobody requires" "$checks" "$(more run 4 other failure)"
try false "ci-required said by another app" "$checks" "$({ run 1 scan success; run 1 ci-required success other; } | runs)"
try false "a required check that did not run" "$checks" "$(run 1 ci-required success | runs)"
try false "nothing is required" "$g/branches_main" '{"protection":{"required_status_checks":{"contexts":[]}}}'
for f in "$g"/*; do try false "GitHub does not answer ${f##*/}" "$f" gone; try false "  or with nothing" "$f" '[]'; done
[ "$fails" = 0 ] || exit 1
echo "all $n cases"

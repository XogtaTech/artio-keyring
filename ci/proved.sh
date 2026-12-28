#!/usr/bin/env bash
# Whether what a commit on main has to pass was already run on the same files, by the pull request that was merged
# with it. Then it need not run again. artio-ingest and artio-keyring have the same script.
#
#   ci/proved.sh <commit> <name of a check>...      GITHUB_REPOSITORY, and gh with a token that can read
#
# It writes proved=true or proved=false, and why. True needs all of this; anything else, and anything that
# cannot be found out, is false, and everything runs:
#   - the commit merged one pull request into main, and its files are those of that request's head, to the byte
#   - that head had all of main in it, so what its checks ran on, head and main put together, was those files too
#   - no other pull request has that head: its checks could be of other files
#   - that request was for main from its beginning: checks from before would be of its files put together with another branch's
#   - each check that main requires, and each one that is named here, ran there and succeeded, each time that it ran, and
#     nothing is still at work. Only ci-required may have failed before: it does so for a draft
# It asks GitHub alone, and takes no word of anything that a pull request can write.
set -uo pipefail
sha=${1:-}; shift || true
answer() { echo "proved=$1: $2"; [ -z "${GITHUB_OUTPUT:-}" ] || echo "proved=$1" >>"$GITHUB_OUTPUT"; exit 0; }
no() { answer false "$*"; }
ask() { gh api "repos/$GITHUB_REPOSITORY/$1" "${@:2}" 2>/dev/null; }
[[ "$sha" =~ ^[0-9a-f]{40}$ ]] && [ $# -gt 0 ] && [ -n "${GITHUB_REPOSITORY:-}" ] || no "it was not asked properly"

is=$(ask "git/commits/$sha" --jq '[.tree.sha, .parents[].sha] | join(" ")') || no "GitHub does not say what $sha is"
read -r tree before head more <<<"$is"
[ -n "${head:-}" ] && [ -z "${more:-}" ] || no "$sha is not the merge of one branch"
merged=$(ask "commits/$sha/pulls" --jq ".[] | select(.merged_at != null and .merge_commit_sha == \"$sha\" and .head.sha == \"$head\" and .base.ref == \"main\") | .number") || no "GitHub does not say what was merged"
[[ "$merged" =~ ^[0-9]+$ ]] || no "not one pull request was merged with $sha"
events=$(ask "issues/$merged/timeline?per_page=100" --paginate --jq '.[] | .event // "?"') && [ -n "$events" ] || no "GitHub does not say what became of #$merged"
! grep -q base <<<"$events" || no "#$merged was not for main all the time: $(grep base <<<"$events" | sort -u | tr '\n' ' ')"
of=$(ask "commits/$head/pulls" --jq "[.[] | select(.head.sha == \"$head\")] | length") && [ "$of" = 1 ] || no "$head is not the head of one pull request alone"
its=$(ask "git/commits/$head" --jq .tree.sha) && [ "$its" = "$tree" ] || no "the files are not those of $head"
behind=$(ask "compare/$before...$head" --jq .behind_by) && [ "$behind" = 0 ] || no "$head did not have all of main in it"

required=$(ask branches/main --jq '.protection.required_status_checks.contexts[]') && [ -n "$required" ] || no "GitHub does not say what main requires"
checks=$(ask "commits/$head/check-runs?filter=all&per_page=100" --paginate --jq '.check_runs[] | [.started_at // "?", .app.slug, (if .status == "completed" then .conclusion else .status end) // "?", .name] | @tsv' | LC_ALL=C sort) && [ -n "$checks" ] || no "GitHub does not say how the checks of $head ended"
bad=$(awk -F '\t' '$3 != "success" && $3 != "skipped" && !($4 == "ci-required" && $3 == "failure") { print $4 ": " $3 }' <<<"$checks" | sort -u)
[ -z "$bad" ] || no "of $head: $bad"
last=$(awk -F '\t' '$2 == "github-actions" && $4 == "ci-required" { how = $3 } END { print how }' <<<"$checks") # by when it began
[ "$last" = success ] || no "of $head: ci-required: ${last:-it did not run}"
while IFS= read -r name; do
  [ "$name" != ci-required ] || continue
  how=$(awk -F '\t' -v name="$name" '$2 == "github-actions" && $4 == name { print $3 }' <<<"$checks" | sort -u)
  [ "$how" = success ] || no "of $head: $name: ${how:-it did not run}"
done < <(printf '%s\n' "$required" "$@")
answer true "$head has the same files, and all of its checks succeeded"

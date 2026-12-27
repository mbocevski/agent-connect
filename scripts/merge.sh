#!/usr/bin/env bash
# Gated merge: the sanctioned way to merge into main. It mirrors the GitHub
# ruleset and adds checks the ruleset can't express (title format, hygiene).
#
# Refuses unless: PR is open, not draft, targets main (or is the release PR of a
# release branch, `release/<version>`, see below), has no do-not-merge
# label or unresolved review thread, has no merge conflicts, has only GitHub-verified (signed) commits, has
# a Conventional Commit title, and every check listed in
# .github/required-checks.txt has passed on the PR. Merged by itself (no merge
# queue, no train branch) it must also have passed on macOS, which its own run
# includes only for a PR no batch will take or one with the `macos` label; any
# other goes in through `just merge-train --batch`.
#
# Then, if main has a merge queue (scripts/has-merge-queue.sh; GitHub offers
# them to organisation-owned repositories only), it puts the PR in the queue,
# which tests it on top of main in a run of its own and squash-merges it when
# that passes (the title and an empty body, from the repository's squash
# settings). Being behind main is not refused then: the queue is what keeps
# main's history tested. It doesn't wait; the train (`just merge-train`) does.
#
# Without a queue it merges directly, and refuses a branch that is behind main:
# it squash-merges with the title and an empty body, bound to the head that was
# checked. Afterwards it deletes the PR's branch on GitHub, and only there: your
# local branch and any worktree that has it are left as they are. A batch can't
# merge while the ruleset requires an up-to-date branch,
# and where it doesn't, this script is what refuses a stale one: it asks GitHub
# how the commits compare and never relies on the merge state alone.
#
# A release branch, `release/<version>`, is the other base it merges into, and
# only the release PR of that version (`chore: release <version>`), directly:
# never in a batch, and not where main has a merge queue. The checks are the
# same, made against that branch, macOS included: no batch takes a release PR,
# so it carries the `macos` label and its own run has the job. A release branch
# is never deleted here.
#
# The one way a branch behind main merges is as part of a tested batch
# (`just merge-train --batch`), named by its train branch. A train branch is
# main plus one commit per PR, each recording the PR and the head it was built
# from, and CI has run on its tip. The merge is refused unless all of this
# holds, so that what lands is a tree CI has passed or a step towards it:
#   - the newest `ci` run on the train tip is a push run that succeeded;
#   - the PR's head is the one the batch recorded;
#   - main is where the batch expects it: the batch's start plus exactly the
#     PRs before this one, with the tree the train branch has at that point;
#   - the merge of that head into that main, computed here (git merge-tree),
#     has the tree the train branch has for this PR. That is the tree a squash
#     leaves. GitHub's own test merge (refs/pull/<n>/merge) can't be asked: it
#     is built when the PR is pushed and not rebuilt when main moves. When it
#     does happen to be built on this main and this head it has to agree; a
#     stale one says nothing and is never a reason to merge.
# Each of these checks prints what it compared (commits, trees, the run), so the
# output of a merge shows why it was allowed.
# After the merge it checks that main is the old main plus one commit with that
# tree, and fails loudly if not (exit 3). That is where a squash by GitHub that
# differed from the merge computed here would show, and a merge by someone else
# in between, which is the one thing this can't prevent without the up-to-date
# rule.
#
# usage: scripts/merge.sh <pr-number> [<train-branch>]
set -euo pipefail

# Hooks and wrappers export these; they would point git at the wrong repo.
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_PREFIX GIT_OBJECT_DIRECTORY GIT_ALTERNATE_OBJECT_DIRECTORIES

pr="${1:?usage: just merge <pr-number> [<train-branch>]}"
train="${2:-}"
[[ $# -le 2 ]] || { echo "usage: just merge <pr-number> [<train-branch>]" >&2; exit 2; }
[[ "$pr" =~ ^[1-9][0-9]*$ ]] || { echo "merge refused: '$pr' is not a PR number" >&2; exit 2; }
if [[ -n "$train" && ! "$train" =~ ^train/[A-Za-z0-9._-]+$ ]]; then
    echo "merge refused: '$train' is not a train branch (train/<name>)" >&2
    exit 2
fi
remote="${AC_REMOTE:-origin}"
# Resolved now: where this script is, which may not be the repository it works on.
here="$(cd "$(dirname "$0")" && pwd)"
root="$(git rev-parse --show-toplevel)"
fail() { echo "merge refused: $*" >&2; exit 1; }

pr_json="$(gh pr view "$pr" --json id,headRefOid,headRefName,isCrossRepository,state,isDraft,baseRefName,mergeStateStatus,labels,title,body,author)"
field() { jq -r "$1" <<<"$pr_json"; }

[[ "$(field .state)" == "OPEN" ]] || fail "PR #$pr is $(field .state)"
[[ "$(field .isDraft)" == "false" ]] || fail "PR #$pr is a draft"
# The base: main, or a release branch, `release/<version>`, which is cut from a
# commit of main and takes one pull request, the release's own (CONTRIBUTING.md,
# Releases). The same checks are made for it, against that branch.
base="$(field .baseRefName)"
release_base='^release/([0-9]+\.[0-9]+\.[0-9]+((a|b|rc)[0-9]+)?)$'
release=""
if [[ "$base" =~ $release_base ]]; then
    release="${BASH_REMATCH[1]}"
elif [[ "$base" != "main" ]]; then
    fail "PR #$pr targets $base, not main or a release branch (release/<version>)"
fi
[[ -z "$release" || -z "$train" ]] || fail "a batch is for main; #$pr targets $base"
if jq -e '.labels[].name | select(. == "do-not-merge")' <<<"$pr_json" >/dev/null; then
    fail "PR #$pr has the do-not-merge label"
fi
"$here/review-threads.sh" "$pr" || fail "see above"

# Whether main has a merge queue decides who keeps it tested against the latest
# base. Not being able to tell is not an answer: nothing here guesses.
set +e
"$here/has-merge-queue.sh"
queue_status=$?
set -e
case "$queue_status" in
    0) queue=1 ;;
    1) queue=0 ;;
    *) fail "couldn't find out whether main has a merge queue" ;;
esac

[[ -z "$train" || "$queue" == 0 ]] || fail "main has a merge queue, which tests batches itself; run 'just merge $pr' without a train branch"
# A queue on main says nothing of how a release branch is kept tested, and this
# script doesn't guess: settle that before the repository gets one.
[[ -z "$release" || "$queue" == 0 ]] || fail "main has a merge queue, and merging into $base with one is not supported"

# Conflicts are for a signed local rebase (GitHub's Update branch drops the
# signatures). Behind main is for the queue to handle; without one, for the same
# rebase or for a tested batch. GitHub reports BEHIND only while the ruleset
# requires an up-to-date branch, so the commits are compared as well, and a
# comparison that can't be read is not guessed from.
head="$(field .headRefOid)"
behind_hint="run 'just update-branch $pr' (a signed local rebase; GitHub's Update branch drops the signatures and the ruleset then blocks the merge)"
[[ -n "$release" ]] || behind_hint="$behind_hint, or merge it in a batch (just merge-train --batch)"
case "$(field .mergeStateStatus)" in
    DIRTY) fail "branch has merge conflicts; run 'just update-branch $pr' to resolve them" ;;
    BEHIND)
        [[ "$queue" == 1 || -n "$train" ]] || fail "branch is behind $base; $behind_hint"
        ;;
esac
if [[ "$queue" == 0 && -z "$train" ]]; then
    behind="$(gh api "repos/{owner}/{repo}/compare/$base...$head" --jq .behind_by 2>/dev/null)" \
        || fail "couldn't compare the branch with $base"
    [[ "$behind" =~ ^[0-9]+$ ]] || fail "couldn't compare the branch with $base"
    [[ "$behind" == 0 ]] || fail "branch is behind $base; $behind_hint"
fi

# The ruleset requires verified signatures. GitHub's own rebase/update-branch
# strips them, so check here rather than failing at the merge API.
repo="$(gh repo view --json owner,name --jq '.owner.login + "/" + .name')"
# shellcheck disable=SC2016  # GraphQL variables, not shell ones
sig_query='query($owner: String!, $name: String!, $pr: Int!) {
  repository(owner: $owner, name: $name) {
    pullRequest(number: $pr) {
      commits(first: 100) {
        totalCount
        nodes { commit { abbreviatedOid signature { isValid state } } }
      }
    }
  }
}'
sig_json="$(gh api graphql -F owner="${repo%%/*}" -F name="${repo##*/}" -F pr="$pr" -f query="$sig_query")"
commits_total="$(jq -r '.data.repository.pullRequest.commits.totalCount' <<<"$sig_json")"
[[ "$commits_total" -le 100 ]] || fail "PR #$pr has $commits_total commits; the signature check covers 100"
unverified="$(jq -r '.data.repository.pullRequest.commits.nodes[].commit
    | select((.signature.isValid // false) | not)
    | "  " + .abbreviatedOid + ": " + (.signature.state // "UNSIGNED")' <<<"$sig_json")"
if [[ -n "$unverified" ]]; then
    echo "$unverified" >&2
    fail "the commits above are not verified on GitHub; re-sign them with 'just update-branch $pr'"
fi

title="$(field .title)"
cc='^(feat|fix|docs|test|refactor|perf|build|ci|chore|revert|style)(\([a-z0-9,-]+\))?!?: .+'
[[ "$title" =~ $cc ]] || fail "PR title is not a Conventional Commit: '$title'"
# A release branch gets the release commit and nothing else: a fix goes to main
# and into the next release.
[[ -z "$release" || "$title" == "chore: release $release" ]] \
    || fail "a release branch takes one pull request, titled 'chore: release $release'; #$pr is '$title'"
# A stacked branch opened with its base's title (`just pr` once took it from the
# oldest commit); the squash commit would then carry the wrong subject. Another
# open PR of this repository with the same title is refused, naming both.
# Only this repository's PRs count: anyone can open a fork PR with a copied title.
# A listing that is cut off or can't be read is not guessed from.
open_prs="$(gh pr list --state open --limit 200 --json number,title,isCrossRepository)" || fail "couldn't list the open PRs"
[[ "$(jq length <<<"$open_prs")" -lt 200 ]] || fail "200 or more open PRs; the listing may be cut off, so duplicate titles can't be ruled out"
twins="$(jq -r --argjson pr "$pr" --arg title "$title" \
    '[.[] | select((.isCrossRepository | not) and .title == $title and .number != $pr) | "#" + (.number | tostring)] | join(", ")' <<<"$open_prs")"
[[ -z "$twins" ]] || fail "PR #$pr has the same title as $twins; retitle one of them ('$title')"
jq -r '.title + "\n" + (.body // "")' <<<"$pr_json" \
    | env -u UV_FROZEN uv run --no-project python "$root/scripts/hygiene.py" pr "$(field '.author.login')" \
    || fail "PR title/body contains AI-tool attribution or tooling references"

checks_json="$(gh pr checks "$pr" --json name,bucket 2>/dev/null || echo '[]')"
# What the checks of one name say together: "pass" when there is at least one
# and every one of them passed, "missing" when there is none, and otherwise
# what the first that didn't pass says. A name can be listed twice (a re-run, a
# job of the same name in another workflow), and the first one listed is not
# the answer.
verdict_of() {
    jq -r --arg n "$1" '[.[] | select(.name == $n) | (.bucket // "")] | if length == 0 then "missing" elif all(.[]; . == "pass") then "pass" else ([.[] | select(. != "pass")][0]) end' <<<"$checks_json"
}
missing=0
while IFS= read -r check; do
    [[ -z "$check" || "$check" == \#* ]] && continue
    bucket="$(verdict_of "$check")" || fail "couldn't read the checks of #$pr"
    if [[ "$bucket" != "pass" ]]; then
        echo "  required check '$check': $bucket" >&2
        missing=1
    fi
done <"$root/.github/required-checks.txt"
[[ "$missing" -eq 0 ]] || fail "required checks are not all green"

# macOS, whose tests run as two jobs. CI leaves them out of a pull request's run when a batch can
# test it: the batch's run, on its train branch, has every job, and a PR of a
# batch merges on that run (below). Merged by itself, the PR's own run is all
# that tested it, so it has to have passed on macOS: its run includes the job
# when no batch will take the PR (it changes .github/, a bot wrote it, it comes
# from a fork) or when it carries the `macos` label. The one PR that needs no
# macOS result is one whose change needed no platform job at all, which shows
# as the `platforms` job skipped. Not with a merge queue, which takes no batch.
# A release PR is no exception: no batch takes it, so the label is its way.
macos_checks=('platforms / test (macos-arm64-rust)' 'platforms / test (macos-arm64-python)')
platforms_job='platforms'
no_macos_hint="Merge it with 'just merge-train --batch $pr', whose run tests it on macOS; or add the 'macos' label to it and push or re-run its CI, and merge it when that has passed"
[[ -z "$release" ]] || no_macos_hint="No batch takes a release PR: add the 'macos' label to it and push or re-run its CI, and merge it when that has passed"
if [[ "$queue" == 0 && -z "$train" ]]; then
    # Both jobs: a failed one refuses whatever the other says, and a missing
    # one counts as no result unless the platform jobs were skipped.
    listed=0
    lacking=0
    for check in "${macos_checks[@]}"; do
        macos="$(verdict_of "$check")" || fail "couldn't read the checks of #$pr"
        case "$macos" in
            pass)
                echo "macOS: '$check' passed on this head"
                listed=$((listed + 1))
                ;;
            missing) lacking=1 ;;
            *) fail "the macOS job of #$pr ('$check') has not passed (it is: $macos)" ;;
        esac
    done
    if ((lacking)); then
        # Skipped: there is such a check, and every one of them says so.
        skipped="$(jq -r --arg n "$platforms_job" '[.[] | select(.name == $n) | .bucket] | length > 0 and all(.[]; . == "skipping")' <<<"$checks_json")" \
            || fail "couldn't read the checks of #$pr"
        [[ "$skipped" == "true" && "$listed" == 0 ]] \
            || fail "#$pr has no macOS result: its run left the macOS jobs out, as it does for a pull request that a batch can test. $no_macos_hint"
        echo "macOS: not needed, the platform jobs were skipped for this change"
    fi
fi

# A PR of a tested batch: everything the header lists. Sets main_before to the
# main it checked and landing_tree to the tree the merge has to leave there.
check_train() {
    local tip start listing commit tree its_pr its_head recorded="" position=0 found="" index=0
    local before_tree expected_tree="" main_tree landed runs newest
    local fetched predicted status merged merged_sha="" first="" second="" merged_tree="" run
    said() { echo "  $train: $*"; }

    git fetch --quiet "$remote" "+refs/heads/main:refs/remotes/$remote/main" \
        "+refs/heads/$train:refs/remotes/$remote/$train" 2>/dev/null \
        || fail "couldn't fetch main and $train from $remote"
    tip="$(git rev-parse --verify --quiet "refs/remotes/$remote/$train^{commit}")" || fail "$train has no commit"
    main_before="$(git rev-parse --verify --quiet "refs/remotes/$remote/main^{commit}")" || fail "main has no commit"
    start="$(git merge-base "$tip" "$main_before")" || fail "$train doesn't start from main"
    [[ -z "$(git rev-list --merges "$start..$tip")" ]] || fail "$train has a merge commit; a train branch is one commit per PR"

    # CI passed on the tip: the newest `ci` run on that commit, a push to this branch.
    runs="$(gh run list --commit "$tip" --workflow ci --limit 50 \
        --json databaseId,attempt,status,conclusion,event,headBranch 2>/dev/null)" || fail "couldn't list the CI runs of $train"
    newest="$(jq -r 'if length == 0 then "none" else max_by(.databaseId)
        | [.event, .headBranch, .status, (.conclusion // "")] | join(" ") end' <<<"$runs")" \
        || fail "couldn't read the CI runs of $train"
    [[ "$newest" == "push $train completed success" ]] \
        || fail "CI hasn't passed on $train at ${tip:0:12} (its newest ci run: $newest)"
    run="$(jq -r 'max_by(.databaseId) | (.databaseId | tostring) + ", attempt " + (.attempt // 1 | tostring)' <<<"$runs")"
    said "tip ${tip:0:12}, started from main at ${start:0:12}; its newest ci run ($run) is a push run that succeeded"

    # The PR's commit on the train branch, and the head it was built from.
    # One listing, oldest first: commit, tree, the PR and the head it records.
    # (`|` keeps an empty field in its place, which a tab would not.)
    listing="$(git log --reverse --first-parent \
        --format='%H|%T|%(trailers:key=Train-PR,valueonly,separator=%x2C)|%(trailers:key=Train-Head,valueonly,separator=%x2C)' \
        "$start..$tip")" || fail "couldn't list the commits of $train"
    before_tree="$(git rev-parse "$start^{tree}")"
    while IFS='|' read -r commit tree its_pr its_head; do
        index=$((index + 1))
        [[ -n "$its_pr" ]] || fail "$train has a commit that records no PR (${commit:0:12})"
        if [[ "$its_pr" == "$pr" ]]; then
            [[ -z "$found" ]] || fail "$train has #$pr twice"
            found="$commit"
            position="$index"
            recorded="$its_head"
            landing_tree="$tree"
            expected_tree="$before_tree"
        fi
        before_tree="$tree"
    done <<<"$listing"
    [[ -n "$found" ]] || fail "#$pr is not in $train"
    [[ "$recorded" == "$head" ]] \
        || fail "#$pr was pushed to since the batch was built (head ${head:0:12}, the batch has ${recorded:0:12}); what CI tested is not what would merge"

    said "#$pr is commit $position of $index (${found:0:12}), built from head ${recorded:0:12}, which is the PR's head"

    # Main is the batch's start plus the PRs before this one, and nothing else.
    landed="$(git rev-list --count "$start..$main_before")"
    [[ "$landed" == $((position - 1)) ]] \
        || fail "main is not where the batch expects it: $landed commits since the batch started, and #$pr is number $position in it; main moved or the PRs before it have not merged"
    main_tree="$(git rev-parse "$main_before^{tree}")"
    [[ "$main_tree" == "$expected_tree" ]] \
        || fail "main's tree is not the one the batch has before #$pr; main moved during the batch"
    said "main is at ${main_before:0:12}, $landed commits after the start, with the train's tree before #$pr (${main_tree:0:12})"

    # What the squash will leave on main: the merge of the PR's head into this
    # main, computed here. Not GitHub's own test merge (refs/pull/<n>/merge):
    # GitHub builds that when the PR is pushed and does not rebuild it when
    # main moves, so for a PR behind main it is a merge into an older main.
    git fetch --quiet "$remote" "+refs/pull/$pr/head:refs/remotes/$remote/pull-head/$pr" 2>/dev/null \
        || fail "couldn't fetch the head of #$pr"
    fetched="$(git rev-parse "refs/remotes/$remote/pull-head/$pr")"
    [[ "$fetched" == "$head" ]] \
        || fail "the head of #$pr on GitHub (${fetched:0:12}) is not the one the PR reports (${head:0:12}); nothing was merged"
    set +e
    predicted="$(git merge-tree --write-tree --no-messages "$main_before" "$head" 2>/dev/null)"
    status=$?
    set -e
    case "$status" in
        0) ;;
        1) fail "#$pr doesn't merge into main at ${main_before:0:12} without conflicts; nothing was merged" ;;
        *) fail "couldn't compute the merge of #$pr into main (git merge-tree --write-tree, git 2.38 or later); nothing was merged" ;;
    esac
    predicted="${predicted%%$'\n'*}"
    [[ "$predicted" =~ ^[0-9a-f]{40,64}$ ]] || fail "couldn't compute the merge of #$pr into main; nothing was merged"
    [[ "$predicted" == "$landing_tree" ]] \
        || fail "merging #$pr into main at ${main_before:0:12} gives the tree ${predicted:0:12}, not the tree CI tested on $train (${landing_tree:0:12}); nothing was merged"
    said "merging head ${head:0:12} into main ${main_before:0:12} gives the tree ${predicted:0:12}, the train's tree for #$pr"

    # GitHub's own test merge, when it happens to be built on this main and this
    # head, has to agree. One that is built on anything else says nothing, and
    # is never a reason to merge.
    if git fetch --quiet "$remote" "+refs/pull/$pr/merge:refs/remotes/$remote/pull-merge/$pr" 2>/dev/null; then
        # Its commit, both parents and its tree, in one call. For a commit
        # without two parents git prints the name it could not resolve, which is
        # no commit ID and matches nothing below.
        merged="refs/remotes/$remote/pull-merge/$pr"
        { read -r merged_sha; read -r first; read -r second; read -r merged_tree; } < <(
            git rev-parse "$merged" "$merged^1" "$merged^2" "$merged^{tree}" 2>/dev/null || true
        ) || true
        if [[ "${first:-}" == "$main_before" && "${second:-}" == "$head" ]]; then
            [[ "${merged_tree:-}" == "$landing_tree" ]] \
                || fail "GitHub's own merge of #$pr (${merged_sha:0:12}, tree ${merged_tree:0:12}) is built on this main and this head, and is not the tree CI tested on $train (${landing_tree:0:12}); nothing was merged"
            said "GitHub's own merge of #$pr (${merged_sha:0:12}) is built on this main and this head, and has that tree too"
        else
            said "GitHub's own merge of #$pr (${merged_sha:0:12}) is built on ${first:0:12}, not on this main and this head: not used"
        fi
    else
        said "GitHub has no merge of #$pr to compare: not used"
    fi
}

# After a batch merge: main is the main that was checked plus one commit, with
# the tested tree. Anything else means an untested tree is on main. A fetch can
# fail for a moment (another worktree updating the same ref, the network), so it
# is tried again; if main can't be fetched at all, what landed is unknown, which
# stops everything as well but is no finding about main.
confirm_landing() {
    local now try error tries=4
    for ((try = 1; ; try++)); do
        error="$(git fetch --quiet "$remote" "+refs/heads/main:refs/remotes/$remote/main" 2>&1)" && break
        if ((try == tries)); then
            printf '%s\n' "$error" >&2
            echo "couldn't confirm what landed on main; stop all merges. #$pr merged, but main couldn't be fetched in $tries tries (git's last error is above). Before any other merge, fetch main and check that it is one commit after ${main_before:0:12} with the tree ${landing_tree:0:12}." >&2
            exit 3
        fi
        sleep "$((2 * try))"
    done
    now="$(git rev-parse "refs/remotes/$remote/main")"
    if [[ "$(git rev-parse --verify --quiet "$now~1" || true)" != "$main_before" \
        || "$(git rev-parse "$now^{tree}")" != "$landing_tree" ]]; then
        echo "INCIDENT: an untested tree may have landed on main; stop all merges. #$pr merged, but main at ${now:0:12} is not the tree CI tested on $train: main moved during the merge. The ci run of that push to main decides whether main is good or needs a revert." >&2
        exit 3
    fi
    echo "  $train: main is now ${now:0:12}, one commit after ${main_before:0:12}, with the tested tree (${landing_tree:0:12})"
}

# After a direct merge: the PR's branch on GitHub, through the API. Not with
# `gh pr merge --delete-branch`, which deletes the local branch of that name as
# well and removes the worktree that has it checked out: local branches and
# worktrees belong to whoever made them, and nothing here touches one. A fork's
# branch is not in this repository, so its name is not looked for here. The
# repository may already have deleted the branch itself (it is set to on
# merge), so a branch that is gone is no failure.
delete_merged_branch() {
    local name
    name="$(field .headRefName)"
    [[ "$(field .isCrossRepository)" == "false" ]] || return 0
    [[ "$name" =~ ^[A-Za-z0-9][A-Za-z0-9._/-]*$ && "$name" != *..* && "$name" != refs/* ]] || return 0
    [[ "$name" != */ && "$name" != *//* ]] || return 0
    # Never main, and never the PR's base. The base is main by here (any other is
    # refused above), so the second is a second lock on the same door: it holds
    # if that refusal ever changes.
    [[ "$name" != "null" && "$name" != "main" ]] || return 0
    [[ "$name" != "$(field .baseRefName)" ]] || return 0
    # Nor a release branch, whatever it was merged into: it is the record of
    # what shipped.
    [[ "$name" != release/* ]] || return 0
    gh api -X DELETE "repos/{owner}/{repo}/git/refs/heads/$name" >/dev/null 2>&1 \
        || echo "merge: the branch $name was not deleted on GitHub (GitHub may have deleted it already)"
}

if [[ "$queue" == 0 ]]; then
    if [[ -n "$train" ]]; then
        check_train
        echo "all gates passed; squash-merging #$pr as tested on $train"
        gh pr merge "$pr" --squash --subject "$title (#$pr)" --body "" \
            --match-head-commit "$head"
        confirm_landing
        delete_merged_branch
        exit 0
    fi
    echo "all gates passed; squash-merging #$pr"
    # Empty body: GitHub's default squash body would concatenate every branch
    # commit message. Bound to the head that was checked, so a push in between
    # is refused by GitHub.
    gh pr merge "$pr" --squash --subject "$title (#$pr)" --body "" \
        --match-head-commit "$(field .headRefOid)"
    delete_merged_branch
    exit 0
fi

echo "all gates passed; adding #$pr to the merge queue"
# The squash commit is the title and an empty body: the repository's squash
# settings (title from the PR, body blank), applied by `just apply-ruleset`,
# because the queue builds that commit, not this script. The mutation is checked
# against the head that was verified above.
# shellcheck disable=SC2016  # GraphQL variables, not shell ones
enqueue='mutation($id: ID!, $oid: GitObjectID!) {
  enqueuePullRequest(input: {pullRequestId: $id, expectedHeadOid: $oid}) {
    mergeQueueEntry { state position }
  }
}'
if ! out="$(gh api graphql -f query="$enqueue" -f id="$(field .id)" -f oid="$(field .headRefOid)" 2>&1)"; then
    echo "$out" >&2
    fail "GitHub did not add #$pr to the merge queue"
fi
echo "#$pr is in the merge queue: $(jq -r '.data.enqueuePullRequest.mergeQueueEntry | "\(.state), position \(.position)"' <<<"$out")"

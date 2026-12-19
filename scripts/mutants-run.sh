#!/bin/sh
# Mutation testing (build plan V10), the same script on GitHub and in the
# container (scripts/test-in-container.sh WORKTREE make mutants). The
# container has less memory per mutant (its 10 GiB cap): a test killed for
# memory or slowed into a timeout counts as caught there, so GitHub's run is
# the one that counts.
#
#   scripts/mutants-run.sh [CRATE ...]
#
# cargo-mutants makes small deliberate changes to a crate's code, and the
# tests must notice each one. Every test of the workspace judges each mutant:
# a crate is often tested by another one's spec (the model by the store's).
# Without CRATE: every crate with code. A named crate must exist (a typo must
# not pass as "nothing to mutate"); a crate whose only code is a doc comment
# has nothing to mutate and is left out. Its own test:
# scripts/mutants-run-selftest.sh.
#
# Results: ${CARGO_TARGET_DIR:-target}/mutants/CRATE/mutants.out (in the
# container runner that is its kept build cache, so they outlive the run).
# Then scripts/mutants-check.py holds each crate to its threshold
# (verify/mutation.toml) and fails on any survivor that isn't accepted with a
# reason (verify/mutants-accepted.toml). MUTANTS_JOBS: mutants built and
# tested at once (default 3, as on GitHub).
set -eu
cd "$(dirname -- "$0")/.."
if [ $# -eq 0 ]; then
    for d in crates/*/; do d=${d%/}; set -- "$@" "${d#crates/}"; done
fi
out=${CARGO_TARGET_DIR:-target}/mutants
jobs=${MUTANTS_JOBS:-3}

list=""
for c in "$@"; do
    [ -d "crates/$c" ] || { echo "not a crate: $c" >&2; exit 2; }
    if grep -rqsE '^\s*(pub(\([^)]*\))?\s+)?(fn|impl|struct|enum|const)\b' "crates/$c/src"; then list="$list $c"; fi
done
if [ -z "$list" ]; then
    echo "Crates to mutate: none (no crate code)"
    exit 0
fi
echo "Crates to mutate:$list"

set --
for c in $list; do
    mkdir -p "$out/$c"
    # cargo-mutants builds each mutant in its own copy of the tree; a shared
    # CARGO_TARGET_DIR would put those builds in one folder, unlike GitHub.
    set +e
    env -u CARGO_TARGET_DIR cargo mutants --package "$c" --test-workspace=true \
        --jobs "$jobs" --output "$out/$c"
    rc=$?
    set -e
    # 0 all caught, 2 some missed, 3 some timed out: the check below judges.
    # Anything else (4: the unchanged code fails its tests) is a failure.
    case $rc in 0|2|3) ;; *) echo "cargo-mutants on $c ended with $rc" >&2; exit 1 ;; esac
    set -- "$@" "$out/$c"
done
# Only this run's crates: results an earlier run left for others don't count.
exec python3 scripts/mutants-check.py "$@"

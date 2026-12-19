#!/bin/sh
# Who checks the checker? Runs scripts/mutants-run.sh in a scratch tree with a
# fake cargo (records its call, ends with FAKE_RC) and a fake mutation check
# (records its folders, ends with CHECK_RC), and compares: which crates are
# mutated, which exit codes of cargo-mutants reach the check and which fail
# the run, and that the check's verdict is the run's. Exit 1 on any difference.
set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
S=$(mktemp -d)
trap 'rm -rf "$S"' EXIT
failed=0

mkdir -p "$S/root/scripts" "$S/bin" "$S/root/crates/code/src" "$S/root/crates/doc/src" "$S/root/crates/also/src"
cp "$ROOT/scripts/mutants-run.sh" "$S/root/scripts/"
printf 'pub fn f() {}\n' > "$S/root/crates/code/src/lib.rs"
printf '    pub(crate) const N: u8 = 1;\n' > "$S/root/crates/also/src/lib.rs"
printf '//! Only a doc comment: nothing to mutate.\n' > "$S/root/crates/doc/src/lib.rs"
cat > "$S/bin/cargo" <<'EOT'
#!/bin/sh
echo "cargo $* target=${CARGO_TARGET_DIR-unset}" >> "$LOG"
exit "${FAKE_RC:-0}"
EOT
chmod +x "$S/bin/cargo"
cat > "$S/root/scripts/mutants-check.py" <<'EOT'
import os, sys
with open(os.environ["LOG"], "a") as f:
    f.write("check " + " ".join(sys.argv[1:]) + "\n")
sys.exit(int(os.environ.get("CHECK_RC", "0")))
EOT

# run EXPECTED_EXIT MEANING [ARG ...]: runs mutants-run.sh, compares its exit;
# fake_rc and check_rc are what the fake cargo and the fake check end with.
fake_rc=0 check_rc=0
run() {
    want=$1 what=$2
    shift 2
    : > "$S/log"
    set +e
    LOG="$S/log" FAKE_RC="$fake_rc" CHECK_RC="$check_rc" PATH="$S/bin:$PATH" CARGO_TARGET_DIR="$S/tgt" sh "$S/root/scripts/mutants-run.sh" "$@" > "$S/out" 2>&1
    got=$?
    set -e
    if [ "$got" -eq "$want" ]; then
        echo "right:      $what -> exit $got"
    else
        echo "WRONG:      $what: expected exit $want, got $got"; failed=1
    fi
}
# has PATTERN MEANING / hasnt PATTERN MEANING: about the recorded calls. A
# grep error (exit 2) is a WRONG for both, never a "not found".
found() {
    set +e
    grep -qE -e "$1" "$S/log"
    rc=$?
    set -e
    [ "$rc" -le 1 ] || { echo "WRONG:      grep failed on the pattern $1"; failed=1; }
    return "$rc"
}
has() { if found "$1"; then echo "right:      $2"; else echo "WRONG:      $2 (log: $(tr '\n' '|' < "$S/log"))"; failed=1; fi; }
hasnt() { if found "$1"; then echo "WRONG:      $2 (log: $(tr '\n' '|' < "$S/log"))"; failed=1; else echo "right:      $2"; fi; }

run 0 "every crate, all mutants caught"
has "^cargo mutants --package code --test-workspace=true --jobs 3 --output $S/tgt/mutants/code target=unset$" \
    "a crate with code is mutated, every workspace test judging, without the shared build folder"
has "^cargo mutants --package also " "indented code with a pub(crate) counts as code"
hasnt "--package doc " "a crate with only a doc comment is left out"
has "^check $S/tgt/mutants/also $S/tgt/mutants/code$" "the check judges exactly this run's folders"

mkdir -p "$S/tgt/mutants/old"
run 0 "one crate named" code
has "^check $S/tgt/mutants/code$" "results an earlier run left for other crates don't count"

run 2 "a name that is no crate" code typo
hasnt "." "a typo stops the run before anything runs"

run 0 "only a crate with no code" doc
hasnt "." "nothing to mutate: no mutants and no check"

for rc in 2 3; do
    fake_rc=$rc
    run 0 "cargo-mutants exit $rc (missed or timed out)" code
    has "^check " "exit $rc reaches the check, which judges"
done
for rc in 1 4; do
    fake_rc=$rc
    run 1 "cargo-mutants exit $rc (4: the unchanged code fails its tests)" code
    hasnt "^check " "exit $rc fails the run without a check"
done
fake_rc=0 check_rc=1
run 1 "the check fails" code

exit $failed

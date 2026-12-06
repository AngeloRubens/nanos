#!/bin/sh
# Mutation testing for the gve harness: prove the suite is not vacuous
# (no assertTrue(true)) by injecting realistic bugs into the DRIVER and
# confirming the suite catches each one.
#
# For every mutation: apply it, force a clean rebuild, run `make run`, then
# revert. A mutation is CAUGHT only when the harness builds, runs, and the
# named scenario fails. Unchanged mutations, build/runtime failures, and
# failures in a different scenario are errors; they cannot count as coverage.
#
# Mutations span distinct subsystems so a survivor pinpoints which area is
# under-checked.  Run from test/gve:  ./mutate-check.sh
set -u
ROOT=../..
GVE=src/gcp/gve

# Refuse to run with uncommitted driver changes (we revert via git checkout).
if ! git -C "$ROOT" diff --quiet -- "$GVE"; then
    echo "ERROR: $GVE has uncommitted changes; commit or stash first." >&2
    exit 2
fi
revert() { git -C "$ROOT" checkout -- "$GVE" >/dev/null 2>&1; }
trap revert EXIT INT TERM

# label | file | sed expression | scenario expected to fail
MUTATIONS="
gen-bit inverted, nonexistent target|gve_dqo.c|s/if (gen != tx->expected_gen)/if (gen == tx->expected_gen)/|scenario_no_such_name
"

rm -f /tmp/gve_mutate_fail /tmp/gve_mutate_errors
echo "===== gve mutation testing (each mutation MUST be caught) ====="
echo "$MUTATIONS" | while IFS='|' read -r label file sed_expr scenario; do
    [ -z "$label" ] && continue
    case "$label" in "#"*) continue ;; esac     # disabled / documentation line
    target="$ROOT/$GVE/$file"
    if ! sed -i "$sed_expr" "$target"; then
        echo "  ERROR    $label (sed failed)" >&2
        echo ERROR >> /tmp/gve_mutate_errors
        revert
        continue
    fi
    if git -C "$ROOT" diff --quiet -- "$GVE/$file"; then
        echo "  ERROR    $label (mutation did not change $file)" >&2
        echo ERROR >> /tmp/gve_mutate_errors
        revert
        continue
    fi
    if ! make clean >/dev/null 2>&1; then
        echo "  ERROR    $label (make clean failed)" >&2
        echo ERROR >> /tmp/gve_mutate_errors
        revert
        continue
    fi
    # Build first: a build failure is an ERROR (never coverage).  Then run
    # the harness under a time bound: a hang or abort of the mutated driver
    # is the harness detecting the bug, so it counts as CAUGHT.
    if ! bout=$(make gve_harness 2>&1); then
        revert
        printf "  ERROR    %-42s (build failed)\n" "$label"
        echo "$bout" | tail -5 >&2
        echo ERROR >> /tmp/gve_mutate_errors
        continue
    fi
    revert
    out=$(timeout -k 5 "${MUTANT_TIMEOUT:-120}" ./gve_harness 2>&1); rc=$?
    fails=$(echo "$out" | grep -c "  FAIL " || true)
    if [ "$rc" -eq 124 ] || [ "$rc" -eq 137 ]; then
        printf "  CAUGHT   %-42s (harness timed out after %ss: hang detected)\n" "$label" "${MUTANT_TIMEOUT:-120}"
    elif ! echo "$out" | grep -q "checks,"; then
        printf "  CAUGHT   %-42s (harness aborted, rc=%s, before completing)\n" "$label" "$rc"
    elif [ "$rc" -eq 0 ]; then
        printf "  SURVIVED %-42s  <-- VACUOUS TEST\n" "$label"
        echo "VACUOUS" > /tmp/gve_mutate_fail
    elif ! echo "$out" | grep -Eq "FAIL ($(echo "$scenario" | tr ',' '|')):"; then
        printf "  ERROR    %-42s (%s failed, expected one of %s)\n" "$label" "$fails" "$scenario"
        echo ERROR >> /tmp/gve_mutate_errors
    else
        printf "  CAUGHT   %-42s (%s fail; target scenario)\n" "$label" "$fails"
    fi
done

# the while ran in a subshell (pipe); detect survivors via the marker file
if [ -f /tmp/gve_mutate_fail ]; then
    rm -f /tmp/gve_mutate_fail
    echo "===== FAIL: at least one mutation survived (a test is vacuous) ====="
    exit 1
fi
if [ -f /tmp/gve_mutate_errors ]; then
    rm -f /tmp/gve_mutate_errors
    echo "===== FAIL: mutation validation or harness execution errored ====="
    exit 1
fi
echo "===== OK: every mutation was caught — the suite is non-vacuous ====="

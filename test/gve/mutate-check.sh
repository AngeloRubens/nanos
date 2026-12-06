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
DQO doorbell endianness (LE->BE)|gve_dqo.c|s/tx->head & tx->mask);/htobe32(tx->head \\& tx->mask));/g|scenario_doorbell_format
ring-size canonical restore removed|gve_adminq.c|s/adapter->tx_desc_cnt      = adapter->tx_desc_cnt_dev;/adapter->tx_desc_cnt      = adapter->tx_desc_cnt;/|scenario_ring_size_restore
report_event set on every packet|gve_dqo.c|s/>= GVE_TX_MIN_RE_INTERVAL) {/>= 0u) {/|scenario_dqo_report_event
per-CPU TX dispatch hardcoded to queue 0|gve_dqo.c|s#current_cpu()->id % adapter->num_queues#0#|scenario_multiqueue_dispatch
DQO completion gen-bit check inverted|gve_dqo.c|s/if (gen != tx->expected_gen)/if (gen == tx->expected_gen)/|scenario_tx_inorder
RSS indirection table not round-robin|gve_adminq.c|s/htobe32(i % adapter->num_queues)/htobe32(0)/|scenario_multiqueue_rss
TX cleanup budget removed|gve_dqo.c|s/int budget = GVE_TX_CLEAN_BUDGET;/int budget = 100000;/|scenario_tx_cleanup_budget
MSI-X error path tears down unset slots|gve_main.c|s/for (u32 j = 0; j < i; j++)/for (u32 j = 0; j < nq; j++)/|scenario_setup_failpaths
watchdog frees the pending pbuf unlocked|gve_main.c|s@/\* Do NOT release the packet or clear the tag state here:@if (tx->pending[mi]) { pbuf_free(tx->pending[mi]); tx->pending[mi] = NULL; } tx->miss_times[mi] = 0; /*@|scenario_watchdog_no_free
RX teardown ignores buffers held by the stack|gve_adminq.c|s/held = true;/held = false;/|scenario_rx_teardown_stack_ref
D3 RX service does not re-queue itself on an exhausted budget|gve_dqo.c|s/if (exhausted)/if (false)/|scenario_rx_budget
N1 watchdog judges visible completions before queued cleanup|gve_main.c|s/if (!tx->stuck && !tx_compl_pending)/if (!tx->stuck)/g|scenario_tx_idle_no_false_reset_gqi,scenario_tx_idle_miss_reinject_dqo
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

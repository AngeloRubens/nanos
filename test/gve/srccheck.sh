#!/bin/sh
# LINT, not a test: a text-pattern check that detects edits to the spelling
# below and proves no behaviour.  Source-level check for what no run can show: the watchdog reads words that
# other CPUs write (ring heads, event counters) with gve_load32, one single
# load that the compiler may neither merge, split nor re-read, and the GQI
# snapshot (tail, device counter, head) keeps its read_barrier between the
# loads.  A runtime scenario cannot observe compiler code generation, so this
# only checks that the driver is spelled that way.
set -u
SRC=../../src/gcp/gve/gve_main.c
rc=0
need() {
    if ! grep -qF -- "$1" "$SRC"; then
        echo "srccheck: missing in gve_main.c: $1" >&2
        rc=1
    fi
}
forbid() {
    if grep -qF -- "$1" "$SRC"; then
        echo "srccheck: plain read in gve_main.c: $1" >&2
        rc=1
    fi
}
need 'u32 h = gve_load32(&tx->compl_head);'
need 'u32 rh = gve_load32(&rx->compl_head);'
need 'u32 tail = gve_load32(&tx->tail);'
need 'u32 head = gve_load32(&tx->head);'
need 'gve_load32(&adapter->event_counters[tx->event_counter_idx])'
need 'gve_load32(&adapter->event_counters[rx->event_counter_idx])'
need 'timestamp miss = __atomic_load_n(&tx->miss_times[mi], __ATOMIC_RELAXED);'
forbid 'u32 h = tx->compl_head;'
forbid 'u32 rh = rx->compl_head;'
forbid 'u32 tail = tx->tail;'
forbid 'u32 head = tx->head;'
# tail, then the counter, then head, with a read_barrier after each of the
# first two loads
awk '
/u32 tail = gve_load32\(&tx->tail\);/ { s = 1; next }
s == 1 && /read_barrier\(\);/ { s = 2; next }
s == 2 && /gve_load32\(&adapter->event_counters\[tx->event_counter_idx\]\)/ { s = 3; next }
s == 3 && /read_barrier\(\);/ { s = 4; next }
s == 4 && /u32 head = gve_load32\(&tx->head\);/ { s = 5 }
END { exit s == 5 ? 0 : 1 }' "$SRC" || {
    echo "srccheck: GQI snapshot lost its tail / counter / head order" >&2
    rc=1
}
if ! grep -qF -- '__atomic_store_n(&tx->compl_head, next_head, __ATOMIC_RELEASE);' ../../src/gcp/gve/gve_dqo.c; then
    echo "srccheck: gve_dqo.c: compl_head is not advanced with a release store" >&2
    rc=1
fi
[ "$rc" -eq 0 ] && echo "srccheck: ok"
exit $rc

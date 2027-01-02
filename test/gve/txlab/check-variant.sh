#!/bin/bash
# Run only on a disposable, already selected CI checkout. Keep the tests intact.
set -euo pipefail
case "$1" in
    A) exit 0 ;;
    B) scenario=scenario_tx_wake_threshold
       expected="B stays stopped"
       sed -i 's/^#if GVE_TX_VARIANT == 1$/#if 0/' src/gcp/gve/gve_{datapath,dqo}.c ;;
    C) scenario=scenario_tx_variant_ring_size
       expected="variant C uses"
       sed -i 's/^#if GVE_TX_VARIANT == 2$/#if 0/' src/gcp/gve/gve_priv.h ;;
    D) scenario=scenario_tx_direct_and_fallback_order
       expected="D records the empty-queue direct send"
       sed -i 's/^#if GVE_TX_VARIANT == 3$/#if 0/' src/gcp/gve/gve_{datapath,dqo}.c ;;
    *) exit 2 ;;
esac
make -C test/gve gve_harness
rc=0
test/gve/gve_harness "$scenario" > "$RUNNER_TEMP/negative.log" || rc=$?
cat "$RUNNER_TEMP/negative.log"
test "$rc" = 1
grep -Fq "$expected" "$RUNNER_TEMP/negative.log"

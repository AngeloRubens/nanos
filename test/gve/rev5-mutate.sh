#!/bin/sh
# Review mutants against the author's whole suite and the review's fuzz.
# label | file | sed expression | extra (stress: also the threaded test)
cd "$(dirname "$0")" || exit 2
G=../../src/gcp/gve
cat > m.txt <<'M'
G2 reserve without the lost ring end|gve_priv.h|s/(2 \* (GVE_TX_MAX_PKT_LEN/(1 * (GVE_TX_MAX_PKT_LEN/|
G4 create keeps the GQI flag|gve_adminq.c|/^static boolean gve_create_tx_queue(/,/^}/s/tx->irq_armed  *= false;/(void)0;/|
G5 too long packet stops the queue|gve_datapath.c|s/return;     \/\* drop \*\/$/{ tx->running = false; return; }/|
D3 turnup arms without the flag|gve_main.c|/^static void gve_turnup_irqs/,/^}/s/__atomic_store_n(&tx->irq_armed, true, __ATOMIC_RELAXED);/(void)0;/|
D4 in-flight cap ignored|gve_dqo.c|s/if (inflight >= .*$/if (0 \&\& inflight)/|
D5 create keeps the DQO flag|gve_adminq.c|/^static boolean gve_create_tx_queue_dqo(/,/^}/s/tx->irq_armed  *= false;/(void)0;/|
A1 GQI arms with completions left|gve_datapath.c|s/^    if (!more)$/    if (1)/|
A2 DQO arms with completions left|gve_dqo.c|s/^    if (!more)$/    if (1)/|
A3 GQI handler clears the flag before the mask|gve_priv.h|/^static inline void gve_tx_irq_mask_gqi/,/^}/{s/^{$/{ __atomic_store_n(\&tx->irq_armed, false, __ATOMIC_RELEASE); memory_barrier();/;s/^    __atomic_store_n(.*$//}|stress
A4 GQI no look after arming|gve_datapath.c|/^static boolean gve_tx_irq_arm_gqi/,/^}/s/^            tx->tail)$/            tx->tail || 1)/|stress
A5 DQO no look after arming|gve_dqo.c|/^static boolean gve_tx_irq_arm_dqo/,/^}/s/!= tx->expected_gen)/!= tx->expected_gen || 1)/|stress
A6 GQI drain ignores a reset|gve_datapath.c|/^static boolean gve_tx_drain_gqi/,/^}/s/if (adapter->flags \& .*$/if (0)/|
A7 DQO drain ignores a reset|gve_dqo.c|/^static boolean gve_tx_drain_dqo/,/^}/s/if (adapter->flags \& .*$/if (0)/|
Q1 one slot returned per packet|gve_dqo.c|s/k < tx->tag_qpl_n\[tag\]; k++/k < 1; k++/|
Q2 every slot holds the packet start|gve_dqo.c|s/GVE_DQO_BUF_SIZE, copied)/GVE_DQO_BUF_SIZE, 0)/|
Q3 buffer size always a full slot|gve_dqo.c|s/desc->buf_size    = len;/desc->buf_size    = qpl ? GVE_DQO_BUF_SIZE : len;/|
Q4 descriptor count one short|gve_dqo.c|s/(u16_t)(tx->head - first);/(u16_t)(tx->head - first - 1);/|
Q5 dropped DQO-QPL packet leaks|gve_dqo.c|/QPL: no room is reserved/,/return;/s/pbuf_free(p);/(void)0;/|
W1 stuck threshold at the cap|gve_main.c|s/gve_tx_dqo_max_inflight(mask) \/ 2);/gve_tx_dqo_max_inflight(mask));/|
W2 stuck threshold of one|gve_main.c|s/gve_tx_dqo_max_inflight(mask) \/ 2);/1);/|
S1 short page list check without the wrap|gve_datapath.c|s/^        2 \* (p->tot_len/        (p->tot_len/|
R1 GQI RX published before its service|gve_adminq.c|/^static boolean gve_create_rx_queue(/,/^}/{s/^    gve_rx_init(rx);/    rx->adapter = adapter;/;s/^    rx->adapter = adapter;$/    gve_rx_init(rx);/}|
M
sed -n '/^[A-Z]/p' m.txt | while IFS='|' read -r label file expr extra; do
    [ -f $G/$file ] || continue
    sed -i "$expr" $G/$file
    if git diff --quiet -- $G; then echo "NOMATCH  $label"; continue; fi
    rm -f gve_harness
    if ! make gve_harness > b.log 2>&1; then
        echo "NOBUILD  $label"; grep error b.log | head -3
    else
        timeout 120 ./gve_harness > o1 2>&1; r1=$?
        timeout 200 ./gve_harness scenario_rev5_fuzz > o2 2>&1; r2=$?
        timeout 200 ./gve_harness scenario_rev5_fuzz_reset > o3 2>&1; r3=$?
        echo "MUTANT $label: suite rc=$r1 ($(grep -ac FAIL o1) FAIL), fuzz rc=$r2, fuzz_reset rc=$r3"
        grep -a 'FAIL' o1 | head -2
        if [ "$extra" = stress ]; then
            sed 's/-fsanitize=thread/-O2/' Makefile > Mk; rm -f gve_harness_tsan
            make -f Mk gve_harness_tsan > b.log 2>&1
            timeout 300 ./gve_harness_tsan scenario_rev5_stress > o4 2>&1
            echo "   stress rc=$?"; grep -a 'FAIL\|burst' o4 | head -4
        fi
    fi
    git checkout -- $G
done

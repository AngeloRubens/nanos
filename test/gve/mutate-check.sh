#!/bin/sh
# Mutation testing for the gve harness: prove the suite is not vacuous
# (no assertTrue(true)) by injecting realistic bugs into the DRIVER and
# confirming the suite catches each one.
#
# For every mutation: apply it, force a clean rebuild of gve_harness, revert
# the source, then run the named scenario(s) ONE AT A TIME through the
# harness's own dispatcher (`./gve_harness <scenario>`).  A mutation is
# CAUGHT only when one of its named scenarios fails (FAIL lines, an abort, or
# a timeout inside that scenario).  A scenario that passes on the mutant
# does not catch it; a mutation no named scenario catches SURVIVED.  A
# scenario name the harness does not know, a scenario that already fails on
# the unmutated driver, an unchanged file or a build failure is an ERROR:
# none of them can count as coverage.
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
# Private scratch directory: the marker files are never shared with, or
# inherited from, another run.
WORK=$(mktemp -d) || exit 2
revert() { git -C "$ROOT" checkout -- "$GVE" >/dev/null 2>&1; }
cleanup() { revert; rm -rf "$WORK"; }
trap cleanup EXIT
# A signal must end the run: without this the script resumed after the trap
# and could print the OK line below with the markers already deleted.
trap 'exit 130' INT TERM

# label | file | sed expression | scenario(s), any one of which must fail
# A mutation may have several sed expressions, separated by ";;".  Each one
# must change the file on its own: an expression that matches nothing is an
# ERROR (otherwise one matching expression hides a stale one).
# (scenarios that exist only in the concurrency build, such as the concurrent
# reset and link-task ones, are in the second list, SMP_MUTATIONS below: that
# pass builds the ThreadSanitizer harness.  GVE_MUTATE_SMP=0 skips it.)
MUTATIONS="
P9 a GQI-RDA queue destroy keeps the pool|gve_adminq.c|/^static void gve_release_rx_queue(/,/^}/s/^            gve_rx_pool_unmapped(adapter, pool);$/            (void)0;/|scenario_rx_pool_held
P1 queue destroy keeps the driver reference on the RX buffers|gve_adminq.c|s/^            pbuf_free(gve_rx_pbuf(rx, i));$/            (void)0;/|scenario_rx_pool_held
P2 a freed RX buffer does not count|gve_adminq.c|s/^    gve_rx_pool_put(((struct gve_rx_buf \*)p)->pool);$/    (void)p;/|scenario_rx_pool_held
P3 no pool reference for the page list|gve_adminq.c|s/pool->refs = count + 1;/pool->refs = count;/|scenario_rx_pool_held
P4 an RX buffer loses its custom flag on reuse|gve_datapath.c|s/p->flags = PBUF_FLAG_IS_CUSTOM;/p->flags = 0;/|scenario_rx_pool_held
P5 a refused unregister frees the RX pages|gve_adminq.c|/^static void gve_qpl_unregister_all(/,/^}/s/^                pool->keep_pages = true;$/                (void)0;/|scenario_rx_pool_unregister_refused
P6 the RX pages are not kept for the admin queue release|gve_adminq.c|/^static void gve_rx_pool_unmapped(/,/^}/s/if (gve_dma_deferring(adapter))$/if (0)/|scenario_rx_pool_dead_adminq
P7 RX pages are freed after a failed admin queue release|gve_adminq.c|/^void gve_dma_deferred_done(/,/^}/s/^                pool->keep_pages = true;$/                (void)0;/|scenario_rx_pool_dead_adminq
P10 the pool is kept when its page list cannot be allocated|gve_adminq.c|s/^        deallocate(adapter->general, pool, gve_rx_pool_size(num_pages));$/        (void)0;/|scenario_rx_pool_no_pages
P11 kept pages also keep the chunk array|gve_adminq.c|s/^        gve_free(adapter, pool->chunks,$/        if (0) gve_free(adapter, pool->chunks,/|scenario_rx_pool_unregister_refused
DQO doorbell endianness (LE->BE)|gve_dqo.c|s/tx->head & tx->mask);/htobe32(tx->head \\& tx->mask));/g|scenario_doorbell_format
ring-size canonical restore removed|gve_adminq.c|s/adapter->tx_desc_cnt      = adapter->tx_desc_cnt_dev;/adapter->tx_desc_cnt      = adapter->tx_desc_cnt;/|scenario_ring_size_restore
report_event set on every packet|gve_dqo.c|s/>= GVE_TX_MIN_RE_INTERVAL) {/>= 0u) {/|scenario_dqo_report_event
per-CPU TX dispatch hardcoded to queue 0|gve_dqo.c|s#current_cpu()->id % adapter->num_queues#0#|scenario_multiqueue_dispatch
DQO completion gen-bit check inverted|gve_dqo.c|s/if (gen != tx->expected_gen)/if (gen == tx->expected_gen)/|scenario_tx_inorder
RSS indirection table not round-robin|gve_adminq.c|s/htobe32(i % adapter->num_queues)/htobe32(0)/|scenario_multiqueue_rss
TX cleanup budget removed|gve_dqo.c|s/int budget = GVE_TX_CLEAN_BUDGET;/int budget = 100000;/|scenario_tx_cleanup_budget
MSI-X error path tears down unset slots|gve_main.c|s/for (u32 j = 0; j < i; j++)/for (u32 j = 0; j < 2 * nq; j++)/|scenario_setup_failpaths
watchdog frees the pending pbuf unlocked|gve_main.c|s@/\* Do NOT release the packet or clear the tag state here:@if (tx->pending[mi]) { pbuf_free(tx->pending[mi]); tx->pending[mi] = NULL; } tx->miss_times[mi] = 0; /*@|scenario_watchdog_no_free
D3 RX service does not re-queue itself on an exhausted budget|gve_dqo.c|s/if (exhausted)/if (false)/|scenario_rx_budget
N1 GQI watchdog judges descriptors the device already completed|gve_main.c|s/for (u32 s = tail + done; s != head; s++)/for (u32 s = tail; s != head; s++)/|scenario_tx_idle_no_false_reset_gqi,scenario_gqi_stopped_partial
N2 DQO watchdog defers judging while any completion is visible|gve_main.c|s/seen\[t >> 6\] .= 1ull << (t \& 63);/{ for (u32 q = 0; q < (size >> 6); q++) seen[q] = ~0ull; }/|scenario_dqo_lost_completion_under_traffic,scenario_dqo_miss_under_traffic
N3 DQO watchdog never judges an aged miss, whatever the ring holds|gve_main.c|s/if (gve_tag_seen(seen, mi))/if (1 + gve_tag_seen(seen, mi))/|scenario_dqo_miss_under_traffic
N4 DQO watchdog judges a miss whose REINJECT is already in the ring|gve_main.c|s/if (gve_tag_seen(seen, mi))/if (0 \&\& gve_tag_seen(seen, mi))/|scenario_tx_idle_miss_reinject_dqo
N5 GQI watchdog kicks only running queues|gve_main.c|s/if (!tx->stuck \&\& head != tail) {/if (!tx->stuck \&\& tx->running \&\& head != tail) {/;;/^static void gve_watchdog_gqi_kick/,/^}/s/gve_load32(\&tx->head) != gve_load32(\&tx->tail))/tx->running \&\& &/|scenario_gqi_stopped_partial
N6 DQO watchdog kicks only running queues|gve_main.c|s/gve_load32(\&tx->head) != gve_load32(\&tx->desc_tail)) {/tx->running \&\& &/;;/^static void gve_watchdog_dqo_kick/,/^}/s/gve_load32(\&tx->head) != gve_load32(\&tx->desc_tail))$/tx->running \&\& &/|scenario_watchdog_stopped_dqo
N7 DQO watchdog passes run after the rotated loop triggered a reset|gve_main.c|/^static boolean gve_watchdog_scan_dqo/,/^}/{/Re-check before touching any of it/,/return false;/s/return false;/(void)0;/}|scenario_watchdog_dqo_trigger_then_passes
N131 watchdog reads a stamp newer than the tick as expired|gve_main.c|s/return (ts < now_ts) \&\& (now_ts - ts > deadline);/return now_ts - ts > deadline;/|scenario_watchdog_newer_stamps
N8 GQI RX service does not re-queue itself on an exhausted budget|gve_datapath.c|s/if (exhausted)/if (false)/|scenario_rx_budget_gqi
N10 queue count not capped by the registered-page budget|gve_adminq.c|s/nq = (u32)MIN((u64)nq, MAX(adapter->max_registered_pages \/ min_pair, 1));/(void)min_pair;/|scenario_dqo_qpl_sizing
N11 device descriptor page not zeroed|gve_adminq.c|s/allocate_zero(adapter->contiguous, PAGESIZE);/allocate(adapter->contiguous, PAGESIZE);/|scenario_describe_zeroed
N13 in-flight packet cap removed|gve_dqo.c|s/if (inflight >= gve_tx_dqo_max_inflight(tx->mask))/if (false)/|scenario_dqo_pending_cap
N14 DQO watchdog assumes generation 1 whatever lap the head is in|gve_main.c|s/u8 gen = 1 ^ ((h \/ size) \& 1);/u8 gen = 1;/|scenario_dqo_wd_wrap_tx
N15 RX watchdog guard assumes generation 1 whatever lap the head is in|gve_main.c|s/u8 egen = 1 ^ ((rh \/ ((u32)rx->mask + 1)) \& 1);/u8 egen = 1;/|scenario_dqo_wd_wrap_rx
N16 DQO watchdog scan does not flip the generation at the ring wrap|gve_main.c|s/if (!((h + 1) \& mask))/if (0)/|scenario_dqo_wd_wrap_tx
N17 DQO watchdog lets each visible entry explain one more aged tag|gve_main.c|s/seen\[t >> 6\] .= 1ull << (t \& 63);/{ u32 q; for (q = 0; q < size; q++) if (tx->tx_timestamps[q] \&\& !gve_tag_seen(seen, q)) { seen[q >> 6] ^= 1ull << (q \& 63); break; } }/|scenario_dqo_wd_duplicate_completions
N18 setup continues when the watchdog bitmap cannot be allocated|gve_main.c|s/if (adapter->wd_seen == INVALID_ADDRESS) {/if (0) {/|scenario_setup_failpaths
N19 DQO watchdog takes the generation from expected_gen, not from the head snapshot|gve_main.c|s/u8 gen = 1 ^ ((h \/ size) \& 1);/u8 gen = tx->expected_gen;/|scenario_dqo_wd_wrap_tx
N20 RX watchdog guard takes the generation from expected_gen, not from the head snapshot|gve_main.c|s/u8 egen = 1 ^ ((rh \/ ((u32)rx->mask + 1)) \& 1);/u8 egen = rx->expected_gen;/|scenario_dqo_wd_wrap_rx
N21 TX queue destroy sets the software ring to NULL|gve_adminq.c|s/^    gve_drop_br(tx->br);$/    gve_drop_br(tx->br); tx->br = NULL;/|scenario_linkoutput_vs_teardown,scenario_linkoutput_vs_teardown_gqi
N22 failed reset releases global_lock without the link-dirty handoff|gve_main.c|/the task does nothing while/,/}/s/gve_global_unlock(adapter);/spin_unlock(\&adapter->global_lock);/|scenario_setup_alloc_fail
N23 failed gve_setup keeps the software TX rings|gve_main.c|s/^        gve_free_tx_rings(adapter);$/        (void)0;/|scenario_setup_failpaths
N24 reset end does not kick queues holding packets|gve_main.c|s/if (!queue_empty(adapter->tx_dqo\[i\].br))/if (0)/;;s/} else if (!queue_empty(adapter->tx\[i\].br)) {/} else if (0) {/|scenario_r7_send_in_reset_window
N25 admin queue page freed without waiting for ADMINQ_PFN to read 0|gve_adminq.c|s/if (be32toh(pfn) == 0) {/if (1) {/|scenario_adminq_release_stuck
N26 probe failure path does not release the admin queue|gve_main.c|s/^    gve_dma_deferred_done(adapter, gve_adminq_release(adapter));$/    (void)0;/|scenario_cmd_failures
N27 reset skips the release and reuses the old admin queue page|gve_main.c|s/boolean released = gve_adminq_release(adapter);/boolean released = true;/;;/^closure_func_basic(thunk, void, gve_reset)/,/^  done:/s/if (!gve_adminq_setup(adapter)) {/if (0) {/|scenario_reset_adminq_fresh
N28 release frees the page before waiting for the read-back 0|gve_adminq.c|s/^    pci_bar_write_4(&adapter->reg_bar, GVE_REG_ADMINQ_PFN, 0);$/&\n    deallocate(adapter->contiguous, adapter->adminq, PAGESIZE);/|scenario_reset_adminq_fresh,scenario_adminq_release_stuck
N29 new admin queue registered without resetting the command head|gve_adminq.c|s/^    adapter->adminq_head = 0;$/    (void)0;/|scenario_reset_adminq_fresh
N30 failed reset does not release the new admin queue|gve_main.c|/^  err_release:/,/^  done:/s/gve_dma_deferred_done(adapter, gve_adminq_release(adapter));/(void)0;/|scenario_reset_adminq_failures
N31 reset carries on after the device did not release the old queue|gve_main.c|s/boolean released = gve_adminq_release(adapter);/boolean released = (gve_adminq_release(adapter), true);/|scenario_reset_adminq_release_stuck
N32 failed reset writes PFN 0 for the new admin queue but never frees its page|gve_main.c|/^  err_release:/,/^  done:/s/gve_dma_deferred_done(adapter, gve_adminq_release(adapter));/pci_bar_write_4(\&adapter->reg_bar, GVE_REG_ADMINQ_PFN, 0); adapter->adminq = NULL;/|scenario_reset_adminq_failures
N33 reset teardown frees device memory although a destroy command timed out|gve_adminq.c|/^void gve_dma_free/,/^}/s/if (gve_dma_deferring(adapter))$/if (0)/|scenario_reset_destroy_timeout
N34 a reset request raised during the reset is not looked at again|gve_main.c|s/^    if (pci_bar_read_4(&adapter->reg_bar, GVE_REG_DEVICE_STATUS) \&$/    if (0 \&\& pci_bar_read_4(\&adapter->reg_bar, GVE_REG_DEVICE_STATUS) \&/|scenario_reset_status_recheck
N35 chained resets are not bounded tightly (limit 3 -> 50)|gve_priv.h|s/#define GVE_RESET_RECHECK_MAX   3/#define GVE_RESET_RECHECK_MAX   50/|scenario_reset_status_recheck
N36 reset on a dead adapter goes ahead and uses the leaked admin queue|gve_main.c|/boolean dead = /{n;s/GVE_FLAG_ONGOING_RESET);/GVE_FLAG_ONGOING_RESET) \&\& 0;/}|scenario_reset_on_dead_adapter
N37 failed admin queue allocation in gve_init leaves the register BAR mapped|gve_main.c|/if (!gve_adminq_setup(adapter)) {/,/}/{/pci_bar_deinit(&adapter->reg_bar)/d}|scenario_probe_adminq_alloc_fail
N38 deferred device memory is leaked instead of freed after the release|gve_adminq.c|s/^                deallocate(adapter->contiguous, n->p, n->size);$/                (void)0;/|scenario_reset_destroy_timeout
N39 deferral ends after the old release, the rebuild frees at once|gve_main.c|s/^    gve_dma_deferred_done(adapter, released);$/&\n    adapter->dma_defer = false;/|scenario_reset_rebuild_timeout
N40 queue setup retries at smaller sizes on a dead admin queue|gve_adminq.c|s/if (!adapter->adminq_running) {/if (0) {/|scenario_reset_rebuild_timeout
N41 a reset whose RSS command timed out is reported as a success|gve_main.c|/^closure_func_basic(thunk, void, gve_reset)/,/^  done:/s/if (!adapter->adminq_running) {/if (0) {/|scenario_reset_rss_timeout
N42 packets the device may still use are freed at once after a timed-out destroy|gve_adminq.c|/^void gve_free_pbufs/,/^}/s/if (gve_dma_deferring(adapter))$/if (0)/|scenario_reset_rx_pbufs_leak,scenario_reset_tx_pbufs_leak
N43 gve_setup does not defer frees of device memory|gve_main.c|/^closure_func_basic(netif_dev_setup, boolean, gve_setup,/,/^}/s/adapter->dma_defer = true;/adapter->dma_defer = false;/|scenario_setup_timeout
N44 the failed-reset exit leaves dma_defer set|gve_main.c|/^  done:/{n;s/adapter->dma_defer = false;/(void)0;/}|scenario_reset_adminq_release_stuck
N45 a successful reset leaves dma_defer set|gve_main.c|/Every deferral implies a dead admin queue/,/adapter->dma_defer = false;/s/adapter->dma_defer = false;/(void)0;/|scenario_reset_destroy_timeout
N46 gve_init does not defer frees of device memory|gve_main.c|/^static boolean gve_init(gve adapter)/,/^}/s/adapter->dma_defer = true;/adapter->dma_defer = false;/|scenario_probe_timeout
N47 a successful gve_setup leaves dma_defer set|gve_main.c|/No deferral can be pending here/,/adapter->dma_defer = false;/s/adapter->dma_defer = false;/(void)0;/|scenario_reset_destroy_timeout
N48 deferred packets are freed at once and again at the release|gve_adminq.c|s/^            gve_dma_defer(adapter, pbufs\[i\], 0);$/            gve_dma_defer(adapter, pbufs[i], 0), pbuf_free(pbufs[i]);/|scenario_reset_rx_pbufs_leak,scenario_reset_tx_pbufs_leak
N49 deferred packets are never freed after an acknowledged release|gve_adminq.c|s/^                pbuf_free(n->p);$/                (void)0;/|scenario_reset_rx_pbufs_leak,scenario_reset_tx_pbufs_leak
N50 admin command wait budget back to 64 polls (0.3 s)|gve_priv.h|s/#define GVE_ADMINQ_MAX_POLLS    2000/#define GVE_ADMINQ_MAX_POLLS    64/|scenario_adminq_wait_budget
N51 a pbuf that cannot be recorded for later is freed at once|gve_adminq.c|s/return;                          \/\* leak \*\//{ if (!size) pbuf_free(p); return; }/|scenario_defer_pbufs_alloc_fail
N52 packets are always deferred, also by a healthy reset|gve_adminq.c|/^void gve_free_pbufs/,/^}/s/if (gve_dma_deferring(adapter))$/if (1)/|scenario_reset_rx_pbufs_leak,scenario_reset_tx_pbufs_leak
N53 the management block is counted in num_irq_dbs|gve_adminq.c|s/htobe32(GVE_IRQ_DB_MGMT(nq));/htobe32(GVE_IRQ_DB_COUNT(nq));/|scenario_cfg_irq_db_count
N54 num_irq_dbs is the MSI-X vector count minus one, not the notify blocks in use|gve_adminq.c|s/htobe32(GVE_IRQ_DB_MGMT(nq));/htobe32(pci_get_msix_count(adapter->pdev) - 1);/|scenario_cfg_irq_db_count
N55 the GQI RX page list is one 4 MiB block again, not 2 MiB chunks|gve_priv.h|s/#define GVE_QPL_CHUNK_BYTES     (2u << 20)/#define GVE_QPL_CHUNK_BYTES     (64u << 20)/|scenario_gqi_qpl_big_rings
N56 every RX page is looked up in the first chunk|gve_priv.h|s/return (u8 \*)rx->qpl_chunks\[idx \/ GVE_QPL_CHUNK_PAGES\] +/return (u8 *)rx->qpl_chunks[0] +/|scenario_gqi_qpl_big_rings
N57 setup retries with halved rings after a device status error|gve_adminq.c|s/^        if (adapter->setup_dev_err)$/        if (0 \&\& adapter->setup_dev_err)/|scenario_setup_dev_status_error
N58 the device status mark is not cleared at the start of an attempt|gve_adminq.c|s/^    adapter->setup_dev_err = false;$/    (void)0;/|scenario_setup_dev_status_error
N59 the last RX page chunk is not given back|gve_adminq.c|/^static void gve_qpl_chunks_free/,/^}/s/c < n; c++/c + 1 < n; c++/|scenario_gqi_qpl_big_rings,scenario_setup_dev_status_error
N60 the device status is not recorded by the setup commands|gve_adminq.c|s/^        adapter->setup_dev_err = true;$/        (void)0;/|scenario_setup_dev_status_error
N61 GQI RX ring not clamped to the data slots the device provides|gve_adminq.c|s/if (!adapter->dqo \&\& adapter->rx_data_slot_cnt \&\&/if (0 \&\& !adapter->dqo \&\& adapter->rx_data_slot_cnt \&\&/|scenario_gqi_slot_clamp
N66 DQO-QPL TX bounce area sized at half a slot per descriptor|gve_adminq.c|s/return (u16)((tx_desc_cnt \* GVE_DQO_BUF_SIZE + PAGESIZE - 1) >> PAGELOG);/return (u16)(((tx_desc_cnt * GVE_DQO_BUF_SIZE + PAGESIZE - 1) >> PAGELOG) \/ 2);/|scenario_dqo_qpl_sizing
N67 DQO-QPL rings not halved to the registered-page limit|gve_adminq.c|s/^    if (adapter->max_registered_pages) {$/    if (0) {/|scenario_dqo_qpl_sizing
N68 DQO-QPL setup goes on below one minimum queue pair|gve_adminq.c|/registered-page limit cannot fit minimum/,/return false;/s/return false;/break;/|scenario_dqo_qpl_sizing
N69 DQO-QPL TX ring shrinks below the minimum with the RX ring|gve_adminq.c|s/^            if (adapter->tx_desc_cnt > GVE_MIN_RING_SIZE)$/            if (1)/|scenario_dqo_qpl_sizing
N70 DQO-QPL TX pages not recomputed after the rings were halved|gve_adminq.c|s/^    adapter->tx_pages_per_qpl = gve_dqo_tx_qpl_pages(adapter->tx_desc_cnt);$/    (void)0;/|scenario_dqo_qpl_sizing
N71 DQO-QPL page budget computed in 32 bits|gve_adminq.c|s/u64 budget = adapter->max_registered_pages/u32 budget = adapter->max_registered_pages/|scenario_dqo_qpl_sizing
N72 DQO-QPL queue cap computed in 32 bits|gve_adminq.c|s/MAX(adapter->max_registered_pages \/ min_pair, 1)/MAX((u32)(adapter->max_registered_pages \/ min_pair), 1)/|scenario_dqo_qpl_sizing
N73 MSI-X left enabled when too few vectors are available|gve_main.c|/need %d MSI-X vectors, only %d available/,/return false;/{/pci_disable_msix/d}|scenario_setup_failpaths
N74 setup carries on when the CONFIGURE_RSS command timed out|gve_main.c|/^closure_func_basic(netif_dev_setup, boolean, gve_setup,/,/^}/s/if (!adapter->adminq_running) {/if (0) {/|scenario_setup_timeout
N76 a setup command that timed out is recorded as refused by the device|gve_adminq.c|/^static boolean gve_setup_cmd/,/^}/s/if (adapter->adminq_running) {/if (1) {/|scenario_setup_cmd_timeout
N77 a refused UNREGISTER_PAGE_LIST kills the admin queue|gve_adminq.c|/^static boolean gve_unregister_qpl/,/^}/s/^    if (gve_adminq_execute_cmd(adapter, cmd) .. !adapter->adminq_running)$/    if (!gve_adminq_execute_cmd(adapter, cmd)) adapter->adminq_running = false;\\n    if (1)/|scenario_reset_refused_teardown
H1 GQI queue does not stop after the write|gve_datapath.c|s/if (!gve_tx_room_gqi(tx)) {/if (0) {/|scenario_tx_worst_case,scenario_tx_stop_after_write
H1 DQO queue does not stop after the write|gve_dqo.c|s/if (!gve_tx_room_dqo(tx)) {/if (0) {/|scenario_tx_worst_case,scenario_tx_stop_after_write
H3 GQI room ignores the descriptors|gve_datapath.c|s/tx->head - tx->tail + GVE_TX_MAX_DATA_DESCS <=/tx->head - tx->tail + 1 <=/|scenario_tx_worst_case
H4 GQI room ignores the page list|gve_datapath.c|s/tx->qpl_used + MIN(GVE_TX_MAX_QPL_BYTES, tx->qpl_size) <=/tx->qpl_used <=/|scenario_tx_worst_case
H10 GQI queue with a short page list never has room|gve_datapath.c|s/MIN(GVE_TX_MAX_QPL_BYTES, tx->qpl_size)/GVE_TX_MAX_QPL_BYTES/|scenario_tx_worst_case
H11 long chain is not copied|gve_priv.h|s/pbuf_clen(p) > GVE_TX_MAX_DATA_DESCS/pbuf_clen(p) > 99/|scenario_tx_too_large
H6 GQI-QPL packet that is too long is posted|gve_datapath.c|s/p->tot_len > GVE_TX_MAX_PKT_LEN/p->tot_len > 65535u/|scenario_tx_too_large
H8 DQO room ignores the descriptors|gve_dqo.c|s/tx->head - tx->desc_tail + 1 + GVE_TX_MAX_DATA_DESCS +/tx->head - tx->desc_tail + 1 +/|scenario_tx_worst_case
H9 DQO-QPL room ignores the slots|gve_dqo.c|s/tx->qpl_free_slots >= GVE_TX_MAX_DATA_DESCS;/tx->qpl_free_slots >= 0;/|scenario_tx_worst_case
I1 GQI armed interrupt armed again|gve_datapath.c|s/if (__atomic_load_n(&tx->irq_armed, __ATOMIC_ACQUIRE))$/if (0)/|scenario_tx_irq_once
I2 DQO armed interrupt armed again|gve_dqo.c|s/if (__atomic_load_n(&tx->irq_armed, __ATOMIC_ACQUIRE))$/if (0)/|scenario_tx_irq_once
I3 GQI mask leaves the armed flag set|gve_priv.h|s/__atomic_store_n(&tx->irq_armed, false, __ATOMIC_RELEASE);/(void)0;/|scenario_tx_irq_drains
I4 DQO handler leaves the armed flag set|gve_main.c|/^closure_func_basic(thunk, void, gve_tx_dqo_irq)/,/^}/s/__atomic_store_n(&tx->irq_armed, false, __ATOMIC_RELEASE);/(void)0;/|scenario_tx_irq_drains
I5 the watchdog keeps the armed flags|gve_main.c|s/__atomic_store_n(armed, false, __ATOMIC_RELAXED);/(void)armed;/|scenario_tx_irq_lost
I6 GQI interrupt left armed after the recheck found work|gve_datapath.c|s/^    gve_tx_irq_mask_gqi(tx);$/    (void)0;/|scenario_tx_irq_recheck_masks
I7 DQO interrupt left armed after the recheck found work|gve_dqo.c|s/db, GVE_DQO_ITR_NO_UPDATE);/db, GVE_DQO_ITR_ENABLE);/|scenario_tx_irq_recheck_masks
I8 RX handler does not expect a missing queue|gve_main.c|/thunk, void, gve_rx/,/^}/s/if (!rx->adapter)$/if (0)/|scenario_tx_irq_unasked
I8 TX handler does not expect a missing queue|gve_main.c|s/if (!tx->adapter .. !gve_running(tx->adapter))/if (!gve_running(tx->adapter))/|scenario_tx_irq_unasked
I9 TX handler runs on a stopped adapter|gve_main.c|s/if (!tx->adapter .. !gve_running(tx->adapter))/if (!tx->adapter)/|scenario_tx_irq_unasked
I10 the turnup sets no DQO TX interval|gve_main.c|s/GVE_DQO_TX_IRQ_THROTTLE_US \/ 2/0/|scenario_tx_itr_dqo
I11 DQO arming rewrites the interval|gve_dqo.c|s/GVE_DQO_ITR_ENABLE . GVE_DQO_ITR_NO_UPDATE);/GVE_DQO_ITR_ENABLE);/|scenario_tx_itr_dqo
V1 a stopped GQI queue does not arm the TX interrupt|gve_datapath.c|s/more = gve_tx_irq_arm_gqi(tx);/(void)0;/|scenario_tx_irq_drains
V2 GQI ignores a completion that came before the arming|gve_datapath.c|/^static boolean gve_tx_irq_arm_gqi/,/^}/s/    if (be32toh(tx->adapter/    return false;\n&/|scenario_tx_irq_race
V3 the GQI TX handler does not mask|gve_main.c|/^closure_func_basic(thunk, void, gve_tx_irq)/,/^}/s/gve_tx_irq_mask_gqi(tx);/(void)0;/|scenario_tx_irq_drains
V4 the GQI TX handler does not run the drain|gve_main.c|/^closure_func_basic(thunk, void, gve_tx_irq)/,/^}/s/async_apply_bh(.*);/(void)0;/|scenario_tx_irq_drains
V6 the turnup does not run the TX drain after its mask|gve_main.c|/^static void gve_turnup_irqs/,/^}/s/async_apply((thunk)\&adapter->tx\[i\].enqueue_task);$/(void)0;/|scenario_tx_irq_turnup_mask
V7 a refused DECONFIGURE leaves the admin queue in use|gve_adminq.c|/^void gve_free_device_resources/,/^}/s/adapter->adminq_running = false;/(void)0;/|scenario_reset_refused_teardown
V9 an in-place pbuf keeps the flags of the previous packet|gve_datapath.c|s/p->flags = PBUF_FLAG_IS_CUSTOM;/(void)0;/|scenario_rx_stale_flags
V10 setup finishes on an adapter a failed reset left dead|gve_main.c|/^closure_func_basic(netif_dev_setup, boolean, gve_setup,/,/^}/s/if (gve_running(adapter)) {/if (1) {/|scenario_setup_failed_reset
V11 a stopped DQO queue does not arm the TX interrupt|gve_dqo.c|s/more = gve_tx_irq_arm_dqo(tx);/(void)0;/|scenario_tx_irq_drains
V12 DQO ignores a completion that came before the arming|gve_dqo.c|/^static boolean gve_tx_irq_arm_dqo/,/^}/s/    if (!!(itg . GVE_DQO_COMPL_GEN_BIT)/    return false;\n&/|scenario_tx_irq_race
V13 the DQO TX handler does not run the drain|gve_main.c|/^closure_func_basic(thunk, void, gve_tx_dqo_irq)/,/^}/s/async_apply_bh(.*);/(void)0;/|scenario_tx_irq_drains
N79 the probe fails when VERIFY_DRIVER_COMPATIBILITY is refused|gve_main.c|/^static boolean gve_init(gve adapter)/,/^}/{/driver compatibility verification not accepted/s/.*/        goto err1;/}|scenario_refused_probe_configure
N80 a failed gve_setup does not release the admin queue|gve_main.c|/^closure_func_basic(netif_dev_setup, boolean, gve_setup,/,/^}/s/^    gve_dma_deferred_done(adapter, gve_adminq_release(adapter));$/    (void)0;/|scenario_refused_probe_configure
N81 a failed queue setup does not destroy the TX queues it created|gve_adminq.c|s/gve_destroy_queues(adapter, ntx, nrx);/gve_destroy_queues(adapter, ntx ? ntx - 1 : 0, nrx);/|scenario_setup_refused_after_register
N82 the admin queue release gives up after 7 polls|gve_adminq.c|s/#define GVE_ADMINQ_RELEASE_POLLS    500/#define GVE_ADMINQ_RELEASE_POLLS    7/|scenario_adminq_release_slow
N83 the admin queue release polls every 1 ms instead of 20 ms|gve_adminq.c|s/#define GVE_ADMINQ_RELEASE_POLL_MS  20/#define GVE_ADMINQ_RELEASE_POLL_MS  1/|scenario_adminq_release_slow
N84 the management block is counted in num_irq_dbs, every format and queue count|gve_adminq.c|s/htobe32(GVE_IRQ_DB_MGMT(nq));/htobe32(GVE_IRQ_DB_COUNT(nq));/|scenario_format_queue_matrix
N85 num_irq_dbs is the MSI-X vector count minus one, every format and queue count|gve_adminq.c|s/htobe32(GVE_IRQ_DB_MGMT(nq));/htobe32(pci_get_msix_count(adapter->pdev) - 1);/|scenario_format_queue_matrix
N86 the deferral list keeps only the last ring of packets|gve_adminq.c|s/^    n->next = adapter->dma_deferred;$/    n->next = NULL;/|scenario_reset_pbufs_formats
N87 the management interrupt resets the device for any status bit|gve_main.c|/^closure_func_basic(thunk, void, gve_mgmt_irq)/,/^}/s/if (status \& GVE_DEVICE_STATUS_RESET) {/if (status) {/|scenario_status_unknown_bits
N88 the link task takes the link up for any status bit|gve_main.c|/^closure_func_basic(thunk, void, gve_link_task)/,/^}/s/if (status \& GVE_DEVICE_STATUS_LINK_STATUS)/if (status)/|scenario_status_unknown_bits
N89 the end of a reset asks for another reset for any status bit|gve_main.c|s/^    if (pci_bar_read_4(&adapter->reg_bar, GVE_REG_DEVICE_STATUS) \&$/    if (pci_bar_read_4(\&adapter->reg_bar, GVE_REG_DEVICE_STATUS) \&\&/|scenario_status_unknown_bits
N90 the link read of a reset takes the link up for any status bit|gve_main.c|/^closure_func_basic(thunk, void, gve_reset)/,/^}/s/if (status \& GVE_DEVICE_STATUS_LINK_STATUS)/if (status)/|scenario_status_unknown_bits
N91 DQO TX destroy unregisters its page list at once|gve_adminq.c|/^static void gve_release_tx_queue_dqo(/,/^}/s/^        gve_qpl_unregister_later(adapter, index, tx->qpl_base,$/        gve_unregister_qpl(adapter, index), gve_qpl_unregister_later(adapter, index, tx->qpl_base,/|scenario_teardown_order
N92 DQO RX destroy unregisters its page list at once|gve_adminq.c|/^static void gve_release_rx_queue_dqo(/,/^}/s/^        gve_qpl_unregister_later(adapter, adapter->num_queues + index,$/        gve_unregister_qpl(adapter, adapter->num_queues + index), gve_qpl_unregister_later(adapter, adapter->num_queues + index,/|scenario_teardown_order
N93 GQI TX destroy unregisters its page list at once|gve_adminq.c|/^static void gve_release_tx_queue(/,/^}/s/^        gve_qpl_unregister_later(adapter, index, tx->qpl_base,$/        gve_unregister_qpl(adapter, index), gve_qpl_unregister_later(adapter, index, tx->qpl_base,/|scenario_teardown_order
N94 GQI RX destroy releases the page list at once|gve_adminq.c|/^static void gve_release_rx_queue(/,/^}/s/^            gve_qpl_unregister_later(adapter, adapter->num_queues + index,$/            gve_rx_pool_unmapped(adapter, pool);\\n            if (0) gve_qpl_unregister_later(adapter, adapter->num_queues + index,/|scenario_teardown_order
N95 destroying the queues does not unregister the recorded page lists|gve_adminq.c|/^static void gve_destroy_queues(/,/^}/s/^    gve_qpl_unregister_all(adapter);$/    (void)0;/|scenario_teardown_order
N99 CONFIGURE_RSS is not retried with the key only|gve_adminq.c|s/if (!success \&\& adapter->adminq_running \&\& adapter->num_queues > 2 \&\&/if (0 \&\& adapter->adminq_running \&\& adapter->num_queues > 2 \&\&/|scenario_rss_c4_fallback
N100 CONFIGURE_RSS is retried also after a timeout|gve_adminq.c|s/if (!success \&\& adapter->adminq_running \&\& adapter->num_queues > 2 \&\&/if (!success \&\& adapter->num_queues > 2 \&\&/;;s/be32toh(cmd->status) == (u32)GVE_ADMINQ_COMMAND_ERROR_INVALID_ARGUMENT) {/1) {/|scenario_rss_c4_fallback
N101 CONFIGURE_RSS is retried for any refusal status|gve_adminq.c|s/be32toh(cmd->status) == (u32)GVE_ADMINQ_COMMAND_ERROR_INVALID_ARGUMENT) {/1) {/|scenario_rss_c4_fallback
N102 CONFIGURE_RSS is retried for a table of two queues or fewer|gve_adminq.c|s/ \&\& adapter->num_queues > 2 \&\&/ \&\&/|scenario_rss_c4_fallback
N103 the key-only RSS fallback is reported at every reset|gve_adminq.c|s/adapter->rss_fallback_logged = true;/(void)0;/|scenario_rss_c4_fallback
N104 a refused UNREGISTER_PAGE_LIST frees the pages anyway|gve_adminq.c|/^static boolean gve_unregister_qpl/,/^}/s/^    return false;$/    return true;/|scenario_unregister_refused_leak
N105 the link task runs on an adapter that is not running|gve_main.c|/^closure_func_basic(thunk, void, gve_link_task)/,/^}/s/^    if ((adapter->flags \& (1ULL << GVE_FLAG_DEVICE_RUNNING)) \&\&$/    if (1 \&\&/|scenario_failed_setup_link_task
N106 GQI-QPL rings are not sized to the registered-page budget|gve_adminq.c|s/while (gve_gqi_pair_pages(adapter) > budget) {/while (0) {/|scenario_gqi_qpl_budget
N107 GQI-QPL queue count is not capped by the registered-page budget|gve_adminq.c|s/nq = (u32)MIN((u64)nq, fits);/(void)fits;/|scenario_gqi_qpl_budget
N108 the turnup does not run the GQI RX service for an interrupt taken before the netif was up|gve_main.c|s/^            async_apply((thunk)\&adapter->rx\[i\].service);$/            (void)0;/|scenario_gqi_irq_before_netif_up
N109 the DQO watchdog kicks an empty RX queue only above a count of 2|gve_main.c|s/if (rx->empty_rx_queue > 0) {/if (rx->empty_rx_queue > 2) {/|scenario_dqo_rx_alloc_fail_stall
# Behaviour the tests read directly now that the driver keeps no counters.
W1 a DQO refill that cannot allocate loses the buffer ID|gve_dqo.c|/^            if (!pb)$/{n;s/^                break;$/                { rx->next_to_use++; break; }/}|scenario_rx_alloc_fail
W2 an unposted DQO buffer goes back to the free list|gve_dqo.c|/Spurious completion: no buffer posted/{n;n;s/goto advance;/{ rx->next_to_clean++; goto advance; }/}|scenario_rx_dqo_edge
W3 an errored DQO packet is delivered|gve_dqo.c|s/^                if (rx_err) {$/                if (0) {/|scenario_rx_drop_eop,scenario_rx_dqo_edge
W4 an errored GQI packet is delivered|gve_datapath.c|s/if (desc->flags_seq \& GVE_RXF_ERR) {/if (0) {/|scenario_gqi_rx_errors
W5 a GQI buffer holding only the pad is delivered|gve_datapath.c|s/if (length <= pad) {/if (length < pad) {/|scenario_rx_gqi_edge
W6 the held-page GQI fallback does not copy|gve_datapath.c|s/if (qpl_offset == (u64)qpl_index \* PAGESIZE) {/if (1) {/|scenario_gqi_rx_copy_fallback
W7 a long drain rings only the tail doorbell|gve_dqo.c|s/if (++pkts >= GVE_TX_DOORBELL_BATCH) {/if (++pkts >= 100000) {/|scenario_tx_doorbell_batch
W8 a long GQI drain rings only the tail doorbell|gve_datapath.c|s/if (++pkts >= GVE_TX_DOORBELL_BATCH) {/if (++pkts >= 100000) {/|scenario_tx_doorbell_batch
W9 a stale completion tag retires|gve_dqo.c|s/^            if (tx->seg_counts\[tag\])$/            if (1)/|scenario_tx_stale_tag,scenario_tx_stale_types
W10 an alternate miss retires the packet|gve_dqo.c|s/(c->completion_tag \& GVE_DQO_ALT_MISS_COMPL_BIT))) {$/0)) {/|scenario_tx_alt_miss
W11 a descriptor completion is taken for a miss|gve_dqo.c|s/if (type == GVE_DQO_COMPL_TYPE_MISS /if (type == 4) { tx->miss_times[tag] = 1; } else if (type == GVE_DQO_COMPL_TYPE_MISS /|scenario_dqo_desc_completion
W12 a failed create unregisters its page list at once|gve_adminq.c|/^  fail:$/{n;s/^    gve_release_rx_queue(adapter, rx, index);$/    gve_unregister_qpl(adapter, adapter->num_queues + index); gve_release_rx_queue(adapter, rx, index);/}|scenario_teardown_order
R1 an in-place pbuf is delivered again with its old chain|gve_datapath.c|s/^                    gve_rx_unchain(p);$/                    (void)0;/|scenario_rx_chain_reuse
R4 the GQI RX service runs on an adapter that is not running|gve_datapath.c|s/if (!gve_running(adapter) .. !gve_netif_up(net_if))/if (!gve_netif_up(net_if))/|scenario_service_needs_queues,scenario_setup_retry_service
R5 a refused queue destroy leaves the admin queue alive|gve_adminq.c|/^static void gve_destroy_queue_cmd/,/^}/s/^        adapter->adminq_running = false;$/        (void)0;/|scenario_destroy_refused
R6 GQI segment address written to the packet descriptor|gve_datapath.c|s/seg->seg_addr   = htobe64(seg_off);/pkt->seg_addr = htobe64(seg_off);/|scenario_gqi_seg_desc
R7 GQI segment descriptor of type STD|gve_datapath.c|s/seg->type_flags = GVE_TXD_SEG;/seg->type_flags = GVE_TXD_STD;/|scenario_gqi_seg_desc
R8 GQI segment length of the first pbuf|gve_datapath.c|s/seg->seg_len    = htobe16(q->len);/seg->seg_len    = htobe16(p->len);/|scenario_gqi_seg_desc
U1 a GQI drain queued by a failed setup runs|gve_datapath.c|s/gve_running(tx->adapter) \&\& gve_tx_drain_gqi(tx)/gve_tx_drain_gqi(tx)/|scenario_tx_setup_fail_drain
U2 a DQO drain queued by a failed setup runs|gve_dqo.c|s/gve_running(tx->adapter) \&\& gve_tx_drain_dqo(tx)/gve_tx_drain_dqo(tx)/|scenario_tx_setup_fail_drain
U3 DQO turnup queues no TX drain|gve_main.c|/^static void gve_turnup_irqs(/,/^}/s/async_apply((thunk)&tx->enqueue_task);/(void)0;/|scenario_tx_turnup_drain
U4 a few late packets reset a small ring|gve_main.c|s/if (missed_tx > threshold) {/if (missed_tx > 1) {/|scenario_watchdog_small_ring
L1 GQI arms only while packets wait|gve_datapath.c|s/^    if (!more)$/    if (!tx->running \&\& !more \&\& !queue_empty(tx->br))/|scenario_tx_irq_always
L2 DQO arms only while packets wait|gve_dqo.c|s/^    if (!more)$/    if (!tx->running \&\& !more \&\& !queue_empty(tx->br))/|scenario_tx_irq_always
F1 short page list takes any packet|gve_datapath.c|s/> tx->qpl_size)$/> tx->qpl_size \&\& 0)/|scenario_tx_short_qpl
F2 QPL reserve without the ring end|gve_priv.h|s/(2 \* (GVE_TX_MAX_PKT_LEN/(1 * (GVE_TX_MAX_PKT_LEN/|scenario_tx_qpl_wrap_room
F3 too long packet stops the queue|gve_datapath.c|s/return;     \/\* drop \*\/$/{ tx->running = false; return; }/|scenario_tx_too_long_waiting
F4 flat stuck threshold on a small ring|gve_main.c|s/gve_tx_dqo_max_inflight(mask) \/ 2);/~0u);/|scenario_watchdog_small_ring
F5 DQO-QPL drops what is longer than a slot|gve_dqo.c|s/if (qpl \&\& p->tot_len > GVE_TX_MAX_PKT_LEN) {/if (qpl \&\& p->tot_len > GVE_DQO_BUF_SIZE) {/|scenario_tx_qpl_split
R9 GQI descriptor count always 1|gve_datapath.c|s/pkt->desc_cnt = seg_count;/pkt->desc_cnt = 1;/|scenario_gqi_seg_desc
R10 GQI packet length is the first segment|gve_datapath.c|s/pkt->len      = htobe16(p->tot_len);/pkt->len      = htobe16(p->len);/|scenario_gqi_seg_desc
R11 GQI TX payload not copied|gve_datapath.c|s/^    runtime_memcpy(tx->qpl_base + \*offset, p->payload, p->len);/    (void)0;/|scenario_gqi_seg_desc
R12 GQI TX doorbell not big-endian|gve_datapath.c|s/htobe32(tx->head)/tx->head/|scenario_doorbell_format
R13 GQI RX doorbell not big-endian|gve_datapath.c|s/htobe32(rx->head)/rx->head/|scenario_rx_doorbell_format
R14 GQI checksum offset set|gve_datapath.c|s/pkt->l4_csum_offset = 0;/pkt->l4_csum_offset = 8;/|scenario_no_csum_offload
R15 GQI TX cleanup without budget|gve_datapath.c|s/tx->tail++, budget--) {/tx->tail++) {/|scenario_tx_cleanup_continues
R16 GQI linkoutput takes its reference after the enqueue|gve_datapath.c|/^static err_t gve_linkoutput_gqi/,/^}/s/^    p = gve_tx_hold(p);$/    (void)0;/;;/^static err_t gve_linkoutput_gqi/,/^}/s/^    if (is_empty/    pbuf_ref(p);\\n    if (is_empty/|scenario_tx_enqueue_full
R17 GQI cleanup never reports completions left|gve_datapath.c|s/return tx->tail != tail;/return false;/|scenario_tx_cleanup_continues,scenario_tx_backlog_drains
R18 GQI enqueue task does not queue itself again|gve_datapath.c|/^closure_func_basic(thunk, void, gve_tx_enqueue_gqi)/,/^}/s/if (more)$/if (0)/|scenario_tx_cleanup_continues
R19 GQI inline drain does not queue the enqueue task|gve_datapath.c|/^static err_t gve_linkoutput_gqi/,/^}/s/if (more)$/if (0)/|scenario_tx_cleanup_continues
R20 the link stays up after a failed reset|gve_main.c|/^  done:/,/^}/s/netif_set_link_down(net_if);/(void)0;/|scenario_failed_reset_link_down
R21 a device option with a required feature is used|gve_adminq.c|s/boolean usable = !opt->required_features_mask;/boolean usable = true;/|scenario_option_checks
R22 a short RSS option is used|gve_adminq.c|s/len >= GVE_DEV_OPT_LEN_RSS_CONFIG/len >= 0/|scenario_option_checks
R23 a longer RSS option is not used|gve_adminq.c|s/len >= GVE_DEV_OPT_LEN_RSS_CONFIG/len == GVE_DEV_OPT_LEN_RSS_CONFIG/|scenario_option_checks
R24 every GQI buffer of a packet is treated as padded|gve_datapath.c|s/u16 pad = first ? GVE_RX_PADDING : 0;/u16 pad = GVE_RX_PADDING;/|scenario_rx_fixed_buffer_split
R25 the DQO RX service runs on an adapter that is not running|gve_dqo.c|s/if (!gve_running(adapter) .. !gve_netif_up(net_if))/if (!gve_netif_up(net_if))/|scenario_service_needs_queues
R26 DQO cleanup never reports completions left|gve_dqo.c|s/return budget == 0;/return false;/|scenario_tx_cleanup_continues_dqo
R27 DQO enqueue task does not queue itself again|gve_dqo.c|/^closure_func_basic(thunk, void, gve_tx_enqueue_dqo)/,/^}/s/if (more)$/if (0)/|scenario_tx_cleanup_continues_dqo
R28 DQO inline drain does not queue the enqueue task|gve_dqo.c|/^err_t gve_linkoutput_dqo/,/^}/s/if (more)$/if (0)/|scenario_tx_cleanup_continues_dqo
R29 a short DQO-RDA option is used|gve_adminq.c|s/len >= GVE_DEV_OPT_LEN_DQO_RDA/len >= 0/|scenario_option_checks
R30 a short DQO-QPL option is used|gve_adminq.c|s/len >= GVE_DEV_OPT_LEN_DQO_QPL/len >= 0/|scenario_option_checks
R31 a short GQI-RDA option is used|gve_adminq.c|s/len >= GVE_DEV_OPT_LEN_GQI_RDA/len >= 0/|scenario_option_checks
"

# Second pass: scenarios that exist only in the concurrency build
# (GVE_HARNESS_SMP, real spinlocks, built here with ThreadSanitizer like
# `make tsan`).  A mutation is CAUGHT there by a failing check, or by a
# ThreadSanitizer report (a data race the plain build cannot see).
SMP_MUTATIONS="
P8 the RX pool count is not atomic|gve_adminq.c|s/if (__atomic_sub_fetch(&pool->refs, 1, __ATOMIC_ACQ_REL))/if (--pool->refs)/|scenario_conc_rx_pool
S1 DQO RX queue destroy does not hold the RX service lock|gve_adminq.c|/^static void gve_destroy_rx_queue_dqo(/,/^}/s/^    spin_lock(&rx->service_lock);$/    (void)0;/;;/^static void gve_destroy_rx_queue_dqo(/,/^}/s/^    spin_unlock(&rx->service_lock);$/    (void)0;/|scenario_conc_reset_rx
S2 GQI RX queue destroy does not hold the RX service lock|gve_adminq.c|/^static void gve_destroy_rx_queue(/,/^}/s/^    spin_lock(&rx->service_lock);$/    (void)0;/;;/^static void gve_destroy_rx_queue(/,/^}/s/^    spin_unlock(&rx->service_lock);$/    (void)0;/|scenario_conc_reset_rx_gqi
S3 the unlock of global_lock does not run a link event that met the lock|gve_main.c|s/^    if (atomic_test_and_clear_bit(&adapter->flags, GVE_FLAG_LINK_DIRTY))$/    if (0)/|scenario_link_flap_not_lost,scenario_link_event_in_reset_window,scenario_link_task_vs_reset
S4 the link task does not record an event that met the lock|gve_main.c|s/^        atomic_set_bit(&adapter->flags, GVE_FLAG_LINK_DIRTY);$/        (void)0;/|scenario_link_flap_not_lost,scenario_link_event_in_reset_window,scenario_link_task_vs_reset
S5 setup updates the link without global_lock|gve_main.c|/^closure_func_basic(netif_dev_setup, boolean, gve_setup,/,/^}/s/^    spin_lock(&adapter->global_lock);$/    (void)0;/;;/^closure_func_basic(netif_dev_setup, boolean, gve_setup,/,/^}/s/^    gve_global_unlock(adapter);$/    (void)0;/|scenario_setup_link_event
S6 NETIF_FLAG_UP is read with a plain load|gve_priv.h|s/return !!(__atomic_load_n(&n->flags, __ATOMIC_RELAXED) \& NETIF_FLAG_UP);/return !!(n->flags \& NETIF_FLAG_UP);/|scenario_conc_reset,scenario_conc_reset_rx,scenario_conc_reset_rx_gqi,scenario_conc_tx
S7 setup arms the interrupts after releasing global_lock|gve_main.c|/^closure_func_basic(netif_dev_setup, boolean, gve_setup,/,/^}/s/^        gve_turnup_irqs(adapter);$/        (void)0;/;;/^closure_func_basic(netif_dev_setup, boolean, gve_setup,/,/^}/s/^    gve_global_unlock(adapter);$/    gve_global_unlock(adapter);\n    gve_turnup_irqs(adapter);/|scenario_setup_turnup_locked
S8 the watchdog tick runs without global_lock|gve_main.c|/^closure_func_basic(timer_handler, void, gve_watchdog_task/,/^}/s/^    if (!spin_try(&adapter->global_lock))$/    if (0)/|scenario_watchdog_skips_when_locked
S9 DQO queue create initialises the queue locks again|gve_dqo.c|s/^    init_closure_func(&tx->enqueue_task, thunk, gve_tx_enqueue_dqo);$/&\n    spin_lock_init(\&tx->ring_mtx);/;;s/^    init_closure_func(&rx->service, thunk, gve_rx_dqo_service);$/&\n    spin_lock_init(\&rx->service_lock);/|scenario_queue_locks_kept
S10 GQI queue create initialises the queue locks again|gve_datapath.c|s/^    init_closure_func(&tx->enqueue_task, thunk, gve_tx_enqueue_gqi);$/&\n    spin_lock_init(\&tx->ring_mtx);/;;s/^    init_closure_func(&rx->service, thunk, gve_rx_service);$/&\n    spin_lock_init(\&rx->service_lock);/|scenario_queue_locks_kept
S11 the GQI TX paths do not take ring_mtx|gve_datapath.c|s/^    spin_lock(&tx->ring_mtx);$/    (void)0;/;;s/^    spin_unlock(&tx->ring_mtx);$/    (void)0;/;;s/if (is_empty \&\& spin_try(&tx->ring_mtx)) {/if (is_empty) {/|scenario_conc_tx_gqi
S12 the GQI RX service does not take service_lock|gve_datapath.c|s/^    spin_lock(&rx->service_lock);$/    (void)0;/;;s/^    spin_unlock(&rx->service_lock);$/    (void)0;/|scenario_conc_rx_gqi
S13 every CPU sends on queue 0|gve_datapath.c|s/current_cpu()->id % adapter->num_queues/0/|scenario_conc_multiqueue_gqi
"

T=${MUTANT_TIMEOUT:-120}

# Settings of the current pass (set by run_pass): the make target and binary,
# and the words that start a run of the binary.
TARGET=gve_harness
BIN=./gve_harness
RUNPFX=""

# run_scenario <name>: run one scenario through the dispatcher.  Sets
#   rc, out.  rc 2 with "unknown scenario" means the harness has no such name.
run_scenario() {
    out=$($RUNPFX timeout -k 5 "$T" "$BIN" "$1" 2>&1); rc=$?
}

# run_pass <title> <make target> <binary> <run prefix> <mutation list>
run_pass() {
    title=$1; TARGET=$2; BIN=$3; RUNPFX=$4; list=$5

    # Baseline: the unmutated driver must pass every named scenario (and every
    # name must exist), otherwise a "caught" result below would prove nothing.
    make clean >/dev/null 2>&1
    if ! bout=$(make "$TARGET" 2>&1); then
        echo "ERROR: baseline harness build failed ($title)" >&2
        echo "$bout" | tail -20 >&2
        exit 1
    fi
    base_bad=0
    for sc in $(echo "$list" | awk -F'|' 'NF>=4 {print $4}' | tr ',' '\n' | sort -u); do
        run_scenario "$sc"
        if [ "$rc" -eq 2 ] && echo "$out" | grep -q "unknown scenario"; then
            echo "  ERROR    baseline: harness has no scenario named $sc" >&2
            base_bad=1
        elif [ "$rc" -ne 0 ]; then
            echo "  ERROR    baseline: scenario $sc fails on the unmutated driver (rc=$rc)" >&2
            echo "$out" | grep "FAIL" | head -5 >&2
            base_bad=1
        fi
    done
    if [ "$base_bad" -ne 0 ]; then
        echo "===== FAIL: baseline scenarios are not all runnable and green ($title) =====" >&2
        exit 1
    fi

    echo "===== gve mutation testing: $title (each mutation MUST be caught) ====="
    # The loop runs in the main shell (here-document, no pipe) so the INT/TERM
    # trap above fires as soon as the foreground child ends, not after the loop.
    while IFS='|' read -r label file sed_expr scenario; do
        [ -z "$label" ] && continue
        case "$label" in "#"*) continue ;; esac     # disabled / documentation line
        target="$ROOT/$GVE/$file"
        # Apply the expressions one at a time; every one must change the file.
        rest="$sed_expr"
        bad=""
        while [ -n "$rest" ]; do
            case "$rest" in
            *';;'*) one=${rest%%;;*}; rest=${rest#*;;} ;;
            *)      one=$rest; rest="" ;;
            esac
            if ! sed "$one" "$target" > $WORK/try; then
                bad="sed failed on: $one"
                break
            fi
            if cmp -s $WORK/try "$target"; then
                bad="expression matches nothing in $file: $one"
                break
            fi
            cp $WORK/try "$target"
        done
        if [ -n "$bad" ]; then
            echo "  ERROR    $label ($bad)" >&2
            echo ERROR >> $WORK/errors
            revert
            continue
        fi
        if ! make clean >/dev/null 2>&1; then
            echo "  ERROR    $label (make clean failed)" >&2
            echo ERROR >> $WORK/errors
            revert
            continue
        fi
        # A build failure is an ERROR (never coverage).
        if ! bout=$(make "$TARGET" 2>&1); then
            revert
            printf "  ERROR    %-42s (build failed)\n" "$label"
            echo "$bout" | tail -5 >&2
            echo ERROR >> $WORK/errors
            continue
        fi
        revert
        # Ask each named scenario in turn; a scenario that fails, aborts or hangs
        # on the mutant has caught it.
        caught=""
        unknown=""
        for sc in $(echo "$scenario" | tr ',' ' '); do
            run_scenario "$sc"
            if [ "$rc" -eq 2 ] && echo "$out" | grep -q "unknown scenario"; then
                unknown="$unknown $sc"
            elif [ "$rc" -eq 124 ] || [ "$rc" -eq 137 ]; then
                caught="$sc (timed out after ${T}s: hang)"
                break
            elif [ "$rc" -ne 0 ]; then
                if echo "$out" | grep -q "checks,"; then
                    caught="$sc ($(echo "$out" | grep -c "  FAIL ") FAIL lines)"
                    if echo "$out" | grep -q "ThreadSanitizer"; then
                        caught="$sc (ThreadSanitizer report, $(echo "$out" | grep -c "  FAIL ") FAIL lines)"
                    fi
                else
                    caught="$sc (aborted, rc=$rc)"
                fi
                break
            fi
        done
        if [ -n "$unknown" ]; then
            printf "  ERROR    %-42s (unknown scenario:%s)\n" "$label" "$unknown"
            echo ERROR >> $WORK/errors
        elif [ -n "$caught" ]; then
            printf "  CAUGHT   %-42s by %s\n" "$label" "$caught"
        else
            printf "  SURVIVED %-42s  <-- VACUOUS TEST (none of: %s failed)\n" "$label" "$scenario"
            echo "VACUOUS" > $WORK/fail
        fi
    done <<MUTATIONS_EOF
$list
MUTATIONS_EOF
}

run_pass "plain harness" gve_harness ./gve_harness "" "$MUTATIONS"
if [ "${GVE_MUTATE_SMP:-1}" = 1 ]; then
    run_pass "concurrency harness (ThreadSanitizer)" gve_harness_tsan \
        ./gve_harness_tsan \
        "setarch $(uname -m) -R env TSAN_OPTIONS=suppressions=tsan.supp" \
        "$SMP_MUTATIONS"
fi

# survivors and errors are recorded in marker files
if [ -f $WORK/fail ]; then
    rm -f $WORK/fail
    echo "===== FAIL: at least one mutation survived (a test is vacuous) ====="
    exit 1
fi
if [ -f $WORK/errors ]; then
    rm -f $WORK/errors
    echo "===== FAIL: mutation validation or harness execution errored ====="
    exit 1
fi
echo "===== OK: every mutation was caught — the suite is non-vacuous ====="

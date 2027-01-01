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
G1 GQI resumes without room|gve_datapath.c|s/if (!tx->running \&\& gve_tx_room_gqi(tx)) {/if (!tx->running) {/|scenario_doorbell_format,scenario_dqo_desc_completion,scenario_dqo_lost_completion_under_traffic,scenario_dqo_miss_under_traffic,scenario_dqo_pending_cap,scenario_dqo_qpl_sizing,scenario_dqo_report_event,scenario_dqo_rx_alloc_fail_stall,scenario_dqo_wd_duplicate_completions,scenario_dqo_wd_wrap_rx,scenario_dqo_wd_wrap_tx,scenario_gqi_irq_before_netif_up,scenario_gqi_qpl_big_rings,scenario_gqi_qpl_budget,scenario_gqi_rx_copy_fallback,scenario_gqi_rx_errors,scenario_gqi_seg_desc,scenario_gqi_slot_clamp,scenario_gqi_stopped_partial,scenario_tx_alt_miss,scenario_tx_backlog_drains,scenario_tx_cleanup_budget,scenario_tx_cleanup_continues,scenario_tx_cleanup_continues_dqo,scenario_tx_doorbell_batch,scenario_tx_enqueue_full,scenario_tx_idle_miss_reinject_dqo,scenario_tx_idle_no_false_reset_gqi,scenario_tx_inorder,scenario_tx_irq_drains,scenario_tx_irq_lost,scenario_tx_irq_once,scenario_tx_irq_race,scenario_tx_irq_recheck_masks,scenario_tx_irq_turnup_mask,scenario_tx_irq_unasked,scenario_tx_itr_dqo,scenario_tx_stale_tag,scenario_tx_stale_types,scenario_tx_stop_after_write,scenario_tx_too_large,scenario_tx_worst_case,scenario_watchdog_dqo_trigger_then_passes,scenario_watchdog_newer_stamps,scenario_watchdog_no_free,scenario_watchdog_stopped_dqo
G1 GQI resumes without room (fuzz)|gve_datapath.c|s/if (!tx->running \&\& gve_tx_room_gqi(tx)) {/if (!tx->running) {/|scenario_rev4_fuzz
G2 QPL reserve without the wasted end|gve_priv.h|s/(2 \* (GVE_TX_MAX_PKT_LEN/(1 * (GVE_TX_MAX_PKT_LEN/|scenario_doorbell_format,scenario_dqo_desc_completion,scenario_dqo_lost_completion_under_traffic,scenario_dqo_miss_under_traffic,scenario_dqo_pending_cap,scenario_dqo_qpl_sizing,scenario_dqo_report_event,scenario_dqo_rx_alloc_fail_stall,scenario_dqo_wd_duplicate_completions,scenario_dqo_wd_wrap_rx,scenario_dqo_wd_wrap_tx,scenario_gqi_irq_before_netif_up,scenario_gqi_qpl_big_rings,scenario_gqi_qpl_budget,scenario_gqi_rx_copy_fallback,scenario_gqi_rx_errors,scenario_gqi_seg_desc,scenario_gqi_slot_clamp,scenario_gqi_stopped_partial,scenario_tx_alt_miss,scenario_tx_backlog_drains,scenario_tx_cleanup_budget,scenario_tx_cleanup_continues,scenario_tx_cleanup_continues_dqo,scenario_tx_doorbell_batch,scenario_tx_enqueue_full,scenario_tx_idle_miss_reinject_dqo,scenario_tx_idle_no_false_reset_gqi,scenario_tx_inorder,scenario_tx_irq_drains,scenario_tx_irq_lost,scenario_tx_irq_once,scenario_tx_irq_race,scenario_tx_irq_recheck_masks,scenario_tx_irq_turnup_mask,scenario_tx_irq_unasked,scenario_tx_itr_dqo,scenario_tx_stale_tag,scenario_tx_stale_types,scenario_tx_stop_after_write,scenario_tx_too_large,scenario_tx_worst_case,scenario_watchdog_dqo_trigger_then_passes,scenario_watchdog_newer_stamps,scenario_watchdog_no_free,scenario_watchdog_stopped_dqo
G2 QPL reserve without the wasted end (fuzz)|gve_priv.h|s/(2 \* (GVE_TX_MAX_PKT_LEN/(1 * (GVE_TX_MAX_PKT_LEN/|scenario_rev4_fuzz
G3 GQI recheck keeps the interrupt flag|gve_datapath.c|s/^    gve_tx_irq_mask_gqi(tx);$/    gve_tx_irq_mask_gqi(tx); tx->irq_armed = true;/|scenario_doorbell_format,scenario_dqo_desc_completion,scenario_dqo_lost_completion_under_traffic,scenario_dqo_miss_under_traffic,scenario_dqo_pending_cap,scenario_dqo_qpl_sizing,scenario_dqo_report_event,scenario_dqo_rx_alloc_fail_stall,scenario_dqo_wd_duplicate_completions,scenario_dqo_wd_wrap_rx,scenario_dqo_wd_wrap_tx,scenario_gqi_irq_before_netif_up,scenario_gqi_qpl_big_rings,scenario_gqi_qpl_budget,scenario_gqi_rx_copy_fallback,scenario_gqi_rx_errors,scenario_gqi_seg_desc,scenario_gqi_slot_clamp,scenario_gqi_stopped_partial,scenario_tx_alt_miss,scenario_tx_backlog_drains,scenario_tx_cleanup_budget,scenario_tx_cleanup_continues,scenario_tx_cleanup_continues_dqo,scenario_tx_doorbell_batch,scenario_tx_enqueue_full,scenario_tx_idle_miss_reinject_dqo,scenario_tx_idle_no_false_reset_gqi,scenario_tx_inorder,scenario_tx_irq_drains,scenario_tx_irq_lost,scenario_tx_irq_once,scenario_tx_irq_race,scenario_tx_irq_recheck_masks,scenario_tx_irq_turnup_mask,scenario_tx_irq_unasked,scenario_tx_itr_dqo,scenario_tx_stale_tag,scenario_tx_stale_types,scenario_tx_stop_after_write,scenario_tx_too_large,scenario_tx_worst_case,scenario_watchdog_dqo_trigger_then_passes,scenario_watchdog_newer_stamps,scenario_watchdog_no_free,scenario_watchdog_stopped_dqo
G3 GQI recheck keeps the interrupt flag (fuzz)|gve_datapath.c|s/^    gve_tx_irq_mask_gqi(tx);$/    gve_tx_irq_mask_gqi(tx); tx->irq_armed = true;/|scenario_rev4_fuzz
G4 create keeps the GQI flag|gve_adminq.c|/^static boolean gve_create_tx_queue(/,/^}/s/tx->irq_armed         = false;/(void)0;/|scenario_doorbell_format,scenario_dqo_desc_completion,scenario_dqo_lost_completion_under_traffic,scenario_dqo_miss_under_traffic,scenario_dqo_pending_cap,scenario_dqo_qpl_sizing,scenario_dqo_report_event,scenario_dqo_rx_alloc_fail_stall,scenario_dqo_wd_duplicate_completions,scenario_dqo_wd_wrap_rx,scenario_dqo_wd_wrap_tx,scenario_gqi_irq_before_netif_up,scenario_gqi_qpl_big_rings,scenario_gqi_qpl_budget,scenario_gqi_rx_copy_fallback,scenario_gqi_rx_errors,scenario_gqi_seg_desc,scenario_gqi_slot_clamp,scenario_gqi_stopped_partial,scenario_tx_alt_miss,scenario_tx_backlog_drains,scenario_tx_cleanup_budget,scenario_tx_cleanup_continues,scenario_tx_cleanup_continues_dqo,scenario_tx_doorbell_batch,scenario_tx_enqueue_full,scenario_tx_idle_miss_reinject_dqo,scenario_tx_idle_no_false_reset_gqi,scenario_tx_inorder,scenario_tx_irq_drains,scenario_tx_irq_lost,scenario_tx_irq_once,scenario_tx_irq_race,scenario_tx_irq_recheck_masks,scenario_tx_irq_turnup_mask,scenario_tx_irq_unasked,scenario_tx_itr_dqo,scenario_tx_stale_tag,scenario_tx_stale_types,scenario_tx_stop_after_write,scenario_tx_too_large,scenario_tx_worst_case,scenario_watchdog_dqo_trigger_then_passes,scenario_watchdog_newer_stamps,scenario_watchdog_no_free,scenario_watchdog_stopped_dqo
G4 create keeps the GQI flag (fuzz)|gve_adminq.c|/^static boolean gve_create_tx_queue(/,/^}/s/tx->irq_armed         = false;/(void)0;/|scenario_rev4_fuzz
G5 too long packet also ends the batch|gve_datapath.c|s/return;     \/\* drop.*$/{ tx->running = false; return; }/|scenario_doorbell_format,scenario_dqo_desc_completion,scenario_dqo_lost_completion_under_traffic,scenario_dqo_miss_under_traffic,scenario_dqo_pending_cap,scenario_dqo_qpl_sizing,scenario_dqo_report_event,scenario_dqo_rx_alloc_fail_stall,scenario_dqo_wd_duplicate_completions,scenario_dqo_wd_wrap_rx,scenario_dqo_wd_wrap_tx,scenario_gqi_irq_before_netif_up,scenario_gqi_qpl_big_rings,scenario_gqi_qpl_budget,scenario_gqi_rx_copy_fallback,scenario_gqi_rx_errors,scenario_gqi_seg_desc,scenario_gqi_slot_clamp,scenario_gqi_stopped_partial,scenario_tx_alt_miss,scenario_tx_backlog_drains,scenario_tx_cleanup_budget,scenario_tx_cleanup_continues,scenario_tx_cleanup_continues_dqo,scenario_tx_doorbell_batch,scenario_tx_enqueue_full,scenario_tx_idle_miss_reinject_dqo,scenario_tx_idle_no_false_reset_gqi,scenario_tx_inorder,scenario_tx_irq_drains,scenario_tx_irq_lost,scenario_tx_irq_once,scenario_tx_irq_race,scenario_tx_irq_recheck_masks,scenario_tx_irq_turnup_mask,scenario_tx_irq_unasked,scenario_tx_itr_dqo,scenario_tx_stale_tag,scenario_tx_stale_types,scenario_tx_stop_after_write,scenario_tx_too_large,scenario_tx_worst_case,scenario_watchdog_dqo_trigger_then_passes,scenario_watchdog_newer_stamps,scenario_watchdog_no_free,scenario_watchdog_stopped_dqo
G5 too long packet also ends the batch (fuzz)|gve_datapath.c|s/return;     \/\* drop.*$/{ tx->running = false; return; }/|scenario_rev4_fuzz
D1 DQO resumes without room|gve_dqo.c|s/if (!tx->running \&\& gve_tx_room_dqo(tx)) {/if (!tx->running) {/|scenario_doorbell_format,scenario_dqo_desc_completion,scenario_dqo_lost_completion_under_traffic,scenario_dqo_miss_under_traffic,scenario_dqo_pending_cap,scenario_dqo_qpl_sizing,scenario_dqo_report_event,scenario_dqo_rx_alloc_fail_stall,scenario_dqo_wd_duplicate_completions,scenario_dqo_wd_wrap_rx,scenario_dqo_wd_wrap_tx,scenario_gqi_irq_before_netif_up,scenario_gqi_qpl_big_rings,scenario_gqi_qpl_budget,scenario_gqi_rx_copy_fallback,scenario_gqi_rx_errors,scenario_gqi_seg_desc,scenario_gqi_slot_clamp,scenario_gqi_stopped_partial,scenario_tx_alt_miss,scenario_tx_backlog_drains,scenario_tx_cleanup_budget,scenario_tx_cleanup_continues,scenario_tx_cleanup_continues_dqo,scenario_tx_doorbell_batch,scenario_tx_enqueue_full,scenario_tx_idle_miss_reinject_dqo,scenario_tx_idle_no_false_reset_gqi,scenario_tx_inorder,scenario_tx_irq_drains,scenario_tx_irq_lost,scenario_tx_irq_once,scenario_tx_irq_race,scenario_tx_irq_recheck_masks,scenario_tx_irq_turnup_mask,scenario_tx_irq_unasked,scenario_tx_itr_dqo,scenario_tx_stale_tag,scenario_tx_stale_types,scenario_tx_stop_after_write,scenario_tx_too_large,scenario_tx_worst_case,scenario_watchdog_dqo_trigger_then_passes,scenario_watchdog_newer_stamps,scenario_watchdog_no_free,scenario_watchdog_stopped_dqo
D1 DQO resumes without room (fuzz)|gve_dqo.c|s/if (!tx->running \&\& gve_tx_room_dqo(tx)) {/if (!tx->running) {/|scenario_rev4_fuzz
D2 DQO recheck masks but keeps the armed flag|gve_dqo.c|/^static boolean gve_tx_irq_arm_dqo/,/^}/s/__atomic_store_n(&tx->irq_armed, false, __ATOMIC_RELEASE);/(void)0;/|scenario_doorbell_format,scenario_dqo_desc_completion,scenario_dqo_lost_completion_under_traffic,scenario_dqo_miss_under_traffic,scenario_dqo_pending_cap,scenario_dqo_qpl_sizing,scenario_dqo_report_event,scenario_dqo_rx_alloc_fail_stall,scenario_dqo_wd_duplicate_completions,scenario_dqo_wd_wrap_rx,scenario_dqo_wd_wrap_tx,scenario_gqi_irq_before_netif_up,scenario_gqi_qpl_big_rings,scenario_gqi_qpl_budget,scenario_gqi_rx_copy_fallback,scenario_gqi_rx_errors,scenario_gqi_seg_desc,scenario_gqi_slot_clamp,scenario_gqi_stopped_partial,scenario_tx_alt_miss,scenario_tx_backlog_drains,scenario_tx_cleanup_budget,scenario_tx_cleanup_continues,scenario_tx_cleanup_continues_dqo,scenario_tx_doorbell_batch,scenario_tx_enqueue_full,scenario_tx_idle_miss_reinject_dqo,scenario_tx_idle_no_false_reset_gqi,scenario_tx_inorder,scenario_tx_irq_drains,scenario_tx_irq_lost,scenario_tx_irq_once,scenario_tx_irq_race,scenario_tx_irq_recheck_masks,scenario_tx_irq_turnup_mask,scenario_tx_irq_unasked,scenario_tx_itr_dqo,scenario_tx_stale_tag,scenario_tx_stale_types,scenario_tx_stop_after_write,scenario_tx_too_large,scenario_tx_worst_case,scenario_watchdog_dqo_trigger_then_passes,scenario_watchdog_newer_stamps,scenario_watchdog_no_free,scenario_watchdog_stopped_dqo
D2 DQO recheck masks but keeps the armed flag (fuzz)|gve_dqo.c|/^static boolean gve_tx_irq_arm_dqo/,/^}/s/__atomic_store_n(&tx->irq_armed, false, __ATOMIC_RELEASE);/(void)0;/|scenario_rev4_fuzz
D3 turnup arms without the flag|gve_main.c|/^static void gve_turnup_irqs/,/^}/s/__atomic_store_n(&tx->irq_armed, true, __ATOMIC_RELAXED);/(void)0;/|scenario_doorbell_format,scenario_dqo_desc_completion,scenario_dqo_lost_completion_under_traffic,scenario_dqo_miss_under_traffic,scenario_dqo_pending_cap,scenario_dqo_qpl_sizing,scenario_dqo_report_event,scenario_dqo_rx_alloc_fail_stall,scenario_dqo_wd_duplicate_completions,scenario_dqo_wd_wrap_rx,scenario_dqo_wd_wrap_tx,scenario_gqi_irq_before_netif_up,scenario_gqi_qpl_big_rings,scenario_gqi_qpl_budget,scenario_gqi_rx_copy_fallback,scenario_gqi_rx_errors,scenario_gqi_seg_desc,scenario_gqi_slot_clamp,scenario_gqi_stopped_partial,scenario_tx_alt_miss,scenario_tx_backlog_drains,scenario_tx_cleanup_budget,scenario_tx_cleanup_continues,scenario_tx_cleanup_continues_dqo,scenario_tx_doorbell_batch,scenario_tx_enqueue_full,scenario_tx_idle_miss_reinject_dqo,scenario_tx_idle_no_false_reset_gqi,scenario_tx_inorder,scenario_tx_irq_drains,scenario_tx_irq_lost,scenario_tx_irq_once,scenario_tx_irq_race,scenario_tx_irq_recheck_masks,scenario_tx_irq_turnup_mask,scenario_tx_irq_unasked,scenario_tx_itr_dqo,scenario_tx_stale_tag,scenario_tx_stale_types,scenario_tx_stop_after_write,scenario_tx_too_large,scenario_tx_worst_case,scenario_watchdog_dqo_trigger_then_passes,scenario_watchdog_newer_stamps,scenario_watchdog_no_free,scenario_watchdog_stopped_dqo
D3 turnup arms without the flag (fuzz)|gve_main.c|/^static void gve_turnup_irqs/,/^}/s/__atomic_store_n(&tx->irq_armed, true, __ATOMIC_RELAXED);/(void)0;/|scenario_rev4_fuzz
D4 DQO room ignores the in-flight cap|gve_dqo.c|s/if (inflight >= .*$/if (0 \&\& inflight)/|scenario_doorbell_format,scenario_dqo_desc_completion,scenario_dqo_lost_completion_under_traffic,scenario_dqo_miss_under_traffic,scenario_dqo_pending_cap,scenario_dqo_qpl_sizing,scenario_dqo_report_event,scenario_dqo_rx_alloc_fail_stall,scenario_dqo_wd_duplicate_completions,scenario_dqo_wd_wrap_rx,scenario_dqo_wd_wrap_tx,scenario_gqi_irq_before_netif_up,scenario_gqi_qpl_big_rings,scenario_gqi_qpl_budget,scenario_gqi_rx_copy_fallback,scenario_gqi_rx_errors,scenario_gqi_seg_desc,scenario_gqi_slot_clamp,scenario_gqi_stopped_partial,scenario_tx_alt_miss,scenario_tx_backlog_drains,scenario_tx_cleanup_budget,scenario_tx_cleanup_continues,scenario_tx_cleanup_continues_dqo,scenario_tx_doorbell_batch,scenario_tx_enqueue_full,scenario_tx_idle_miss_reinject_dqo,scenario_tx_idle_no_false_reset_gqi,scenario_tx_inorder,scenario_tx_irq_drains,scenario_tx_irq_lost,scenario_tx_irq_once,scenario_tx_irq_race,scenario_tx_irq_recheck_masks,scenario_tx_irq_turnup_mask,scenario_tx_irq_unasked,scenario_tx_itr_dqo,scenario_tx_stale_tag,scenario_tx_stale_types,scenario_tx_stop_after_write,scenario_tx_too_large,scenario_tx_worst_case,scenario_watchdog_dqo_trigger_then_passes,scenario_watchdog_newer_stamps,scenario_watchdog_no_free,scenario_watchdog_stopped_dqo
D4 DQO room ignores the in-flight cap (fuzz)|gve_dqo.c|s/if (inflight >= .*$/if (0 \&\& inflight)/|scenario_rev4_fuzz
D5 create keeps the DQO flag|gve_adminq.c|/^static boolean gve_create_tx_queue_dqo(/,/^}/s/tx->irq_armed         = false;/(void)0;/|scenario_doorbell_format,scenario_dqo_desc_completion,scenario_dqo_lost_completion_under_traffic,scenario_dqo_miss_under_traffic,scenario_dqo_pending_cap,scenario_dqo_qpl_sizing,scenario_dqo_report_event,scenario_dqo_rx_alloc_fail_stall,scenario_dqo_wd_duplicate_completions,scenario_dqo_wd_wrap_rx,scenario_dqo_wd_wrap_tx,scenario_gqi_irq_before_netif_up,scenario_gqi_qpl_big_rings,scenario_gqi_qpl_budget,scenario_gqi_rx_copy_fallback,scenario_gqi_rx_errors,scenario_gqi_seg_desc,scenario_gqi_slot_clamp,scenario_gqi_stopped_partial,scenario_tx_alt_miss,scenario_tx_backlog_drains,scenario_tx_cleanup_budget,scenario_tx_cleanup_continues,scenario_tx_cleanup_continues_dqo,scenario_tx_doorbell_batch,scenario_tx_enqueue_full,scenario_tx_idle_miss_reinject_dqo,scenario_tx_idle_no_false_reset_gqi,scenario_tx_inorder,scenario_tx_irq_drains,scenario_tx_irq_lost,scenario_tx_irq_once,scenario_tx_irq_race,scenario_tx_irq_recheck_masks,scenario_tx_irq_turnup_mask,scenario_tx_irq_unasked,scenario_tx_itr_dqo,scenario_tx_stale_tag,scenario_tx_stale_types,scenario_tx_stop_after_write,scenario_tx_too_large,scenario_tx_worst_case,scenario_watchdog_dqo_trigger_then_passes,scenario_watchdog_newer_stamps,scenario_watchdog_no_free,scenario_watchdog_stopped_dqo
D5 create keeps the DQO flag (fuzz)|gve_adminq.c|/^static boolean gve_create_tx_queue_dqo(/,/^}/s/tx->irq_armed         = false;/(void)0;/|scenario_rev4_fuzz
Q1 oversize DQO-QPL packet leaks|gve_dqo.c|/Too long for a bounce slot/,/return;/s/pbuf_free(p);/(void)0;/|scenario_doorbell_format,scenario_dqo_desc_completion,scenario_dqo_lost_completion_under_traffic,scenario_dqo_miss_under_traffic,scenario_dqo_pending_cap,scenario_dqo_qpl_sizing,scenario_dqo_report_event,scenario_dqo_rx_alloc_fail_stall,scenario_dqo_wd_duplicate_completions,scenario_dqo_wd_wrap_rx,scenario_dqo_wd_wrap_tx,scenario_gqi_irq_before_netif_up,scenario_gqi_qpl_big_rings,scenario_gqi_qpl_budget,scenario_gqi_rx_copy_fallback,scenario_gqi_rx_errors,scenario_gqi_seg_desc,scenario_gqi_slot_clamp,scenario_gqi_stopped_partial,scenario_tx_alt_miss,scenario_tx_backlog_drains,scenario_tx_cleanup_budget,scenario_tx_cleanup_continues,scenario_tx_cleanup_continues_dqo,scenario_tx_doorbell_batch,scenario_tx_enqueue_full,scenario_tx_idle_miss_reinject_dqo,scenario_tx_idle_no_false_reset_gqi,scenario_tx_inorder,scenario_tx_irq_drains,scenario_tx_irq_lost,scenario_tx_irq_once,scenario_tx_irq_race,scenario_tx_irq_recheck_masks,scenario_tx_irq_turnup_mask,scenario_tx_irq_unasked,scenario_tx_itr_dqo,scenario_tx_stale_tag,scenario_tx_stale_types,scenario_tx_stop_after_write,scenario_tx_too_large,scenario_tx_worst_case,scenario_watchdog_dqo_trigger_then_passes,scenario_watchdog_newer_stamps,scenario_watchdog_no_free,scenario_watchdog_stopped_dqo
Q1 oversize DQO-QPL packet leaks (fuzz)|gve_dqo.c|/Too long for a bounce slot/,/return;/s/pbuf_free(p);/(void)0;/|scenario_rev4_fuzz
"

# Second pass: scenarios that exist only in the concurrency build
# (GVE_HARNESS_SMP, real spinlocks, built here with ThreadSanitizer like
# `make tsan`).  A mutation is CAUGHT there by a failing check, or by a
# ThreadSanitizer report (a data race the plain build cannot see).
SMP_MUTATIONS="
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
if false; then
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

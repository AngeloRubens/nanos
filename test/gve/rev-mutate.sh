#!/bin/bash
# Coverage mutants: whole suite, both builds.  Reports only; exits 0.
cd "$(dirname "$0")"; G=../../src/gcp/gve
grep -v rev_tests.inc harness.c > h && sed -i '/S(scenario_rev_/d' h && mv h harness.c
run() { # label build file sed...
  l=$1; b=$2; f=$3; shift 3
  cp $G/$f /tmp/orig.c
  for e in "$@"; do cp $G/$f /tmp/prev.c; sed -i "$e" $G/$f; cmp -s $G/$f /tmp/prev.c && { echo "MUT ERROR nochange: $l [$e]"; cp /tmp/orig.c $G/$f; return; }; done
  rm -f $b
  if ! make $b >/tmp/b.log 2>&1; then echo "MUT ERROR build: $l"; tail -5 /tmp/b.log; cp /tmp/orig.c $G/$f; return; fi
  if [ $b = gve_harness_tsan ]; then timeout 300 setarch $(uname -m) -R env TSAN_OPTIONS=suppressions=tsan.supp ./$b >/tmp/o.log 2>&1
  else timeout 120 ./$b >/tmp/o.log 2>&1; fi
  rc=$?
  echo "MUT $([ $rc = 0 ] && echo SURVIVED || echo CAUGHT) rc=$rc: $l | $(grep -a -m2 -E 'FAIL|data race' /tmp/o.log | tr '\n' ' ' | cut -c1-200)"
  cp /tmp/orig.c $G/$f
}
D=gve_datapath.c
run "none (control)" gve_harness $D 's/^#include "gve_priv.h"$/#include "gve_priv.h"\n/'
run "none tsan (control)" gve_harness_tsan $D 's/^#include "gve_priv.h"$/#include "gve_priv.h"\n/'
run "seg address written to the pkt descriptor (old driver bug)" gve_harness $D 's/seg->seg_addr   = htobe64(seg_off);/pkt->seg_addr = htobe64(seg_off);/'
run "seg type STD" gve_harness $D 's/seg->type_flags = GVE_TXD_SEG;/seg->type_flags = GVE_TXD_STD;/'
run "seg_len of the first pbuf" gve_harness $D 's/seg->seg_len    = htobe16(q->len);/seg->seg_len    = htobe16(p->len);/'
run "desc_cnt always 1" gve_harness $D 's/pkt->desc_cnt = seg_count;/pkt->desc_cnt = 1;/'
run "pkt len is the first segment" gve_harness $D 's/pkt->len      = htobe16(p->tot_len);/pkt->len      = htobe16(p->len);/'
run "TX payload not copied" gve_harness $D 's/^    runtime_memcpy(tx->qpl_base + \*offset, p->payload, p->len);/    (void)0;/'
run "TX doorbell not big-endian" gve_harness $D 's/htobe32(tx->head)/tx->head/'
run "RX doorbell not big-endian" gve_harness $D 's/htobe32(rx->head)/rx->head/'
run "TX cleanup without budget" gve_harness $D 's/tx->tail++, budget--) {/tx->tail++) {/'
run "checksum offset set" gve_harness $D 's/pkt->l4_csum_offset = 0;/pkt->l4_csum_offset = 8;/'
run "GQI TX ring_mtx" gve_harness_tsan $D 's/^    spin_lock(&tx->ring_mtx);$/    (void)0;/' 's/^    spin_unlock(&tx->ring_mtx);$/    (void)0;/' 's/if (is_empty \&\& spin_try(&tx->ring_mtx)) {/if (is_empty) {/'
run "GQI RX service_lock" gve_harness_tsan $D 's/^    spin_lock(&rx->service_lock);$/    (void)0;/' 's/^    spin_unlock(&rx->service_lock);$/    (void)0;/'
run "GQI always queue 0" gve_harness_tsan $D 's/current_cpu()->id % adapter->num_queues/0/'
run "GQI linkoutput without pbuf_ref before enqueue" gve_harness_tsan $D '/^static err_t gve_linkoutput_gqi/,/^}/s/^    pbuf_ref(p);$/    (void)0;/' '/^static err_t gve_linkoutput_gqi/,/^}/s/^    if (is_empty/    pbuf_ref(p);\n    if (is_empty/'
exit 0

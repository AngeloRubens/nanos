#!/bin/bash
# Mutants of the pool code that the review tests must see.
cd "$(dirname "$0")"
D=../../src/gcp/gve
m() {   # name file sed test binary
    cp $D/$2 /tmp/orig
    sed -i "$3" $D/$2
    if cmp -s /tmp/orig $D/$2; then
        echo "MUTANT $1: not applied"
        return
    fi
    if make -B -s -f Makefile.rev6 $5 > /tmp/b 2>&1; then
        ASAN_OPTIONS=detect_leaks=0 timeout 300 ./$5 $4 > /tmp/o 2>&1
        r=$?
        echo "MUTANT $1: rc=$r $(grep -aE 'FAIL|ERROR|guard heap' /tmp/o | head -2 | tr '\n' '|')"
    else
        echo "MUTANT $1: build failed"
        tail -3 /tmp/b
    fi
    cp /tmp/orig $D/$2
}
m none gve_adminq.c '$a /* unchanged */' rev6_fuzz r6_san
m pages-before-unregister gve_adminq.c '/^static void gve_release_rx_queue(/,/^}/s/^        rx->pbufs = NULL;/        rx->pbufs = NULL; gve_rx_pool_put(pool); pool->refs++;/' rev6_fuzz r6_san
m timeout-not-deferred gve_adminq.c '/^static void gve_rx_pool_unmapped(/,/^}/s/if (gve_dma_deferring(adapter))/if (0)/' rev6_fuzz r6_san
m stuck-not-kept gve_adminq.c '/^void gve_dma_deferred_done(/,/^}/s/pool->keep_pages = true;/(void)0;/' rev6_fuzz r6_san
m refused-not-kept gve_adminq.c '/^static void gve_qpl_unregister_all(/,/^}/s/pool->keep_pages = true;/(void)0;/' rev6_fuzz r6_san
m pool-size gve_adminq.c 's/return sizeof(struct gve_rx_pool) + count \* sizeof(struct gve_rx_buf);/return sizeof(struct gve_rx_pool) + (count - 1) * sizeof(struct gve_rx_buf);/' rev6_fuzz r6_san
m create-fail-leaks-pool gve_adminq.c '/^static boolean gve_create_rx_queue(/,/^}/s/^        deallocate(adapter->general, pool, gve_rx_pool_size(num_pages));/        (void)0;/' rev6_oom r6_san
m flags-zero gve_datapath.c 's/p->flags = PBUF_FLAG_IS_CUSTOM;/p->flags = 0;/' rev6_fuzz r6_san
m count-not-atomic gve_adminq.c 's/__atomic_sub_fetch(&pool->refs, 1, __ATOMIC_ACQ_REL)/--pool->refs/' rev6_conc r6_smpsan

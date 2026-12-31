#!/bin/bash
# Prototype fixes, only to show that the review tests can pass.
cd "$(dirname "$0")"; G=../../src/gcp/gve; set -e
sed -i 's/^                    p->payload = payload;$/                    if (p->next) { pbuf_free(p->next); p->next = NULL; }\n                    p->payload = payload;/' $G/gve_datapath.c
sed -i '/^closure_func_basic(thunk, void, gve_rx_service)/,/^}/s/^    spin_lock(&rx->service_lock);$/    spin_lock(\&rx->service_lock);\n    if (!rx->desc) goto out;/' $G/gve_datapath.c
sed -i '/^static void gve_destroy_queue_cmd/,/^}/s/^    gve_adminq_execute_cmd(adapter, cmd);$/    if (!gve_adminq_execute_cmd(adapter, cmd)) adapter->adminq_running = false;/' $G/gve_adminq.c
git diff --stat -- $G; git diff -- $G

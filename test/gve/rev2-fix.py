#!/usr/bin/env python3
"""Prototype fixes: they only show that the tests can pass."""
import re
D = 'src/gcp/gve/'
def sub(f, old, new):
    s = open(D + f).read()
    assert s.count(old) == 1, (f, old, s.count(old))
    open(D + f, 'w').write(s.replace(old, new))
# a
sub('gve_adminq.c', '''    cmd->opcode = htobe32(GVE_ADMINQ_DECONFIGURE_DEVICE_RESOURCES);
    gve_adminq_execute_cmd(adapter, cmd);
''', '''    cmd->opcode = htobe32(GVE_ADMINQ_DECONFIGURE_DEVICE_RESOURCES);
    if (!gve_adminq_execute_cmd(adapter, cmd))
        adapter->adminq_running = false;
''')
# b: look at the chains again after the wait
s = open(D + 'gve_adminq.c').read()
i = s.index('    /* A freed chain can release another buffer of the pool: repeat. */')
j = s.index('    /* Bounded wait for delivered pbufs')
k = s.index('    if (held) {')
unchain, wait = s[i:j], s[j:k]
s = s[:i] + unchain + wait + '''    do {
        unchained = false;
        for (u32 i = 0; i < rx->qpl_count; i++)
            if (rx->pbufs[i].ref == 1 && gve_rx_unchain(&rx->pbufs[i]))
                unchained = true;
    } while (unchained);
    held = false;
    for (u32 i = 0; i < rx->qpl_count; i++)
        if (rx->pbufs[i].ref > 1)
            held = true;
''' + s[k:]
open(D + 'gve_adminq.c', 'w').write(s)
# c
sub('gve_datapath.c', '                    gve_rx_unchain(p);\n',
    '                    gve_rx_unchain(p);\n                    p->flags = 0;\n')
# d
s = open(D + 'gve_main.c').read()
i = s.index('     * what a reset frees). */')
j = s.index('    gve_global_unlock(adapter);', i)
b = s[i:j]
b = b.replace('    if (status & GVE_DEVICE_STATUS_LINK_STATUS)', '    if (!gve_running(adapter))\n        ;\n    else if (status & GVE_DEVICE_STATUS_LINK_STATUS)')
b = b.replace('    gve_turnup_irqs(adapter);', '    if (gve_running(adapter))\n        gve_turnup_irqs(adapter);')
s = s[:i] + b + s[j:]
open(D + 'gve_main.c', 'w').write(s)
# e
sub('gve_datapath.c', '''    if (exhausted)
        async_apply_bh((thunk)&rx->service);
  out:
''', '''    if (exhausted)
        async_apply_bh((thunk)&rx->service);
    for (u32 i = 0; i < adapter->num_queues; i++) {
        gve_tx_queue tx = &adapter->tx[i];
        if (!tx->running && be32toh(
                adapter->event_counters[tx->event_counter_idx]) != tx->tail)
            async_apply((thunk)&tx->enqueue_task);
    }
  out:
''')

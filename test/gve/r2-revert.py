#!/usr/bin/env python3
"""Check branch only: take one fix out of the driver, keep the tests."""
import os, re, subprocess, sys
D = 'src/gcp/gve/'
v = sys.argv[1]
dqo = os.path.exists(D + 'gve_dqo.c')

def sub(f, old, new, count=1):
    s = open(D + f).read()
    assert s.count(old) == count, (f, old, s.count(old))
    open(D + f, 'w').write(s.replace(old, new))

if v == 'noarm':
    sub('gve_datapath.c', 'more = gve_tx_irq_arm_gqi(tx);', ';')
    if dqo:
        sub('gve_dqo.c', 'more = gve_tx_irq_arm_dqo(tx);', ';')
elif v == 'norecheck':
    sub('gve_datapath.c', '           tx->tail;\n}', '           tx->tail && 0;\n}')
    if dqo:
        sub('gve_dqo.c', '== tx->expected_gen;\n}', '== tx->expected_gen && 0;\n}')
elif v == 'nomask':
    sub('gve_main.c', '''                    GVE_IRQ_MASK);
    async_apply_bh((thunk)&tx->enqueue_task);''', '''                    GVE_IRQ_ACK | GVE_IRQ_EVENT);
    async_apply_bh((thunk)&tx->enqueue_task);''')
elif v == 'armalways':
    sub('gve_datapath.c', 'if (!tx->running && !more)', 'if (!more)')
    if dqo:
        sub('gve_dqo.c', 'if (!tx->running && !more)', 'if (!more)')
elif v == 'noturnupdrain':
    sub('gve_main.c', '            /* The mask above may have undone an arming. */\n', '') \
        if False else None
    s = open(D + 'gve_main.c').read()
    s, n = re.subn(r'( +/\* The mask above may have undone an arming\. \*/\n) +async_apply\(\(thunk\)&adapter->tx\[i\]\.enqueue_task\);\n', r'', s)
    assert n == 1
    open(D + 'gve_main.c', 'w').write(s)
elif v == 'nomsix':
    s = open(D + 'gve_main.c').read()
    s = s.replace('for (; i < 2 * nq; i++) {       /* TX slots, then RX */\n        u32 q = i % nq;',
                  'for (; i < 2 * nq; i++) {\n        if (i < nq)\n            continue;       /* no TX handlers */\n        u32 q = i % nq;')
    assert 'no TX handlers' in s
    s = s.replace('for (u32 j = 0; j < i; j++)\n        pci_teardown_msix(adapter->pdev, j);',
                  'for (u32 j = nq; j < i; j++)\n        pci_teardown_msix(adapter->pdev, j);')
    s = s.replace('for (u32 i = 0; i < 2 * nq; i++)\n        pci_teardown_msix(adapter->pdev, i);',
                  'for (u32 i = nq; i < 2 * nq; i++)\n        pci_teardown_msix(adapter->pdev, i);')
    open(D + 'gve_main.c', 'w').write(s)
elif v == 'nodeconfigure':
    sub('gve_adminq.c', '''                be32toh(cmd->status));
        adapter->adminq_running = false;
    }
    gve_dma_free(adapter, adapter->irq_db_indices,''', '''                be32toh(cmd->status));
    }
    gve_dma_free(adapter, adapter->irq_db_indices,''')
elif v == 'nolaterelease':
    sub('gve_adminq.c', '''    /* A head dropped during the wait left its chain behind. */
    gve_rx_unchain_pool(rx);
''', '')
elif v == 'noflags':
    sub('gve_datapath.c', 'p->flags = 0;', ';')
elif v == 'norunning':
    sub('gve_main.c', '    if (gve_running(adapter)) {\n        if (status',
        '    if (1) {\n        if (status')
elif v in ('m2', 'm2-oldtest'):
    # the RX services run without queues again (round 1 finding M2)
    sub('gve_datapath.c', 'if (!gve_running(adapter) || !gve_netif_up(net_if))',
        'if (!gve_netif_up(net_if))')
    if v == 'm2-oldtest':
        p = 'test/gve/harness.c'
        s = open(p).read()
        old = 'spin_lock_init(&a->rx[0].service_lock);'
        assert old in s
        i = s.index('        if (g_retry_fault)      /* the trap left the lock taken */\n')
        j = s.index(old, i) + len(old) + 1
        open(p, 'w').write(s[:i] + s[j:])
else:
    assert v == 'none', v
subprocess.run(['git', '--no-pager', 'diff', '--stat'])

#!/usr/bin/env python3
"""Review round 3: variants of the driver (check branch only).
prototype-fix: keep the head packet in the software ring until it is posted,
  and ignore TX interrupts while the adapter is not running.
no-recheck: control, the arming does not look at the completions again."""
import os, re, sys
v = sys.argv[1]
def sub(f, pat, rep, n=1):
    s = open(f).read()
    s, c = re.subn(pat, rep, s, flags=re.S)
    assert c == n, (f, pat, c)
    open(f, 'w').write(s)
D = 'src/gcp/gve/gve_dqo.c'
G = 'src/gcp/gve/gve_datapath.c'
M = 'src/gcp/gve/gve_main.c'
files = [G] + ([D] if os.path.exists(D) else [])
for f in files:
    if v == 'prototype-fix':
        sub(f, r'while \(tx->running && \(p = dequeue\(tx->br\)\) != INVALID_ADDRESS\) \{',
            'while (tx->running && !queue_empty(tx->br)) {\n        read_barrier();\n        p = queue_peek(tx->br);')
        sub(f, r'            /\* Re-queue\..*?pbuf_free\(p\);\n(            tx->running = false;)', r'\1')
        if f == G:
            sub(f, r'(            break;\n        \}\n)(        pbuf_free\(p\);\n)', r'\1        dequeue(tx->br);\n\2')
        else:
            sub(f, r'(            break;\n        \}\n)(\n        if \(\+\+pkts)', r'\1        dequeue(tx->br);\n\2')
        sub(f, r'if \(adapter->flags & \(1ULL << GVE_FLAG_ONGOING_RESET\)\)\n        return false;',
            'if ((adapter->flags & (1ULL << GVE_FLAG_ONGOING_RESET)) ||\n        !gve_running(adapter))\n        return false;')
    elif v == 'no-recheck':
        if f == G:
            sub(f, r'(event_counter_idx\]\) !=\n           tx->tail);', r'\1 && 0;')
        else:
            sub(f, r'(GVE_DQO_COMPL_GEN_BIT\) == tx->expected_gen);', r'\1 && 0;')
if v == 'prototype-fix':
    s = open(M).read()
    s, c = re.subn(r'(gve_tx(?:_dqo)?_queue, irq_handler\);\n)', r'\1    if (!tx->adapter)\n        return;\n', s)
    assert c == len(files), c
    open(M, 'w').write(s)

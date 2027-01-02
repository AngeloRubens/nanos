# check only: record who holds a node lock and report a processor that waits too long for one
p = 'src/kernel/pagecache.c'
s = open(p).read()
a = '''static inline void pagecache_lock_node(pagecache_node pn)
{
    spin_lock(&pn->pages_lock);
}
'''
assert a in s
s = s.replace(a, '''static struct { u64 pn; void *ra; u64 cpu; context ctx; } dbg_owner[64];

static __attribute__((noinline)) void pagecache_lock_node(pagecache_node pn)
{
    u64 n = 0;
    while (!spin_try(&pn->pages_lock)) {
        if (++n == (1ull << 26)) {
            rprintf("STUCK node %p waiter ra %p ctx %p\\n", pn, __builtin_return_address(0),
                    get_current_context(current_cpu()));
            for (int i = 0; i < 64; i++)
                if (dbg_owner[i].pn == u64_from_pointer(pn))
                    rprintf("STUCK holder ra %p cpu %ld ctx %p type %d\\n", dbg_owner[i].ra,
                            dbg_owner[i].cpu, dbg_owner[i].ctx, dbg_owner[i].ctx->type);
        }
        kern_pause();
    }
    for (int i = 0; i < 64; i++)
        if (compare_and_swap_64(&dbg_owner[i].pn, 0, u64_from_pointer(pn))) {
            dbg_owner[i].ra = __builtin_return_address(0);
            dbg_owner[i].cpu = current_cpu()->id;
            dbg_owner[i].ctx = get_current_context(current_cpu());
            break;
        }
}
''')
a = '''static inline void pagecache_unlock_node(pagecache_node pn)
{
'''
assert a in s
s = s.replace(a, a + '''    for (int i = 0; i < 64; i++)
        if (dbg_owner[i].pn == u64_from_pointer(pn)) {
            dbg_owner[i].pn = 0;
            break;
        }
''')
open(p, 'w').write(s)
p = 'src/kernel/init.c'
s = open(p).read()
assert '#ifndef NO_KASLR' in s
open(p, 'w').write(s.replace('#ifndef NO_KASLR', '#define NO_KASLR\n#ifndef NO_KASLR'))

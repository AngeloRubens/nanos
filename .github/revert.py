import sys
p = 'src/unix/mmap.c'
s = open(p).read()
v = sys.argv[1]
def rep(a, b):
    global s
    assert a in s, a
    s = s.replace(a, b)
if v == 'msync':
    rep("""    if (padlen == 0)
        return 0;
    if (u64_from_pointer(addr) + padlen < u64_from_pointer(addr))""", """    if (padlen < length || u64_from_pointer(addr) + padlen < u64_from_pointer(addr))""")
elif v == 'mremap-old':
    rep("""    if (old.end < old.start)
        return -EINVAL;

""", "")
elif v == 'munmap':
    rep("""    u64 len = pad(length, PAGESIZE);
    if ((where & MASK(PAGELOG)) || len == 0 || where > USER_LIMIT || len > USER_LIMIT - where)""", """    if ((where & MASK(PAGELOG)) || length == 0)""")
    rep("process_remove_range_locked(p, irangel(where, len), true);",
        "process_remove_range_locked(p, irangel(where, pad(length, PAGESIZE)), true);")
elif v == 'mremap-grow':
    rep("if (!validate_mmap_range(p, new) || rangemap_range_intersects(p->vmaps, delta))",
        "if (rangemap_range_intersects(p->vmaps, delta))")
else:
    raise SystemExit('unknown variant')
open(p, 'w').write(s)

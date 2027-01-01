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
        return -EINVAL;""", """    if (old.end < old.start)
        return -EFAULT;""")
elif v == 'mremap-grow':
    rep("if (!validate_mmap_range(p, new) || rangemap_range_intersects(p->vmaps, delta))",
        "if (rangemap_range_intersects(p->vmaps, delta))")
else:
    raise SystemExit('unknown variant')
open(p, 'w').write(s)

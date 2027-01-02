/* What the real pbuf.c needs, in place of the harness's own pbuf model. */
extern void *malloc(unsigned long);
extern void free(void *);
static int g_lwip_asserts;
void rev6_assert(const char *m)
{
    __atomic_add_fetch(&g_lwip_asserts, 1, __ATOMIC_SEQ_CST);
    rprintf("LWIP_ASSERT: ");
    for (; *m; m++)
        rprintf("%c", *m);
    rprintf("\n");
}
static void *lw_alloc(unsigned long s)
{
    HEAP_LOCK();
    pbuf_alloc_calls++;
    if (pbuf_alloc_fail_after == 0) {
        HEAP_UNLOCK();
        return 0;
    }
    if (pbuf_alloc_fail_after > 0)
        pbuf_alloc_fail_after--;
    pbufs_live++;
    HEAP_UNLOCK();
    u8 *p = malloc(s);
    for (unsigned long i = 0; i < s; i++)
        p[i] = 0;
    return p;
}
static void lw_free(void *p)
{
    HEAP_LOCK();
    pbufs_live--;
    HEAP_UNLOCK();
    free(p);
}
void *mem_malloc(unsigned long s) { return lw_alloc(s); }
void mem_free(void *p) { lw_free(p); }
void *mem_trim(void *p, unsigned long s) { return p; }
void *memp_malloc(int t) { return lw_alloc(2048); }
void memp_free(int t, void *p) { lw_free(p); }
void lwip_memcpy(void *a, const void *b, unsigned long len)
{
    for (unsigned long i = 0; i < len; i++)
        ((volatile u8 *)a)[i] = ((const u8 *)b)[i];
}
u8 __real_pbuf_free(struct pbuf *p);
u8 __wrap_pbuf_free(struct pbuf *p)
{
    ev_log(EV_PBUF_FREE, u64_from_pointer(p));
    if (p && !__atomic_load_n(&p->ref, __ATOMIC_RELAXED)) {
        CHECK(false, "pbuf_free of a pbuf without references");
        return 0;
    }
    return __real_pbuf_free(p);
}
extern const unsigned long real_layout[];
#define RO(f) __builtin_offsetof(struct pbuf, f)
static void rev6_layout_check(void)
{
    const unsigned long mine[] = {
        sizeof(struct pbuf), RO(next), RO(payload), RO(tot_len), RO(len),
        RO(type_internal), RO(flags), RO(ref), RO(if_idx), RO(napi_id),
        sizeof(struct pbuf_custom),
        __builtin_offsetof(struct pbuf_custom, custom_free_function),
        PBUF_RAW, PBUF_RAM, PBUF_REF, PBUF_FLAG_IS_CUSTOM,
        sizeof(((struct pbuf *)0)->ref),
    };
    for (unsigned i = 0; i < sizeof(mine) / sizeof(mine[0]); i++)
        CHECK(mine[i] == real_layout[i], "pbuf layout item %d: shim %ld, lwIP "
              "%ld", i, mine[i], real_layout[i]);
}

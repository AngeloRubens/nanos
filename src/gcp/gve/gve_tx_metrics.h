/* Experimental TX counters. Keep the unmetered build free of counter traffic. */
struct gve_tx_metrics {
#ifdef GVE_TX_METRICS
    u64 attempts, busy, direct, failures;
    u64 samples, sum, peak;
    u64 stops, wakes;
    timestamp since, stopped;
#endif
};

#ifdef GVE_TX_METRICS
#define GVE_COUNT(field) __atomic_fetch_add(&(field), 1, __ATOMIC_RELAXED)

static inline boolean gve_meter_try(struct gve_tx_metrics *m, spinlock lock)
{
    GVE_COUNT(m->attempts);
    if (spin_try(lock))
        return true;
    GVE_COUNT(m->busy);
    return false;
}

static inline void gve_meter_depth(struct gve_tx_metrics *m, queue q)
{
    /* Published producer and consumer positions in a single snapshot. */
    union combined cc = {.w = __atomic_load_n(&q->cc.w, __ATOMIC_RELAXED)};
    u32 depth = cc.tail - cc.head;
    GVE_COUNT(m->samples);
    __atomic_fetch_add(&m->sum, depth, __ATOMIC_RELAXED);
    u64 peak = __atomic_load_n(&m->peak, __ATOMIC_RELAXED);
    while (depth > peak && !__atomic_compare_exchange_n(&m->peak, &peak, depth, false,
                                                         __ATOMIC_RELAXED, __ATOMIC_RELAXED))
        ;
}

static inline void gve_meter_direct(struct gve_tx_metrics *m)
{
    GVE_COUNT(m->direct);
    GVE_COUNT(m->samples);  /* direct sends observe zero queued packets */
}

static inline void gve_meter_fail(struct gve_tx_metrics *m)
{
    GVE_COUNT(m->failures);
}
#undef GVE_COUNT

/* The drain holds ring_mtx across both transitions. */
static inline void gve_meter_stop(struct gve_tx_metrics *m)
{
    m->stops++;
    m->since = now(CLOCK_ID_MONOTONIC);
}

static inline void gve_meter_wake(struct gve_tx_metrics *m)
{
    m->wakes++;
    if (m->since)
        m->stopped += now(CLOCK_ID_MONOTONIC) - m->since;
    m->since = 0;
}
#else
#define gve_meter_try(m, l) spin_try(l)
#define gve_meter_depth(m, q) ((void)0)
#define gve_meter_stop(m) ((void)0)
#define gve_meter_wake(m) ((void)0)
#define gve_meter_direct(m) ((void)0)
#define gve_meter_fail(m) ((void)0)
#endif

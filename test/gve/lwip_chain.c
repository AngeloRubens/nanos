/* The driver's gve_rx_unchain() (cut out of gve_priv.h into unchain.inc)
 * against the real pbuf.c of nanovms/lwip, built with nanos' lwipopts.h. */
#include "lwip/opt.h"
#include "lwip/pbuf.h"
#include "lwip/mem.h"
#include "lwip/memp.h"
#include "unchain.inc"

extern void *malloc(unsigned long);
extern void free(void *);
extern int printf(const char *, ...);

void (*g_rb_hook)(void);
static int live, fails;
void *mem_malloc(mem_size_t s) { live++; return malloc(s); }
void mem_free(void *p) { live--; free(p); }
void *mem_trim(void *p, mem_size_t s) { return p; }
void *memp_malloc(memp_t t) { live++; return malloc(4096); }
void memp_free(memp_t t, void *p) { live--; free(p); }

#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL %d: ", __LINE__); \
    printf(__VA_ARGS__); printf("\n"); } } while (0)

static struct pbuf pool[2];
static unsigned char page[2][2048];
/* as gve_create_rx_queue and gve_rx_service */
static void pool_init(void)
{
    for (int i = 0; i < 2; i++) {
        pool[i].next = 0;
        pool[i].type_internal = PBUF_REF;
        pool[i].flags = 0;
        pool[i].ref = 1;
    }
}
static struct pbuf *deliver(int i, int len)
{
    gve_rx_unchain(&pool[i]);
    pool[i].payload = page[i];
    pool[i].len = pool[i].tot_len = len;
    pbuf_ref(&pool[i]);
    return &pool[i];
}
static struct pbuf *ram(int len) { return pbuf_alloc(PBUF_RAW, len, PBUF_RAM); }

int main(void)
{
    /* control: M1 on the real lwIP */
    pool_init();
    struct pbuf *h = deliver(0, 100);
    pbuf_cat(h, ram(100));
    pbuf_free(h);
    CHECK(live == 1 && pool[0].ref == 1 && pool[0].next, "control: live %d "
          "ref %d", live, (int)pool[0].ref);
    CHECK(gve_rx_unchain(&pool[0]) && live == 0, "ram tail: live %d", live);

    /* pool -> pool -> ram */
    pool_init();
    h = deliver(0, 100);
    pbuf_cat(h, deliver(1, 100));
    pbuf_cat(h, ram(100));
    pbuf_free(h);
    CHECK(pool[1].ref == 2 && live == 1, "ref %d live %d", (int)pool[1].ref, live);
    gve_rx_unchain(&pool[0]);
    CHECK(pool[1].ref == 1 && live == 1, "ref %d live %d", (int)pool[1].ref, live);
    gve_rx_unchain(&pool[1]);
    CHECK(live == 0, "live %d", live);

    /* over 64 KiB: tcp_input splits the chain; the second part starts at a pool
     * pbuf; both free orders */
    for (int order = 0; order < 2; order++) {
        pool_init();
        h = deliver(0, 1460);
        for (int i = 0; i < 43; i++)
            pbuf_cat(h, ram(1460));
        pbuf_cat(h, deliver(1, 1460));
        pbuf_cat(h, ram(1460));
        struct pbuf *rest;
        pbuf_split_64k(h, &rest);
        CHECK(rest == &pool[1], "the split is at the pool pbuf");
        pbuf_free(order ? rest : h);
        pbuf_free(order ? h : rest);
        for (int i = 0; i < 2; i++)
            gve_rx_unchain(&pool[i]);
        CHECK(live == 0 && pool[0].ref == 1 && pool[1].ref == 1,
              "split, order %d: live %d refs %d %d", order, live,
              (int)pool[0].ref, (int)pool[1].ref);
    }

    /* trimmed tail (tcp_receive) */
    pool_init();
    h = deliver(0, 100);
    pbuf_cat(h, ram(100));
    pbuf_realloc(h, 50);
    CHECK(live == 0 && !h->next, "realloc: live %d", live);
    pbuf_free(h);
    CHECK(!gve_rx_unchain(&pool[0]) && pool[0].ref == 1, "realloc");

    /* pbuf_free does not clear a flag: the in-place pbuf keeps it */
    pool[0].flags |= PBUF_FLAG_TCP_FIN;
    h = deliver(0, 100);
    printf("flags of the next packet in the same pbuf: 0x%x\n", h->flags);
    pbuf_free(h);

    printf("%d failures\n", fails);
    return fails != 0;
}

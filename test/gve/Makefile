# Standalone host build for the gve DQO datapath harness.
#
# Compiles the real src/gcp/gve/gve_dqo.c (via harness.c) against the nanos
# runtime + the unix_process host simulator, with shim headers for the
# device/kernel glue.  Not wired into the kernel build; run with `make run`.

ROOT := ../..
CONTGEN := $(ROOT)/output/tools/bin/contgen

# Host arch: uname -m matches the src/<arch> directory names (x86_64,
# aarch64), so the harness builds natively on both — the arch primitives
# (barriers, spinlock CAS, htobe) come from src/$(ARCH)/machine.h.
ARCH := $(shell uname -m)

INC := -Ishim -I. \
       -I$(ROOT)/src/gcp/gve -I$(ROOT)/src/$(ARCH) -I$(ROOT)/src \
       -I$(ROOT)/src/runtime -I$(ROOT)/src/unix -I$(ROOT)/src/unix_process

CFLAGS := -O2 -std=gnu11 $(INC)

RUNTIME := bitmap buffer crypto/chacha extra_prints format \
	heap/mem_debug heap/freelist heap/id heap/mcache heap/page \
	heap/reserve heap/objcache json management memops merge pqueue queue \
	random range rbtree ringbuf runtime_init sg sha256 string symbol \
	table timer tuple tuple_parser util vector
RUNTIME_SRCS := $(addprefix $(ROOT)/src/runtime/,$(addsuffix .c,$(RUNTIME))) \
	$(ROOT)/src/unix_process/unix_process_runtime.c

# gve_datapath.c (GQI) is a separate TU: it includes gve_priv.h, which (no
# include guard) cannot be pulled twice, so it is NOT #included into
# harness.c the way gve_dqo.c is.  harness.c calls its non-static entry
# points (gve_setup_linkoutput, gve_rx_fill/init, gve_tx_init_gqi).
SRCS := harness.c trap.c $(ROOT)/src/gcp/gve/gve_datapath.c \
	$(ROOT)/src/gcp/gve/gve_adminq.c $(ROOT)/src/gcp/gve/gve_main.c \
	$(RUNTIME_SRCS)

# Header dependencies: the shim headers (incl. shim/lock.h) and the driver's
# gve_priv.h/gve.h are #included, not in SRCS, so list them so edits trigger
# a rebuild.
DEPS := $(wildcard shim/*.h) $(wildcard $(ROOT)/src/gcp/gve/*.h)

gve_harness: closure_templates.h $(SRCS) $(DEPS)
	gcc $(CFLAGS) $(SRCS) -Wl,--wrap=register_timer -lpthread -o $@

# Sanitizer build: AddressSanitizer + UBSan, an independent check of the
# memory/UB behaviour the functional assertions do not cover (use-after-free,
# overflow, bad frees across the ref-ownership and fuzzer paths).
# -fno-sanitize=alignment: the only over-aligned type is struct gve_irq_db
# (aligned(64), "device expects 64-byte alignment").  On hardware it is
# allocated from the page-backed contiguous heap (page-aligned); the host
# harness backs every heap with the general mcache, which is not 64-byte
# aligned, so UBSan's alignment check is a harness artifact, not a driver bug.
gve_harness_san: closure_templates.h $(SRCS) $(DEPS)
	gcc -O1 -g -std=gnu11 -fsanitize=address,undefined -fno-sanitize=alignment \
		-fno-omit-frame-pointer $(INC) $(SRCS) -Wl,--wrap=register_timer -lpthread -o $@

# Concurrency build: real atomic spinlocks (shim/lock.h under GVE_HARNESS_SMP)
# + ThreadSanitizer, driving the driver's locked state from multiple threads.
# Confirms ring_mtx / service_lock actually serialise it; the lock-free
# runtime queue's internals are suppressed (see tsan.supp).
gve_harness_tsan: closure_templates.h $(SRCS) $(DEPS)
	gcc -O1 -g -std=gnu11 -DGVE_HARNESS_SMP -fsanitize=thread \
		-fno-omit-frame-pointer $(INC) $(SRCS) -Wl,--wrap=register_timer -lpthread -o $@

closure_templates.h: $(CONTGEN)
	$(CONTGEN) 10 10 > $@

lwip_chain: lwip_chain.c
	sed -n '/^static inline boolean gve_rx_unchain/,/^}/p' $(ROOT)/src/gcp/gve/gve_priv.h > unchain.inc
	test -s unchain.inc
	gcc -g -O1 -fsanitize=address -ffunction-sections -fdata-sections -w -Ishim -I. -I$(LWIP)/src/include -I$(ROOT)/src/net -I$(ROOT)/src/$(ARCH) -I$(ROOT)/src -I$(ROOT)/src/runtime -I$(ROOT)/src/unix_process -Dg_rb_hook=rb_none lwip_chain.c $(LWIP)/src/core/pbuf.c -Wl,--gc-sections -o $@

$(CONTGEN):
	$(MAKE) -C $(ROOT)/tools contgen

.PHONY: run sanitize tsan litmus lint mutate clean
run: gve_harness
	./gve_harness

sanitize: gve_harness_san
	ASAN_OPTIONS=detect_leaks=0 ./gve_harness_san

tsan: gve_harness_tsan
	setarch $$(uname -m) -R env TSAN_OPTIONS=suppressions=tsan.supp ./gve_harness_tsan

# Source lint: a text-pattern check of the driver's spelling (single loads in
# the watchdog).  It detects changes to that text; it is NOT a test and proves
# no behaviour.
lint: srccheck.sh
	./srccheck.sh

# Memory-ordering litmus matrix (standalone, no runtime deps): proves the
# driver's barriers are necessary on the arch that needs them, with x86 as the
# TSO control.  Same matrix on x86 and arm64; see litmus.c / litmus-check.sh.
litmus: litmus.c litmus-check.sh
	./litmus-check.sh

# Mutation testing: inject realistic driver bugs and confirm the suite catches
# each (proves the tests are non-vacuous — no assertTrue(true)).  Reverts every
# mutation; refuses to run with uncommitted driver changes.
mutate: mutate-check.sh
	./mutate-check.sh

clean:
	rm -f gve_harness gve_harness_san gve_harness_tsan \
		litmus_full litmus_nomb litmus_normb litmus_nowmb \
		linkdirty_fence linkdirty_nofence closure_templates.h

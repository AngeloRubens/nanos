gVNIC TX experiment on gve-split-3-r8 (9d298608)

The fork builds four independent x86_64 kernels from the same commit.
A keeps the r8 queue policy. All builds include the same measurement hooks.
B stops like A and waits for room for two worst-case packets to resume,
  capped by ring size, in-flight budget and available QPL capacity.
C changes only the software queue capacity from 4096 to 1024 entries.
D bypasses the software queue if empty under the TX lock and ready.
  Queued packets, completions, interrupts and doorbells use the usual drain.

GitHub Actions runs the fake device suite with sanitizers, then disables
each experimental change in a disposable checkout to check its test.
The shared server, pinned lwIP and GCE-only NVMe and ISB build fixes match
the r8 hardware setup. The kernel jobs use no OPS releases or packages.
No cloud resources are created by this workflow.

For a separate image build, set OPS_HOME to a fresh directory, then run
bash test/gve/txlab/ops-runtime.sh. It seeds a per-host cache from an
existing release or calls ops update under a lock on a cold miss.
Use the same OPS_HOME for image creation. Only a versioned release and
latest.txt are copied. The key includes the OPS binary hash and host arch.
The downloaded tx-A-x86_64 etc. artifacts contain SHA256SUMS. Check with
sha256sum -c SHA256SUMS and chmod +x httpd before packaging. Use the
artifact boot.img and kernel.img explicitly for each image.

Use a fresh guest per measurement. Compare equal machine types in the
same zone against the same client, rotating A B C D and D C B A. Repeat
each order. Start with N2 for GQI, C3 for DQO-RDA and N4 for DQO-QPL.
From a separate Linux client use the guest address and port, for example

  python3 bench.py --host 10.0.0.2:8080 --clients 32 --seconds 120

Repeat with 1 and 8 clients. The load uses 8 MiB responses with SHA-256.
Do not compare the absolute rates with the older 64 MiB curl workload.
Report client and guest CPU separately. The HTTP probe uses a separate
persistent connection at up to 50 Hz. p99 measures end-to-end /healthz
requests under load. It excludes failed requests and missed slots.
Report both counts and reject runs with errors, missing samples, resets
or stalled traffic. Verify that the client can sustain the workload.

Capture the serial log through at least two idle reporting intervals
after the load, then run

  python3 bench.py --serial serial.txt

The last cumulative sample per queue includes successful sends, observed
depth sum and peak, failed software enqueues, direct sends, linkoutput
trylock attempts and misses, stop/wake transitions and stopped microseconds.
Depth is sampled after enqueue and includes zero for direct sends. It is
weighted by sends, not time. A concurrent consumer can drain before sampling.
Snapshots skip busy locks. Check that all expected queues have a fresh
final sample. GVE-MEM is physical heap use for the entire guest in bytes.
Metrics add overhead. Confirm any candidate win with metering disabled
(select.sh VARIANT off) before proposing a change to the driver.

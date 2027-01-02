gVNIC driver qualification runs on Google Compute Engine

January 2027, 8 vCPU Spot VMs in us-central1-a
- qualification/r6/report.txt covers all three formats on x86_64 and
  aarch64, the master baseline and the RX pool leak found during resets.
- qualification/r8/report.txt compares the fix with r6 under identical
  workloads and includes follow-up runs on T2A and C3.
- Each directory includes build checksums and per-run measurements.
  The reports describe the instrumentation used for each build.
  Reset tests trigger recovery from a timer. Live migration was not tested.

December 2026, earlier validation (files directly under qualification/)
-----------------------------------------------------------------------
This directory holds the plain-text reports of the hardware runs behind the gVNIC
driver work in the branch gve-fixes of this fork (src/gcp/gve, test/gve). The
reports were written when each run finished; failures and gaps are kept.

How the runs were built
- The driver code is the branch gve-fixes.
- Hardware runs used test builds of that code with extra passive logging
  (per-queue counters, a reset hook that forces a gVNIC reset at given times) and a
  small HTTP server serving a payload with a known SHA-256. These builds are
  branches of this fork (gve-hwfinal, xg-final, ar-final, tp-final, nf-hw). The
  logging and the hook are not part of the proposed driver.
- All builds and tests ran in GitHub Actions on this fork. Nothing was built or
  tested on a developer machine.
- Machines: Spot VMs, 2 to 4 vCPU, us-central1-a.

Files
- master-baseline.txt: upstream master (70f021e9) on 13 machine configurations.
- old-driver-cause-mtu-nvme.txt: why the old driver fails, a VPC with a larger MTU,
  and the NVMe boot check on C3D and C4D.
- http-x86-three-formats.txt: GQI-QPL on N2, DQO-RDA on C3, DQO-QPL on N4.
- http-x86-more-families-and-rss.txt: C4, C3D, C4D, N2D and RSS distribution.
- http-arm.txt: T2A, C4A and N4A.
- throughput-and-soak.txt: throughput with 1, 4 and 16 connections and a soak with
  a forced reset every 60 seconds.
- gqi-rda-availability.txt: why GQI-RDA could not be tested.

Not covered in December: GQI-RDA on hardware, Arm throughput and soak, guest TCP with
segments above 1500 bytes, machines with more than 8 vCPU, confidential VMs.

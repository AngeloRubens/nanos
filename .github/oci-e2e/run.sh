#!/bin/sh
# usage: sudo unshare -nm run.sh repo workdir; boots the test image repeatedly until the guest hangs
R=$1; W=$2; D=$R/.github/oci-e2e
ip link set lo up
ip addr add 10.99.0.1/32 dev lo
ip tuntap add dev tap0 mode tap vnet_hdr
ip addr add 169.254.169.254/16 dev tap0
ip link set tap0 up
cp $W/test.img $W/pristine.img
i=0
while [ $i -lt 60 ]; do
  i=$((i + 1))
  python3 -I $D/fake.py $W > $W/server.log 2>&1 &
  S=$!
  sleep 1
  cp $W/pristine.img $W/test.img
  cp /usr/share/AAVMF/AAVMF_VARS.fd $W/vars.fd
  : > $W/console.log
  tcpdump -Z root -i tap0 -U -w $W/tap.pcap 2>/dev/null &
  T=$!
  qemu-system-aarch64 -M virt -cpu cortex-a72 -smp 1 -m 512M -display none \
    -serial file:$W/console.log -monitor unix:$W/mon.sock,server,nowait \
    -drive if=pflash,format=raw,readonly=on,file=/usr/share/AAVMF/AAVMF_CODE.fd \
    -drive if=pflash,format=raw,file=$W/vars.fd \
    -drive if=none,id=d0,format=raw,file=$W/test.img -device virtio-blk-pci,drive=d0 \
    -netdev tap,id=n0,ifname=tap0,script=no,downscript=no \
    -device virtio-net-pci,netdev=n0 -no-reboot &
  Q=$!
  n=0
  while [ $n -lt 90 ] && kill -0 $Q 2>/dev/null && ! grep -aq 'step=patched_server_read\|REG_DONE' $W/console.log; do
    sleep 1
    n=$((n + 1))
  done
  if ! grep -aq 'step=patched_server_read' $W/console.log; then
    echo HUNG iteration $i
    python3 -I $D/regs.py $W/mon.sock $W/mem.bin > $W/regs.txt 2>&1
    kill $Q $S $T
    break
  fi
  echo ok iteration $i $n s
  kill $Q $S $T
  wait $Q $S $T 2>/dev/null
done
exit 0

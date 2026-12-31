#!/bin/sh
# usage: sudo unshare -nm run.sh repo workdir; boots the test image against a fake OCI
R=$1; W=$2; D=$R/.github/oci-e2e
ip link set lo up
ip addr add 10.99.0.1/32 dev lo
# A tap device, unlike user networking, delivers segmentation offload packets to the guest.
ip tuntap add dev tap0 mode tap vnet_hdr
ip addr add 169.254.169.254/16 dev tap0
ip link set tap0 up
python3 -I $D/fake.py $W > $W/server.log 2>&1 &
S=$!
sleep 1
cp /usr/share/AAVMF/AAVMF_VARS.fd $W/vars.fd
: > $W/console.log
timeout 280 qemu-system-aarch64 -M virt -cpu cortex-a72 -smp 1 -m 2G -display none \
  -serial file:$W/console.log -monitor unix:$W/mon.sock,server,nowait \
  -drive if=pflash,format=raw,readonly=on,file=/usr/share/AAVMF/AAVMF_CODE.fd \
  -drive if=pflash,format=raw,file=$W/vars.fd \
  -drive if=none,id=d0,format=raw,file=$W/test.img -device virtio-blk-pci,drive=d0 \
  -netdev tap,id=n0,ifname=tap0,script=no,downscript=no \
  -device virtio-net-pci,netdev=n0 -no-reboot &
Q=$!
n=0
while kill -0 $Q 2>/dev/null && ! grep -aq 'REG_DONE' $W/console.log; do
  sleep 5
  n=$((n + 1))
  if [ $n = 40 ]; then
    python3 -I $D/regs.py $W/mon.sock > $W/regs.txt 2>&1
  fi
done
kill $Q $S 2>/dev/null
exit 0

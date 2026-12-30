#!/bin/sh
# usage: sudo unshare -nm run.sh repo workdir; boots the test image against a fake OCI
R=$1; W=$2; D=$R/.github/oci-e2e
ip link set lo up
ip addr add 10.99.0.1/32 dev lo
echo 'nameserver 127.0.0.1' > $W/resolv.conf
mount --bind $W/resolv.conf /etc/resolv.conf
python3 -I $D/fake.py $W > $W/server.log 2>&1 &
S=$!
sleep 1
cp /usr/share/AAVMF/AAVMF_VARS.fd $W/vars.fd
: > $W/console.log
timeout 600 qemu-system-aarch64 -M virt -cpu cortex-a72 -smp 1 -m 2G -display none \
  -serial file:$W/console.log -monitor none \
  -drive if=pflash,format=raw,readonly=on,file=/usr/share/AAVMF/AAVMF_CODE.fd \
  -drive if=pflash,format=raw,file=$W/vars.fd \
  -drive if=none,id=d0,format=raw,file=$W/test.img -device virtio-blk-pci,drive=d0 \
  -netdev user,id=n0,net=169.254.0.0/16,host=169.254.169.254,dns=169.254.169.253,dhcpstart=169.254.100.15 \
  -device virtio-net-pci,netdev=n0 -no-reboot &
Q=$!
while kill -0 $Q 2>/dev/null && ! grep -aq 'REG_DONE' $W/console.log; do sleep 5; done
kill $Q $S 2>/dev/null
exit 0

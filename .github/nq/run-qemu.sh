#!/bin/bash
# usage: run-qemu.sh LABEL FIRMWARE(bios|uefi) BUS(nvme|scsi|nvme-direct) IMAGE TIMEOUT_SECONDS [EXTRA_NVME_OPTS]
# Boots IMAGE as the only disk. Serial goes to /tmp/nq/LABEL.serial. Prints the exit status.
set -u
label=$1; fw=$2; bus=$3; image=$4; tmo=$5; nvme_extra=${6:-}
mkdir -p /tmp/nq
serial=/tmp/nq/$label.serial
rm -f "$serial" /tmp/nq/$label.ovmf /tmp/nq/$label.stderr
args=(-machine q35 -smp 4 -m 2G -display none -cpu max
  -device pcie-root-port,port=0x10,chassis=1,id=pci.1,bus=pcie.0,multifunction=on,addr=0x3
  -device pcie-root-port,port=0x11,chassis=2,id=pci.2,bus=pcie.0,addr=0x3.0x1
  -device pcie-root-port,port=0x12,chassis=3,id=pci.3,bus=pcie.0,addr=0x3.0x2
  -device virtio-rng-pci
  -serial file:"$serial" -device isa-debug-exit -no-reboot
  -drive if=none,id=hd0,format=raw,file="$image")
if [ "$fw" = uefi ]; then
  cp /usr/share/OVMF/OVMF_VARS_4M.fd /tmp/nq/$label.vars
  args+=(-drive if=pflash,format=raw,unit=0,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd
         -drive if=pflash,format=raw,unit=1,file=/tmp/nq/$label.vars
         -debugcon file:/tmp/nq/$label.ovmf -global isa-debugcon.iobase=0x402)
fi
case $bus in
  scsi) args+=(-device virtio-scsi-pci,bus=pci.2,addr=0x0,id=scsi0 -device scsi-hd,bus=scsi0.0,drive=hd0,bootindex=1) ;;
  nvme) args+=(-device nvme,drive=hd0,serial=NVMEQEMU0001,bus=pci.2,bootindex=1$nvme_extra) ;;
  nvme-direct) args+=(-device nvme,drive=hd0,serial=NVMEQEMU0001,bootindex=1$nvme_extra) ;;
esac
echo "QEMU: qemu-system-x86_64 ${args[*]}" > /tmp/nq/$label.cmdline
start=$(date +%s.%N)
timeout "$tmo" qemu-system-x86_64 "${args[@]}" 2>/tmp/nq/$label.stderr
st=$?
end=$(date +%s.%N)
echo "$st" > /tmp/nq/$label.status
echo "$(echo "$end - $start" | bc)" > /tmp/nq/$label.seconds
echo "$label: qemu exit $st after $(cat /tmp/nq/$label.seconds)s"
exit 0

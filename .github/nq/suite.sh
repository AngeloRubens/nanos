#!/bin/bash
# usage: suite.sh VARIANT SRCDIR NQDIR REPEATS
# Builds images with the NVMe check program and boots each twice per repeat (write boot, verify boot).
# Environment: NQ_BIGMB size of /big.bin in MiB (default 8), NQ_WMB MiB written by the program (default: its own, 16),
# NQ_IMGMB image size in MiB (default 256), NQ_TIMEOUT per boot in seconds (default 120).
set -u
variant=$1; src=$(realpath "$2"); nq=$(realpath "$3"); reps=$4
out=/tmp/nq; mkdir -p $out
cd "$nq/.github/nq" && gcc -O2 -o $out/gen nvqtest.c && gcc -O2 -static -o $out/nvqtest nvqtest.c || exit 1
$out/gen gen $out/big.bin $(( ${NQ_BIGMB:-8} * 1048576 )) 1 > $out/big.hash || exit 1
hash=$(cat $out/big.hash)
echo "big.bin fnv=$hash"
cat > $out/nvq.manifest <<EOM
(
    children:(
        nvqtest:(contents:(host:$out/nvqtest))
        big.bin:(contents:(host:$out/big.bin))
    )
    program:/nvqtest
    arguments:[nvqtest /big.bin $hash${NQ_WMB:+ $NQ_WMB}]
)
EOM
sed "s/$hash/0000000000000000/" $out/nvq.manifest > $out/nvq-bad.manifest
cd "$src"
make -j2 image TARGET=vsyscall ENABLE_UEFI=1 IMAGE=$out/dummy.raw > $out/build.log 2>&1 || { tail -30 $out/build.log; exit 1; }
mk=output/tools/bin/mkfs; kimg=output/platform/pc/bin/kernel.img
ls -l $mk $kimg output/platform/pc/boot/ | head -20
mkimg() { # manifest, fw, path
  local u=""; [ "$2" = uefi ] && u="-u output/platform/pc/boot/bootx64.efi"
  $mk -b output/platform/pc/boot/boot.img $u -k $kimg -t "(debug_exit:t)" -s ${NQ_IMGMB:-256}M $3 < $1
}
mkimg $out/nvq.manifest uefi $out/uefi.pristine
mkimg $out/nvq.manifest bios $out/bios.pristine
mkimg $out/nvq-bad.manifest uefi $out/bad.pristine
echo "variant fw rep phase bus qemu_exit wall_s marker" > $out/summary.txt
runphase() { # label fw bus img phase expect
  "$nq/.github/nq/run-qemu.sh" "$1" "$2" "$3" "$4" ${NQ_TIMEOUT:-120} > /dev/null
  local st=$(cat $out/$1.status) wall=$(cat $out/$1.seconds)
  local m=$(grep -a -o "NVQ_[A-Z_]* .*\|NVQ_[A-Z_]*$" $out/$1.serial | grep -v '^NVQ: ' | tr '\n' ';')
  echo "$variant $2 $1 $5 $3 $st $wall $m" | tee -a $out/summary.txt
}
for fw in uefi bios; do
  for i in $(seq 1 $reps); do
    cp $out/$fw.pristine $out/$fw-$i.raw
    runphase $fw-nvme-$i-write $fw nvme $out/$fw-$i.raw write
    runphase $fw-nvme-$i-verify $fw nvme $out/$fw-$i.raw verify
    rm -f $out/$fw-$i.raw
  done
done
# virtio-scsi control, same images, one repeat
for fw in uefi bios; do
  cp $out/$fw.pristine $out/$fw-s.raw
  runphase $fw-scsi-1-write $fw scsi $out/$fw-s.raw write
  runphase $fw-scsi-1-verify $fw scsi $out/$fw-s.raw verify
done
# negative control: wrong expected hash must fail
cp $out/bad.pristine $out/bad.raw
runphase uefi-nvme-bad-write uefi nvme $out/bad.raw negative
rm -f $out/*.raw $out/*.pristine

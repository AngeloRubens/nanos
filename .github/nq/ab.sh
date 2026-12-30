#!/bin/bash
# usage: ab.sh REPS NQDIR NAME=SRCDIR [NAME=SRCDIR ...]
# Builds an image set per source tree, then alternates the variants on the same runner:
# per repeat and firmware, each variant gets a write boot and a verify boot from a fresh copy of its image.
# Repeat 1 also corrupts one byte of the written file between the boots (the verify boot must then fail).
set -u
reps=$1; nq=$(realpath "$2"); shift 2
specs=(); for spec in "$@"; do specs+=("${spec%%=*}=$(realpath "${spec#*=}")"); done
out=/tmp/nq; mkdir -p $out
cd "$nq/.github/nq" && gcc -O2 -o $out/gen nvqtest.c && gcc -O2 -static -o $out/nvqtest nvqtest.c || exit 1
$out/gen gen $out/big.bin 8388608 1 > $out/big.hash || exit 1
hash=$(cat $out/big.hash)
cat > $out/nvq.manifest <<EOM
(
    children:(
        nvqtest:(contents:(host:$out/nvqtest))
        big.bin:(contents:(host:$out/big.bin))
    )
    program:/nvqtest
    arguments:[nvqtest /big.bin $hash]
)
EOM
names=()
for spec in "${specs[@]}"; do
  name=${spec%%=*}; src=$(realpath "${spec#*=}"); names+=($name)
  ( cd "$src" && make -j2 image TARGET=vsyscall ENABLE_UEFI=1 IMAGE=$out/dummy-$name.raw > $out/build-$name.log 2>&1 || { tail -30 $out/build-$name.log; exit 1; }
    mk=output/tools/bin/mkfs; kimg=output/platform/pc/bin/kernel.img
    $mk -b output/platform/pc/boot/boot.img -u output/platform/pc/boot/bootx64.efi -k $kimg -t "(debug_exit:t)" -s 256M $out/$name.uefi.pristine < $out/nvq.manifest
    $mk -b output/platform/pc/boot/boot.img -k $kimg -t "(debug_exit:t)" -s 256M $out/$name.bios.pristine < $out/nvq.manifest
    sha256sum $kimg > $out/$name.kernel.sha256 ) || exit 1
  rm -f $out/dummy-$name.raw
done
echo "variant fw rep phase qemu_exit wall_s marker" > $out/summary.txt
corrupt() { python3 - "$1" <<'PY'
import mmap, sys
s = 0x9e3779b97f4a7c15; M = (1 << 64) - 1
def nxt():
    global s
    x = s; x ^= x >> 12; x ^= (x << 25) & M; x ^= x >> 27; s = x
    return (x * 0x2545F4914F6CDD1D) & M
pat = b''.join(nxt().to_bytes(8, 'little') for _ in range(4))
f = open(sys.argv[1], 'r+b'); m = mmap.mmap(f.fileno(), 0)
i = m.find(pat)
if i < 0: print("CORRUPT pattern not found"); sys.exit(1)
m[i + 100] = m[i + 100] ^ 0xff; m.flush(); print("CORRUPT flipped byte at image offset", i + 100)
PY
}
runphase() { # label fw img phase variant rep
  "$nq/.github/nq/run-qemu.sh" "$1" "$2" nvme "$3" 120 > /dev/null
  local st=$(cat $out/$1.status) wall=$(cat $out/$1.seconds)
  local m=$(grep -a -o "NVQ_[A-Z_]* .*\|NVQ_[A-Z_]*$" $out/$1.serial | grep -v '^NVQ: ' | tr '\n' ';')
  echo "$5 $2 $6 $4 $st $wall $m" | tee -a $out/summary.txt
}
n=${#names[@]}
for fw in uefi bios; do
  for i in $(seq 1 $reps); do
    for k in $(seq 0 $((n-1))); do
      v=${names[$(( (k + i) % n ))]}      # rotate the order each repeat
      img=$out/$v-$fw-$i.raw
      cp $out/$v.$fw.pristine $img
      runphase $v-$fw-$i-write $fw $img write $v $i
      runphase $v-$fw-$i-verify $fw $img verify $v $i
      if [ $i = 1 ]; then
        corrupt $img | tee -a $out/summary.txt
        runphase $v-$fw-$i-corrupt $fw $img corrupted-verify $v $i
      fi
      rm -f $img
    done
  done
done
rm -f $out/*.raw $out/*.pristine

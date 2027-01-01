#!/bin/bash
# $1 attempts, $2 vcpus, $3 make goal, $4 target. Hang = log idle for >= 90 s (or 1200 s total).
# OK = "all tests passed".
N=$1; V=$2; G=$3; T=$4
hang=0; ok=0; other=0
for i in $(seq 1 $N); do
  L=run$i.log
  setsid make VCPUS=$V $G TARGET=$T QEMU_FLAGS="-gdb tcp::1234" > $L 2>&1 &
  mp=$!
  last=$(stat -c %s $L); idle=0; t=0; res=
  while kill -0 $mp 2>/dev/null; do
    sleep 5; t=$((t+5))
    cur=$(stat -c %s $L)
    if [ "$cur" = "$last" ]; then idle=$((idle+5)); else idle=0; last=$cur; fi
    if [ $idle -ge 90 ] || [ $t -ge 1200 ]; then res=HANG; break; fi
  done
  if [ "$res" = HANG ]; then
    hang=$((hang+1)); echo "=== iter $i HANG after ${t}s"; tail -n 3 $L
    if [ $T = pcstress ]; then
        timeout 60 gdb -batch -nx -ex 'set pagination off' -ex 'target remote :1234' \
            -ex 'thread apply all bt 14' output/platform/pc/bin/kernel.elf 2>&1 | head -90
    fi
    kill -9 -- -$mp 2>/dev/null; wait $mp 2>/dev/null
  else
    wait $mp; rc=$?
    if grep -aq 'all tests passed' $L; then ok=$((ok+1)); r=OK; else other=$((other+1)); r=OTHER; fi
    echo "=== iter $i $r rc=$rc ${t}s"
    if [ $T = pcstress ]; then
        echo "--- log without the stack dump"
        grep -a -v '^ffffc' $L | tail -n 70
    elif [ $r = OTHER ]; then tail -n 12 $L; fi
  fi
done
echo "RESULT variant=$VARIANT target=$T goal=$G vcpus=$V ok=$ok hang=$hang other=$other"

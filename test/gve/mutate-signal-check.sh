#!/bin/sh
# Runs mutate-check.sh, sends SIGTERM to its process group mid-run and checks
# that it did not carry on to its success line (it used to: the trap ran the
# cleanup and the script resumed).  Needs the driver tree clean, like the
# script itself.
cd "$(dirname "$0")" || exit 2
out=$(mktemp) || exit 2
setsid ./mutate-check.sh >"$out" 2>&1 &
pid=$!
sleep "${KILL_AFTER:-40}"
if ! kill -0 "$pid" 2>/dev/null; then
    cat "$out"; echo "FAIL: mutate-check.sh ended before the signal"; exit 1
fi
# "-$pid" is the group (setsid made it the leader); dash has no "--" for kill.
kill -TERM -- "-$pid" 2>/dev/null || kill -TERM "$pid"
t0=$(date +%s)
wait "$pid"; rc=$?
dt=$(( $(date +%s) - t0 ))
cat "$out"
if grep -q "OK: every mutation" "$out"; then
    echo "FAIL: mutate-check.sh went on to its success line after SIGTERM"; exit 1
fi
if [ "$rc" -eq 0 ]; then
    echo "FAIL: mutate-check.sh exited 0 after SIGTERM"; exit 1
fi
if [ "$dt" -gt "${STOP_WITHIN:-15}" ]; then
    echo "FAIL: mutate-check.sh took ${dt}s to stop after SIGTERM (limit ${STOP_WITHIN:-15}s)"; exit 1
fi
echo "OK: mutate-check.sh stopped ${dt}s after SIGTERM (rc=$rc)"

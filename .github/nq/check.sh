#!/bin/bash
# usage: check.sh OUTDIR PREFIX:EXPECT[:RING] [...]
# Checks every NVMe/SCSI serial log in OUTDIR. A log belongs to the first spec whose PREFIX is a prefix of its
# file name (PREFIX may be empty). EXPECT:
#   defer    the driver reports "cq-defer on", prints statistics lines, and busy_acks is 0 in every one
#   nodefer  the driver reports "cq-defer off" and prints no statistics line
#   quiet    default build with the deferral on: exactly one "cq-defer on" line, no statistics line, no anomaly line
#   quietoff default build with the deferral off: no "cq-defer" line at all
#   spurious one completion with nothing in flight injected: deferral on, exactly that one anomaly line
#   none     only the functional checks
# Environment: NQ_MIN_ACKS (with defer and RING): the last statistics line must show at least this many idle_acks.
# RING (with defer): the ring size reported must be RING, the in-flight bound must have stopped a submission
# (bound_stops > 0) and max_depth must be RING-1; the sum of deferred_passes over the logs of the leg must be > 0.
# Functional checks for every log, by label: -write needs exit 1 and NVQ_WRITE_OK, -verify needs exit 1 and
# NVQ_VERIFY_OK, -bad-write and -corrupt need exit 5 (the control must fail).
# Prints one CHECK line per log and CHECKS pass=N fail=M; exit 1 if fail > 0.
out=$1; shift
pass=0; fail=0; dptotal=0
for f in "$out"/*.serial; do
  [ -e "$f" ] || continue
  b=$(basename "$f" .serial)
  case $b in *.ovmf) continue ;; esac
  [ -f "$out/$b.status" ] || continue
  st=$(cat "$out/$b.status")
  why=""
  case $b in
    *-bad-write|*-corrupt) [ "$st" = 5 ] || why="exit $st, expected 5" ;;
    *-write) { [ "$st" = 1 ] && grep -a -q "NVQ_WRITE_OK" "$f"; } || why="exit $st or no NVQ_WRITE_OK" ;;
    *-verify) { [ "$st" = 1 ] && grep -a -q "NVQ_VERIFY_OK" "$f"; } || why="exit $st or no NVQ_VERIFY_OK" ;;
    *) continue ;;
  esac
  nstats=0
  case $b in *scsi*) kind=scsi ;; *) kind=nvme ;; esac
  expect=none; ring=""
  for spec in "$@"; do
    p=${spec%%:*}
    case $b in "$p"*) rest=${spec#*:}; expect=${rest%%:*}; [ "$rest" != "$expect" ] && ring=${rest#*:}; break ;; esac
  done
  if [ "$kind" = nvme ]; then
    stats=$(grep -a "NVMe: cq-defer idle_acks" "$f")
    nstats=$(grep -a -c "NVMe: cq-defer idle_acks" "$f")
    case $expect in
      defer)
        grep -a -q "NVMe: cq-defer on" "$f" || why="no 'cq-defer on' line"
        [ -n "$stats" ] || why="$why no statistics line"
        echo "$stats" | grep -a -q "busy_acks [1-9]" && why="$why busy_acks nonzero"
        if [ -n "$ring" ]; then
          last=$(echo "$stats" | tail -1)
          echo "$last" | grep -a -q "ring $ring[[:space:]]*\$" || why="$why ring not $ring"
          echo "$last" | grep -a -q "bound_stops [1-9]" || why="$why bound never stopped a submission"
          echo "$last" | grep -a -q "max_depth $((ring - 1)) " || why="$why max_depth not $((ring - 1))"
          dp=$(echo "$last" | grep -a -o "deferred_passes [0-9]*" | grep -o "[0-9]*")
          dptotal=$((dptotal + ${dp:-0}))
          if [ -n "${NQ_MIN_ACKS:-}" ]; then
            acks=$(echo "$last" | sed 's/.*idle_acks \([0-9]*\).*/\1/')
            [ "${acks:-0}" -ge "$NQ_MIN_ACKS" ] || why="$why idle_acks ${acks:-0} below $NQ_MIN_ACKS"
          fi
        fi ;;
      quiet)
        nl=$(grep -a -c "NVMe: cq-defer" "$f")
        [ "$nl" = 1 ] && grep -a -q "NVMe: cq-defer on (ring" "$f" || why="cq-defer lines: $nl (want exactly one 'on' line)" ;;
      quietoff)
        nl=$(grep -a -c "NVMe: cq-defer" "$f")
        [ "$nl" = 0 ] || why="cq-defer lines: $nl (want none)" ;;
      spurious)
        ns=$(grep -a -c "NVMe: cq-defer anomaly: completion with no command in flight" "$f")
        na=$(grep -a -c "NVMe: cq-defer anomaly" "$f")
        [ "$ns" = 1 ] && [ "$na" = 1 ] || why="anomaly lines: $na, spurious completion lines: $ns (want 1 and 1)"
        grep -a -q "NVMe: cq-defer on (" "$f" || why="$why no 'cq-defer on' line"
        [ -z "$stats" ] || echo "$stats" | tail -1 | grep -a -q " spurious 1 " || why="$why last statistics line without 'spurious 1'" ;;
      nodefer)
        grep -a -q "NVMe: cq-defer off" "$f" || why="no 'cq-defer off' line"
        [ -z "$stats" ] || why="$why statistics line present" ;;
    esac
  fi
  if [ -z "$why" ]; then pass=$((pass+1)); res=PASS; else fail=$((fail+1)); res="FAIL ($why)"; fi
  echo "CHECK $b expect=$expect${ring:+:$ring} statlines=${nstats:-0} $res $(grep -a 'NVMe: cq-defer idle_acks' "$f" | tail -1 | sed 's/^NVMe: //')"
done
# deferred_passes (passes that ended with entries still unacknowledged) can be 0 in a single quick read-only boot
# (seen in QEMU), so it is required over all NVMe boots of a leg with a ring spec, not per boot.
if [ "$dptotal" != 0 ] || ! echo "$*" | grep -q ":defer:[0-9]"; then :; else
  echo "CHECK deferred_passes total over the leg is 0 FAIL"; fail=$((fail+1)); fi
echo "DEFERRED_PASSES total=$dptotal"
echo "CHECKS pass=$pass fail=$fail"
[ $fail -eq 0 ] && [ $pass -gt 0 ]

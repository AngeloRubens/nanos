#!/bin/bash
# Run one group of test suites, recording the result of each in ci-logs/results.txt.

root=$PWD
logs=$root/ci-logs
mkdir -p $logs
status=0

# record <suite> <exit code> <log file>
record() {
    local verdict=PASS
    if [ $2 -ne 0 ]; then
        verdict=FAIL
        status=1
        echo "::group::FAIL $1 (exit $2), last 150 lines"
        tail -n 150 $3
        echo "::endgroup::"
    fi
    echo "RESULT $1 $verdict exit=$2" | tee -a $logs/results.txt
}

case $1 in
unit)
    make -C test/unit $PLATFORM_ARG $FLAGS > $logs/unit-build.log 2>&1
    rc=$?
    record unit-build $rc $logs/unit-build.log
    [ $rc -eq 0 ] || exit 1
    for bin in $(find $root/output/test/unit -type f -perm -u+x -name '*_test' | sort); do
        name=$(basename $bin)
        case $name in network_test|udp_test) continue;; esac  # SKIP_TEST
        (cd test/unit && timeout 600 $bin) < /dev/null > $logs/unit-$name.log 2>&1
        record unit/$name $? $logs/unit-$name.log
    done
    ;;
gotest)
    timeout 2400 make -C test/$2 test $PLATFORM_ARG $FLAGS < /dev/null > $logs/$2.log 2>&1
    rc=$?
    grep -E -- '--- (PASS|FAIL|SKIP)' $logs/$2.log | tee -a $logs/results.txt
    record $2 $rc $logs/$2.log
    ;;
runtime)
    tests=$(make -s $PLATFORM_ARG --eval 'print-tests: ; @echo $(RUNTIME_TESTS)' print-tests)
    [ -n "$tests" ] || { echo "no runtime tests found"; exit 1; }
    for t in $tests; do
        timeout 900 make $PLATFORM_ARG $FLAGS VCPUS=2 TARGET=$t run-noaccel \
            < /dev/null > $logs/runtime-$t.log 2>&1
        record runtime/$t $? $logs/runtime-$t.log
    done
    ;;
extended)
    timeout 2400 test/extended_tests.py < /dev/null > $logs/extended.log 2>&1
    rc=$?
    grep -E '^(PASSED|FAILED)' $logs/extended.log | tee -a $logs/results.txt
    record extended $rc $logs/extended.log
    ;;
summary)
    cat $logs/results.txt
    echo "--- suspicious lines in logs of suites (informational)"
    grep -H -i -E 'assertion .*failed|test failed|kernel panic|frame trace|runtime error:' $logs/*.log | head -n 60
    exit 0
    ;;
esac
exit $status

#!/bin/bash
# CI smoke checks. No cloud access or real OPS calls.
set -euo pipefail
tmp=$(mktemp -d)
export HOME=$tmp OPS_BIN=$tmp/ops
export XDG_CACHE_HOME=$tmp/cache
cat > "$OPS_BIN" <<'STUB'
#!/bin/bash
set -eu
test "$1" = update
echo update >> "$HOME/calls"
mkdir -p "$OPS_HOME/.ops/0.1.55"
echo 0.1.55 > "$OPS_HOME/.ops/latest.txt"
for image in boot kernel; do echo "$image" > "$OPS_HOME/.ops/0.1.55/$image.img"; done
STUB
chmod +x "$OPS_BIN"
for v in A B C D; do
    OPS_HOME=$tmp/$v bash test/gve/txlab/ops-runtime.sh
    test -s "$tmp/$v/.ops/0.1.55/kernel.img"
done
test "$(wc -l < "$tmp/calls")" = 1
shared/httpd &
pid=$!
trap 'kill "$pid"' EXIT
curl -fsS --retry 5 --retry-connrefused http://localhost:8080/healthz
python3 test/gve/txlab/bench.py --self-test
python3 test/gve/txlab/bench.py --host localhost:8080 --clients 1 --seconds 5

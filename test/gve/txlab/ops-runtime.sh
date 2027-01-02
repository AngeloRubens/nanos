#!/bin/bash
# Prepare an isolated OPS_HOME for image creation outside the build matrix.
# Share the versioned download across runs, never credentials or guest images.
set -euo pipefail
umask 077
: "${OPS_HOME:?set OPS_HOME to an empty workspace}"
ops=${OPS_BIN:-$HOME/.ops/bin/ops}
cache=${XDG_CACHE_HOME:-$HOME/.cache}/nanos-gve/ops-$(uname -m)-$(sha256sum "$ops" | cut -d" " -f1)
mkdir -p "$cache" "$OPS_HOME"
exec 9>"$cache/lock"
flock 9
if [[ -e "$OPS_HOME/.ops" ]]; then echo "Use a fresh OPS_HOME" >&2; exit 1; fi
valid() {
    local d=$1 release
    [[ -s "$d/latest.txt" ]] || return 1
    release=$(cat "$d/latest.txt")
    [[ "$release" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && -s "$d/$release/boot.img" && -s "$d/$release/kernel.img" ]]
}
if ! valid "$cache/.ops"; then
    if valid "$HOME/.ops"; then
        mkdir -p "$cache/.ops"
        cp -a "$HOME/.ops/$(cat "$HOME/.ops/latest.txt")" "$cache/.ops/"
        cp "$HOME/.ops/latest.txt" "$cache/.ops/"
    else
        OPS_HOME="$cache" "$ops" update
    fi
fi
valid "$cache/.ops"
mkdir "$OPS_HOME/.ops"
cp -a "$cache/.ops/$(cat "$cache/.ops/latest.txt")" "$cache/.ops/latest.txt" "$OPS_HOME/.ops/"

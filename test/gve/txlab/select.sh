#!/bin/bash
# Apply only to a clean CI checkout before compiling.
set -eu
case "$1" in A) n=0;; B) n=1;; C) n=2;; D) n=3;; *) exit 2;; esac
h=src/gcp/gve/gve_priv.h
if grep -q '^#define GVE_TX_LAB_SELECTED' "$h"; then exit 1; fi
sed -i "1i#define GVE_TX_LAB_SELECTED 1\n#define GVE_TX_VARIANT $n" "$h"
case "$2" in on) sed -i '1i#define GVE_TX_METRICS 1' "$h";; off) ;; *) exit 2;; esac

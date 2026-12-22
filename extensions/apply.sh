#!/usr/bin/env bash
# Apply the regular MCS51 series first, then the three independent extensions.
set -eu
tree=${1:?SDCC source tree required}
for p in patches/*.patch; do
    case "$p" in *sdccman*) continue;; esac
    patch --batch --forward --fuzz=0 -d "$tree/src" -p0 < "$p"
done
for p in extensions/{genAnd,bit51,jumptable-edges}.patch; do
    patch --batch --forward --fuzz=0 -d "$tree" -p1 < "$p"
done

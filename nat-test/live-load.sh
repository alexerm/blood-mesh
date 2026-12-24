#!/usr/bin/env bash
# Usage: live-load.sh /path/to/mesh COUNT
set -eu
if [ "$#" -ne 2 ]; then echo "usage: $0 MESH COUNT" >&2; exit 2; fi
mesh=$1
count=$2
case "$count" in ''|*[!0-9]*) echo "COUNT must be an integer from 1 to 50000" >&2; exit 2;; esac
case "$count" in 0*) echo "COUNT must use decimal digits without leading zeroes" >&2; exit 2;; esac
if [ "$count" -lt 1 ] || [ "$count" -gt 50000 ]; then echo "COUNT must be from 1 to 50000" >&2; exit 2; fi
if [ ! -x "$mesh" ]; then echo "mesh executable not found: $mesh" >&2; exit 2; fi

echo "In-process tunnel pairs: $count (no sockets); peak RSS includes both endpoints."
echo "Planning estimate at 128 KiB per pair: $((count * 128 / 1024)) MiB, plus runtime overhead. Measure a small run first."
echo "Open-file limit: $(ulimit -n)"
case "$(uname -s)" in
  Darwin)
    echo "Physical memory: $(sysctl -n hw.memsize) bytes"
    exec /usr/bin/time -l "$mesh" live-load "$count"
    ;;
  Linux)
    if [ -r /proc/meminfo ]; then awk '/^MemAvailable:/ {print "Available memory: " $2 " KiB"}' /proc/meminfo; fi
    if [ -x /usr/bin/time ]; then exec /usr/bin/time -v "$mesh" live-load "$count"; fi
    echo "Install /usr/bin/time to measure peak RSS." >&2
    exit 1
    ;;
  *) echo "Peak RSS reporting is supported on macOS and Linux." >&2; exit 1;;
esac

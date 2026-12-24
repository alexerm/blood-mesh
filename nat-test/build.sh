#!/usr/bin/env bash
# Checks, tests and builds mesh on Linux. Usage: build.sh OUTPUT_DIR
set -euo pipefail
src=$(cd "$(dirname "$0")/.." && pwd); out=$(cd "$1" && pwd)
docker build -q -t blood-mesh-build "$src/nat-test" >/dev/null
rm -f "$out/mesh"
# A stream, not a mount: a mounted folder can show a half-synced file right after an edit.
(cd "$src" && COPYFILE_DISABLE=1 tar cf - --no-xattrs package.blood src/*.blood src/native/*.c src/native/*.h) | docker run --rm -i -v "$out":/out blood-mesh-build bash -ec \
  'mkdir /build; cd /build; tar xf -; chown -R 1000:1000 .
   export HOME=/build; user="setpriv --reuid 1000 --regid 1000 --clear-groups"   # as root the tests would own what mesh refuses
   $user blood check; $user blood test; $user blood build --release -o mesh; cp mesh /out/mesh'

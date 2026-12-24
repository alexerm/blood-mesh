#!/usr/bin/env bash
# Builds one `mesh` for every Linux: static, so it runs on Alpine and on old systems too. Usage: build.sh OUTPUT_DIR [arm64|amd64]
# Writes mesh-linux-ARCH; test.sh tests it. It cross-compiles for the other processor type than this machine's;
# only the check that mesh starts needs emulation then.
set -euo pipefail
src=$(cd "$(dirname "$0")/.." && pwd); out=$(cd "$1" && pwd); arch=${2:-$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/')}
case $arch in arm64) cpu=aarch64;; amd64) cpu=x86_64;; *) echo "expected arm64 or amd64"; exit 2;; esac
docker build -q --build-arg "ARCH=$arch" -t "blood-mesh-release:$arch" "$src/release" >/dev/null
(cd "$src" && COPYFILE_DISABLE=1 tar cf - --no-xattrs package.blood src/*.blood src/native/*.c src/native/*.h) | docker run --rm -i -e "cpu=$cpu" -v "$out":/out "blood-mesh-release:$arch" bash -ec '
  mkdir /build; cd /build; tar xf -; chown -R 1000:1000 .; export HOME=/build
  setpriv --reuid 1000 --regid 1000 --clear-groups blood build --release --target "$cpu-unknown-linux-musl" -o mesh
  ! objdump -p mesh | grep NEEDED || { echo "mesh is not static"; exit 1; }
  ./mesh --help 2>&1 | grep -q "mesh keygen DIR" || { echo "mesh does not start"; exit 1; }
  cp mesh /out/mesh-linux-'"$arch"

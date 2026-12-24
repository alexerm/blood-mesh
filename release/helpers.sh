#!/usr/bin/env bash
# Build the standalone clients and identity verifier into an existing output directory.
set -euo pipefail
src=$(cd "$(dirname "$0")/.." && pwd)
out=$(cd "${1:?usage: helpers.sh OUTPUT_DIR}" && pwd)
build_helper() (
  cd "$src/$1"
  export CGO_ENABLED=0 GOOS=$2 GOARCH=$3
  name="$4-$GOOS-$GOARCH"
  go build -mod=readonly -trimpath -o "$out/$name" "$5"
  echo "Built $name"
)
pids=()
for arch in arm64 amd64; do
  build_helper rootless linux "$arch" mesh-rootless . & pids+=("$!")
  build_helper scale linux "$arch" mesh-scale ./cmd/mesh-scale & pids+=("$!")
  build_helper ci/broker linux "$arch" mesh-verify-oidc ./cmd/mesh-verify-oidc & pids+=("$!")
done
build_helper rootless darwin arm64 mesh-rootless . & pids+=("$!")
result=0
for pid in "${pids[@]}"; do wait "$pid" || result=1; done
exit "$result"
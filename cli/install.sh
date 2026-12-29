#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
prefix=${PREFIX:-"$HOME/.local"}
lib="$prefix/lib/blood-mesh"
mkdir -p "$lib" "$prefix/bin"
if [[ -e "$prefix/bin/mesh" ]] && ! grep -q 'Blood Mesh owner and device commands' "$prefix/bin/mesh"; then
  echo "Choose another PREFIX to preserve $prefix/bin/mesh" >&2
  exit 1
fi
case ${1:-} in
  --servers)
    mkdir -p .blood
    release/build.sh .blood arm64 & arm=$!
    release/build.sh .blood amd64 & intel=$!
    wait "$arm" && wait "$intel" || exit 1 ;;
  --built|'') ;;
  *) echo "Usage: cli/install.sh [--servers|--built]" >&2; exit 2 ;;
esac
if [[ ${1:-} != --built ]]; then
  mkdir -p .blood
  blood build --release -o .blood/mesh-core
  (cd rootless && go build -mod=readonly -trimpath -o ../.blood/mesh-rootless .)
  (cd ci/broker && go build -mod=readonly -trimpath -o ../../.blood/mesh-verify-oidc ./cmd/mesh-verify-oidc)
fi
install -m 755 .blood/mesh-core .blood/mesh-rootless setup/mesh-setup setup/mesh-server "$lib/"
install -m 755 .blood/mesh-verify-oidc "$lib/"
install -m 644 android/invite.py cli/policies.py cli/transport.py cli/device_status.py cli/apps.py cli/worker.py "$lib/"
for arch in arm64 amd64; do
  if [[ -f .blood/mesh-linux-$arch ]]; then install -m 755 ".blood/mesh-linux-$arch" "$lib/"; fi
done
# Embed the offline manual in the installed executable.
python3 cli/package.py "$prefix/bin/mesh"
echo "Installed $prefix/bin/mesh"

#!/usr/bin/env bash
# Usage: private-apps.sh MESH ROOTLESS EMPTY_WORKDIR on a disposable Linux Docker host.
set -euo pipefail
cd "$(dirname "$0")"
docker image inspect blood-mesh-build >/dev/null
docker build -q -t bmt-apps private-apps
exec python3 -u private-apps/run.py "$@"

#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/frame"
blood check
blood test
blood build frame --target wasm32-unknown-unknown --dev --emit cdylib -o ../frame.wasm

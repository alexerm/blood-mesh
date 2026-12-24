#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
out=$PWD
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
cp frame/*.blood ../../src/relay_core.blood "$tmp/"
cd "$tmp"
blood check
blood test
blood build frame --target wasm32-unknown-unknown --dev --emit cdylib -o "$out/frame.wasm"
blood build frame --dev --emit cdylib -o "$out/frame.native"

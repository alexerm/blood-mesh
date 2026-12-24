#!/usr/bin/env bash
# Local testing key. Retain the same key across updates.
set -euo pipefail
cd "$(dirname "$0")"
umask 077
keys="$HOME/.android/blood-mesh-development"
sdk="${ANDROID_HOME:?Set ANDROID_HOME}/build-tools/36.1.0"
mkdir -p "$keys"
gradle assembleRelease lintDebug
if [ ! -e "$keys/pilot.p12" ] && [ ! -e "$keys/pass" ]; then
  openssl rand -hex 32 > "$keys/pass"
  keytool -genkeypair -storetype PKCS12 -keystore "$keys/pilot.p12" \
    -storepass:file "$keys/pass" -keyalg RSA -keysize 4096 -sigalg SHA512withRSA \
    -alias pilot -dname "CN=Blood Mesh Local Pilot" -validity 10000
fi
apk="$PWD/build/BloodMesh-arm64.apk"
"$sdk/apksigner" sign --ks "$keys/pilot.p12" --ks-pass "file:$keys/pass" \
  --out "$apk" build/outputs/apk/release/android-release-unsigned.apk
"$sdk/apksigner" verify --verbose "$apk"
shasum -a 512 "$apk"

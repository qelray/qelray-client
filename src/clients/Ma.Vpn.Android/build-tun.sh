#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
engine="$PWD/obj/engine"
export GOWORK=off GOTOOLCHAIN=local CGO_ENABLED=0
test "$(go env GOVERSION)" = go1.26.12
cd ../../../../qelray-engine/linux
mode=${1:-readonly}
if [[ $mode == readonly ]]; then
    go mod verify
else
    [[ $mode == vendor && ${QELRAY_VENDOR_MANIFEST_SHA256:-} =~ ^[0-9a-f]{64}$ ]]
fi
build_tun(){
 go build -mod="$mode" -trimpath -buildvcs=false -tags with_utls,with_gvisor,androidpilot -o "$engine/$1/libmavpntun.so" "${@:2}" android_pilot.go managed_deadline.go profile.go hybrid.go upstream.go
}
GOOS=android GOARCH=arm64 build_tun arm64-v8a -ldflags='-s -w -R 16384'
GOOS=linux GOARCH=amd64 build_tun x86_64 -buildmode=pie -ldflags='-s -w -R 16384 -I /system/bin/linker64'
GOOS=linux GOARCH=arm GOARM=7 build_tun armeabi-v7a -ldflags='-s -w -R 16384'

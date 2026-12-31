#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
validator=../../../scripts/check_android_version.py
if [[ ${GITHUB_REF:-} == refs/tags/* ]]; then
    dotnet msbuild Ma.Vpn.Android.csproj -nologo -p:Configuration=Release "$@" \
        -getProperty:ApplicationId,ApplicationDisplayVersion,ApplicationVersion |
        python3 "$validator" --evaluated --tag "${GITHUB_REF#refs/tags/}" \
            --previous-code "${ANDROID_PREVIOUS_VERSION_CODE:?Supply the highest distributed Android code}"
else
    python3 "$validator"
fi
tunnel=$(dotnet msbuild Ma.Vpn.Android.csproj -nologo -p:Configuration=Release "$@" -getProperty:AndroidTunnelPilot)
case "${tunnel,,}" in
    true|false) ;;
    *) echo "AndroidTunnelPilot must be true or false." >&2; exit 1 ;;
esac
export GOWORK=off GOTOOLCHAIN=local CGO_ENABLED=0
test "$(go env GOVERSION)" = go1.26.12
engine="$PWD/obj/engine"
mkdir -p "$engine"/{armeabi-v7a,arm64-v8a,x86_64}
(
 cd ../../../../qelray-engine/windows/engine
 go mod verify
 # Standalone ARMv7 pilot binary uses the Linux syscall ABI, no libc.
 GOOS=linux GOARCH=arm GOARM=7 go build -mod=readonly -trimpath -buildvcs=false -tags with_utls -ldflags='-s -w -R 16384' -o "$engine/armeabi-v7a/libmavpn.so" .
 GOOS=android GOARCH=arm64 go build -mod=readonly -trimpath -buildvcs=false -tags with_utls -ldflags='-s -w -R 16384' -o "$engine/arm64-v8a/libmavpn.so" .
 # Go's Android/amd64 port requires cgo. The Waydroid test executable
 # uses pure Go on the Linux ABI with Android's 64-bit PIE loader.
 GOOS=linux GOARCH=amd64 go build -buildmode=pie -mod=readonly -trimpath -buildvcs=false -tags with_utls -ldflags='-s -w -R 16384 -I /system/bin/linker64' -o "$engine/x86_64/libmavpn.so" .
)
if [[ ${tunnel,,} == true ]]; then bash build-tun.sh; fi
dotnet restore --locked-mode
dotnet build -t:SignAndroidPackage -c Release --no-restore "$@"

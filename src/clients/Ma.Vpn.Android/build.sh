#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
validator=../../../scripts/check_android_version.py
target=SignAndroidPackage
mode=readonly
if [[ -n ${QELRAY_VENDOR_MANIFEST_SHA256:-} ]]; then
    [[ $# == 1 && $1 == --unsigned ]] || exit 1
    python3 -B ../../../scripts/android_vendor.py "$QELRAY_VENDOR_MANIFEST_SHA256"
    export QelrayNotices="$PWD/../../../../THIRD-PARTY-NOTICES.txt"
    export GOPROXY=off GOENV=off GOFLAGS=
    mode=vendor
fi
if [[ ${1:-} == --unsigned ]]; then
    [[ $# == 1 ]] || { echo "--unsigned requires a clean release build without overrides." >&2; exit 1; }
    # .NET for Android signs during Build outside an IDE, even for PackageForAndroid.
    target=PackageForAndroid
    export SOURCE_DATE_EPOCH=315532800 TZ=UTC
    set -- -p:BuildingInsideVisualStudio=true -p:QelrayReproducible=true
    [[ ! -e bin/Release && ! -e obj/Release ]] || { echo "Use a fresh release build directory." >&2; exit 1; }
fi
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
if [[ $target == PackageForAndroid && ${tunnel,,} != true ]]; then
    echo "Unsigned release packaging requires the Android tunnel." >&2
    exit 1
fi
export GOWORK=off GOTOOLCHAIN=local CGO_ENABLED=0
test "$(go env GOVERSION)" = go1.26.12
engine="$PWD/obj/engine"
mkdir -p "$engine"/{armeabi-v7a,arm64-v8a,x86_64}
(
 cd ../../../../qelray-engine/windows/engine
 if [[ $mode == readonly ]]; then go mod verify; fi
 # Standalone ARMv7 pilot binary uses the Linux syscall ABI, no libc.
 GOOS=linux GOARCH=arm GOARM=7 go build -mod="$mode" -trimpath -buildvcs=false -tags with_utls -ldflags='-s -w -R 16384' -o "$engine/armeabi-v7a/libmavpn.so" .
 GOOS=android GOARCH=arm64 go build -mod="$mode" -trimpath -buildvcs=false -tags with_utls -ldflags='-s -w -R 16384' -o "$engine/arm64-v8a/libmavpn.so" .
 # Go's Android/amd64 port requires cgo. The Waydroid test executable
 # uses pure Go on the Linux ABI with Android's 64-bit PIE loader.
 GOOS=linux GOARCH=amd64 go build -buildmode=pie -mod="$mode" -trimpath -buildvcs=false -tags with_utls -ldflags='-s -w -R 16384 -I /system/bin/linker64' -o "$engine/x86_64/libmavpn.so" .
)
if [[ ${tunnel,,} == true ]]; then bash build-tun.sh "$mode"; fi
dotnet restore --locked-mode
dotnet build -t:"$target" -c Release --no-restore "$@"
if [[ $target == PackageForAndroid ]]; then
    apk=bin/Release/net10.0-android/app.qelray.android.apk
    [[ -f $apk && ! -e ${apk%.apk}-Signed.apk ]] || { echo "Expected only an unsigned APK." >&2; exit 1; }
    python3 -B ../../../scripts/android_determinism.py apk "$apk"
    python3 -B ../../../scripts/check_android_apk.py --unsigned "$apk"
fi

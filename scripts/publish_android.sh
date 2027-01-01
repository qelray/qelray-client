#!/usr/bin/env bash
# Run only on an isolated runner after locked restore. Never trace signing.
set +x
set -euo pipefail
umask 077
ulimit -c 0
cd "$(dirname "$0")/../src/clients/Ma.Vpn.Android"
: "${RUNNER_TEMP:?}" "${ANDROID_KEYSTORE_BASE64:?}" "${ANDROID_KEYSTORE_PASSWORD:?}"
: "${ANDROID_KEY_PASSWORD:?}" "${ANDROID_KEY_ALIAS:?}" "${CERT_SHA256:?}" "${QelrayNotices:?}"
[[ "$ANDROID_KEY_ALIAS" == qelray-release && "$CERT_SHA256" =~ ^[0-9a-f]{64}$ ]]
[[ "$RUNNER_TEMP" == /* && -s "$QelrayNotices" ]]
store="$RUNNER_TEMP/qelray-release.jks"
private="$RUNNER_TEMP/qelray-signing"
mkdir -m 700 "$private"
cleanup() {
    rm -f -- "$store" "$private/store" "$private/key" "$private/cert.der"
    rmdir "$private"
}
trap cleanup EXIT
set -C
# Reject multiline secrets instead of allowing a password reader to truncate them.
for value in "$ANDROID_KEYSTORE_PASSWORD" "$ANDROID_KEY_PASSWORD"; do
    [[ "$value" != *$'\n'* && "$value" != *$'\r'* ]]
done
unset value
export -n ANDROID_KEYSTORE_BASE64 ANDROID_KEYSTORE_PASSWORD ANDROID_KEY_PASSWORD ANDROID_KEY_ALIAS
printf '%s' "$ANDROID_KEYSTORE_BASE64" | base64 --decode > "$store"
printf '%s\n' "$ANDROID_KEYSTORE_PASSWORD" > "$private/store"
printf '%s\n' "$ANDROID_KEY_PASSWORD" > "$private/key"
unset ANDROID_KEYSTORE_BASE64 ANDROID_KEYSTORE_PASSWORD ANDROID_KEY_PASSWORD
keytool -exportcert -keystore "$store" -storetype JKS -alias "$ANDROID_KEY_ALIAS" \
    -storepass:file "$private/store" -file "$private/cert.der" </dev/null >/dev/null 2>&1
[[ "$(sha256sum "$private/cert.der" | cut -d' ' -f1)" == "$CERT_SHA256" ]]
# Only file references reach MSBuild. No binary logs or tool diagnostics.
if ! dotnet publish Ma.Vpn.Android.csproj -f net10.0-android -c Release --no-restore \
    --disable-build-servers -o "$RUNNER_TEMP/published" \
    -p:AndroidPackageFormats=apk -p:AndroidCreatePackagePerAbi=false \
    -p:AndroidKeyStore=true -p:AndroidSigningKeyStore="$store" \
    -p:AndroidSigningKeyAlias="$ANDROID_KEY_ALIAS" \
    -p:AndroidSigningStorePass="file:$private/store" -p:AndroidSigningKeyPass="file:$private/key" \
    -p:AndroidUseApkSigner=true '-p:AndroidApkSignerAdditionalArguments=--v2-signing-enabled true --v3-signing-enabled true' \
    -p:QelrayNotices="$QelrayNotices" </dev/null >/dev/null 2>&1; then
    echo 'Android publish failed. Signing diagnostics suppressed.' >&2
    exit 1
fi

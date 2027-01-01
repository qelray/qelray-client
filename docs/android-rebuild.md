# Rebuild the unsigned Android APK

Use a fresh Linux directory, Bash, Python 3.11 or newer, Go 1.26.12, .NET SDK 10.0.405 with Android workload 36.1.2 and .NET runtime packs 10.0.16. Install Android platform 36, Build Tools 36.0.0, a compatible JDK and GNU binutils. Put the Android build tools on PATH. The .NET packages are pinned in packages.lock.json. Restore them from a trusted source or prepopulate the NuGet cache. The two Go engines use the supplied Android-specific vendor trees.

Obtain the source ZIP digest from an independently verified release record. From the directory containing the archive, set SOURCE_SHA256 to that digest. Use a new, empty destination and keep caches outside the extracted directory.

```bash
set -euo pipefail
[[ "$SOURCE_SHA256" =~ ^[0-9a-f]{64}$ ]]
printf '%s  source.zip\n' "$SOURCE_SHA256" | sha256sum -c -
mkdir source
unzip -q source.zip -d source
cd source
export QELRAY_VENDOR_MANIFEST_SHA256="$(sha256sum SHA256SUMS | cut -d' ' -f1)"
bash qelray-client/src/clients/Ma.Vpn.Android/build.sh --unsigned
sha256sum qelray-client/src/clients/Ma.Vpn.Android/bin/Release/net10.0-android/app.qelray.android.apk
```

Compare unsigned APKs built with the same tool versions. Alignment and release signing change the digest. The build derives the generated resource designer identifier from its contents and fixes ZIP timestamps at 1980-01-01 UTC before signing.

The application and engine revisions are in revisions.json. The source bundle preserves the selected upstream files without editing them. It generates vendor/modules.txt for each engine. See upstream/ for retained notices and THIRD-PARTY-NOTICES.txt for the license texts. The source-input inventory in sbom.json includes build dependencies. Hashes for Go modules identify their complete originals, while SHA256SUMS covers the selected files.

## Source layout

The archive contains sibling directories `qelray-client/` and `native/`.
Keep the supplied layout intact for verified builds. For a local checkout,
place the matching native sources alongside the client under `native/`
with `linux/` and `windows/engine/` inside it. The source archive and desktop
packaging tools also accept `--engine PATH` for a different input directory.
The archive always uses `native/` regardless of the input directory name.

## Public Suffix List

The MPL-2.0 list and the Go generator are in upstream/publicsuffix. To reproduce
the embedded data, run these commands from a fresh extracted source directory.
Use a separate working copy for this check.

```bash
set -euo pipefail
cd native/linux
export GOENV=off GOWORK=off GOTOOLCHAIN=local GOPROXY=off CGO_ENABLED=0
go build -mod=vendor -trimpath -o ../../upstream/publicsuffix/generate ../../upstream/publicsuffix/gen.go
cd ../../upstream/publicsuffix
mkdir data
./generate -url '' -version "publicsuffix.org's public_suffix_list.dat, git revision d6c92f1bbb7433e5db7b8405c25d4035fb8ff376 (2026-02-06T07:36:33Z)" < public_suffix_list.dat
for file in table.go data/text data/children data/nodes; do
    cmp "$file" "../../native/linux/vendor/golang.org/x/net/publicsuffix/$file"
done
```

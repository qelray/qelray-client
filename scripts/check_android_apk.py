"""Check a Release APK with Android build-tools and GNU readelf on PATH."""
import argparse
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile
import zipfile
import xml.etree.ElementTree as ET

from check_android_version import PACKAGE, PROJECT, validate

MACHINES = {"armeabi-v7a": "ARM", "arm64-v8a": "AArch64", "x86_64": "Advanced Micro Devices X86-64"}
PAGE_SIZE = 16 * 1024


def output(*command: str) -> str:
    return subprocess.check_output(command, text=True, timeout=60, env={**os.environ, "LC_ALL": "C"})


def check_archive(apk: Path, unsigned: bool, notices: Path | None = None) -> None:
    with apk.open("rb") as stream, zipfile.ZipFile(stream) as archive:
        names = archive.namelist()
        if len(names) != len(set(names)) or not {"AndroidManifest.xml", "classes.dex"} <= set(names):
            raise ValueError("duplicate APK entry or missing manifest or dex")
        if unsigned:
            # Failed verification alone cannot distinguish an unsigned APK from a broken signature.
            # The SDK writes contiguous local entries with no trailing data descriptor.
            # Refuse even a damaged signing block in the gap before the central directory.
            last = max(archive.infolist(), key=lambda item: item.header_offset)
            stream.seek(last.header_offset + 26)
            name_size, extra_size = struct.unpack("<HH", stream.read(4))
            end = stream.tell() + name_size + extra_size + last.compress_size
            signatures = r"META-INF/(?:MANIFEST\.MF|SIG-.*|[^/]+\.(?:SF|RSA|DSA|EC))"
            if end != archive.start_dir or any(
                    re.fullmatch(signatures, name, re.IGNORECASE) for name in names):
                raise ValueError("expected unsigned APK without signature metadata")
        if notices is not None:
            asset = "assets/THIRD-PARTY-NOTICES.txt"
            if asset not in names or not notices.stat().st_size or archive.read(asset) != notices.read_bytes():
                raise ValueError("missing or mismatched third-party notices")


def check_manifest(apk: str, tunnel: bool) -> None:
    project = ET.parse(PROJECT).getroot()
    validate(project, None, None)
    version = project.findtext(".//ApplicationDisplayVersion")
    code = int(project.findtext(".//ApplicationVersion"))
    manifest = output("aapt", "dump", "xmltree", apk, "AndroidManifest.xml")
    # Require the typed attributes of the root node, including their Android resource IDs.
    root = re.findall(r"^  E: manifest .*\n((?:    A: .*\n)+)", manifest, re.MULTILINE)
    if len(root) != 1 or len(re.findall(r"^    E: application ", manifest, re.MULTILINE)) != 1:
        raise ValueError("expected one Android manifest and application")
    expected = {
        "package": f'package="{PACKAGE}" (Raw: "{PACKAGE}")',
        "android:versionName": f'android:versionName(0x0101021c)="{version}" (Raw: "{version}")',
        "android:versionCode": f"android:versionCode(0x0101021b)=(type 0x10){code:#x}",
    }
    for key, value in expected.items():
        if [line[7:] for line in root[0].splitlines() if line.startswith("    A: " + key)] != [value]:
            raise ValueError(f"unexpected or ambiguous Android {key}")
    debug = [line for line in manifest.splitlines()
             if "A: android:debuggable" in line or "(0x0101000f)" in line]
    if debug and debug != ["      A: android:debuggable(0x0101000f)=(type 0x12)0x0"]:
        raise ValueError("debuggable or ambiguous APK")
    services = re.finditer(r"^      E: service .*(?:\n        .*)+", manifest, re.MULTILINE)
    vpn = [service.group() for service in services if '.DeviceVpn"' in service.group()]
    if not tunnel:
        if vpn or '"android.net.VpnService"' in manifest or '"android.permission.BIND_VPN_SERVICE"' in manifest:
            raise ValueError("opt-out APK still declares a VPN service")
        return
    if len(vpn) != 1 or any(vpn[0].count("\n        A: android:" + key + "(") != 1
                            for key in ("name", "permission", "exported")):
        raise ValueError("missing or ambiguous DeviceVpn service")
    if not all(re.search(pattern, vpn[0], re.MULTILINE) for pattern in (
        r'^        A: android:name\(0x01010003\)="[\w.]+\.DeviceVpn"',
        r'^        A: android:permission\(0x01010006\)="android\.permission\.BIND_VPN_SERVICE"',
        r'^        A: android:exported\(0x01010010\)=\(type 0x12\)0x0$',
        r'^        E: intent-filter .*\n          E: action .*\n            A: android:name\(0x01010003\)="android\.net\.VpnService"',
    )):
        raise ValueError("expected one non-exported DeviceVpn with VPN permission and intent filter")


def check_elf(path: Path, abi: str, name: str) -> int:
    headers = output("readelf", "-hlW", str(path))
    machine = re.search(r"Machine:\s+(.+)", headers)
    if not machine or machine[1].strip() != MACHINES[abi]:
        raise ValueError(f"{name}: incorrect ELF machine for {abi}")
    loads = [line.split() for line in headers.splitlines() if line.lstrip().startswith("LOAD ")]
    if not loads:
        raise ValueError(f"{name}: missing LOAD segments")
    if abi != "armeabi-v7a":
        for fields in loads:
            alignment = int(fields[-1], 16)
            if (alignment < PAGE_SIZE or alignment & (alignment - 1)
                    or (int(fields[2], 16) - int(fields[1], 16)) % PAGE_SIZE):
                raise ValueError(f"{name}: LOAD segment incompatible with 16 KiB pages")
    return len(loads)


def check_libraries(apk: str, tunnel: bool) -> None:
    with zipfile.ZipFile(apk) as archive, tempfile.TemporaryDirectory() as temp:
        libraries = [name for name in archive.namelist() if name.startswith("lib/") and name.endswith(".so")]
        if len(libraries) != len(set(libraries)) or {name.split("/")[1] for name in libraries} != MACHINES.keys():
            raise ValueError("duplicate native library or unexpected ABI set")
        path = Path(temp) / "library.so"
        for abi in MACHINES:
            names = [name for name in libraries if name.startswith(f"lib/{abi}/")]
            for lib in ("libmavpn.so", "libSkiaSharp.so", "libmavpntun.so"):
                expected = tunnel or lib != "libmavpntun.so"
                if (f"lib/{abi}/{lib}" in names) != expected:
                    raise ValueError(f"{abi}: expected {lib} to be {'present' if expected else 'absent'}")
            count = 0
            for name in names:
                path.write_bytes(archive.read(name))
                count += check_elf(path, abi, name)
            print(f"{abi}: {len(names)} libraries, {count} LOAD segments")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("apk")
    parser.add_argument("--without-tunnel", action="store_true", help="expect an explicit tunnel opt-out")
    parser.add_argument("--unsigned", action="store_true", help="inspect before alignment and signing")
    args = parser.parse_args()
    try:
        check_archive(Path(args.apk), args.unsigned)
        if not args.unsigned:
            output("apksigner", "verify", args.apk)
            output("zipalign", "-c", "-P", "16", "4", args.apk)
        check_manifest(args.apk, not args.without_tunnel)
        check_libraries(args.apk, not args.without_tunnel)
    except (ValueError, OSError, subprocess.SubprocessError, zipfile.BadZipFile, ET.ParseError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()

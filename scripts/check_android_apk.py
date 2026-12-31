"""Check the signed Release APK with Android build-tools and GNU readelf on PATH."""
import argparse
import os
from pathlib import Path
import re
import subprocess
import tempfile
import zipfile

from check_android_version import PACKAGE

MACHINES = {"armeabi-v7a": "ARM", "arm64-v8a": "AArch64", "x86_64": "Advanced Micro Devices X86-64"}
PAGE_SIZE = 16 * 1024


def output(*command: str) -> str:
    return subprocess.check_output(command, text=True, env={**os.environ, "LC_ALL": "C"})


def check_manifest(apk: str, tunnel: bool) -> None:
    manifest = output("aapt", "dump", "xmltree", apk, "AndroidManifest.xml")
    if f'A: package="{PACKAGE}"' not in manifest:
        raise ValueError("unexpected Android package")
    services = re.finditer(r"^( *)E: service .*(?:\n\1  .*)+", manifest, re.MULTILINE)
    vpn = [service.group() for service in services if '.DeviceVpn"' in service.group()]
    if not tunnel:
        if vpn or '"android.net.VpnService"' in manifest or '"android.permission.BIND_VPN_SERVICE"' in manifest:
            raise ValueError("opt-out APK still declares a VPN service")
        return
    if len(vpn) != 1 or not all(re.search(pattern, vpn[0]) for pattern in (
        r'android:permission\(\w+\)="android\.permission\.BIND_VPN_SERVICE"',
        r'android:exported\(\w+\)=\(type 0x12\)0x0\b',
        r'E: action .*\n +A: android:name\(\w+\)="android\.net\.VpnService"',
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
    args = parser.parse_args()
    try:
        subprocess.run(["apksigner", "verify", args.apk], check=True)
        subprocess.run(["zipalign", "-c", "-P", "16", "4", args.apk], check=True)
        check_manifest(args.apk, not args.without_tunnel)
        check_libraries(args.apk, not args.without_tunnel)
    except (ValueError, OSError, subprocess.CalledProcessError, zipfile.BadZipFile) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()

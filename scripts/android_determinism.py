"""Normalize the unsigned .NET Android release before assembly bundling and signing."""
import argparse
import hashlib
import os
from pathlib import Path
import shutil
import struct
import tempfile
import uuid
import zipfile

from check_android_apk import check_archive

DESIGNER = "_Microsoft.Android.Resource.Designer.dll"


def require(value):
    if not value:
        raise ValueError("unexpected Android SDK resource designer or package format")


def normalize_designer(data):
    """Only the unsigned PE32 designer emitted by the pinned Android workload."""
    raw = bytearray(data)
    pe = struct.unpack_from("<I", raw, 60)[0]
    opt = pe + 24
    require(raw[:2] == b"MZ" and raw[pe:pe+4] == b"PE\0\0" and raw[opt:opt+2] == b"\x0b\x01")
    require(not any(raw[opt+128:opt+136]) and not any(raw[opt+64:opt+68]))  # Authenticode, checksum
    sections = opt + struct.unpack_from("<H", raw, pe+20)[0]

    def offset(rva, size):
        for i in range(struct.unpack_from("<H", raw, pe+6)[0]):
            start, length, pos = struct.unpack_from("<III", raw, sections+40*i+12)
            if start <= rva and rva+size <= start+length and pos+length <= len(raw):
                return pos + rva-start
        raise ValueError("invalid designer section")

    cli = offset(*struct.unpack_from("<II", raw, opt+208))
    require(not (raw[cli+16] & 8))  # COMIMAGE_FLAGS_STRONGNAMESIGNED
    signature, length = struct.unpack_from("<II", raw, cli+32)
    if length:  # Cecil reserves a zero-filled delay-signing slot.
        slot = offset(signature, length)
        require(not any(raw[slot:slot+length]))
    root = offset(*struct.unpack_from("<II", raw, cli+8))
    require(raw[root:root+4] == b"BSJB")
    cursor = root + 16 + struct.unpack_from("<I", raw, root+12)[0]
    count = struct.unpack_from("<H", raw, cursor+2)[0]
    cursor += 4
    guids = []
    for _ in range(count):
        relative, size = struct.unpack_from("<II", raw, cursor)
        end = raw.index(0, cursor+8, cursor+40)
        if raw[cursor+8:end] == b"#GUID":
            require(size == 16 and root+relative+size <= len(raw))
            guids.append(root+relative)
        cursor = (end+4) & ~3
    require(len(guids) == 1 and guids[0] >= cursor)
    # The designer has exactly one GUID (Module.Mvid). Derive it from all other bytes.
    guid = guids[0]
    raw[pe+8:pe+12] = bytes(4)
    raw[guid:guid+16] = bytes(16)
    raw[guid:guid+16] = uuid.UUID(bytes=hashlib.sha256(raw).digest()[:16], version=4).bytes_le
    return raw


def normalize_apk(path):
    # zipalign runs later, before offline signing. Never repack a signed APK.
    check_archive(path, True)
    with tempfile.TemporaryDirectory(dir=path.parent) as temp:
        out = Path(temp) / "normalized.apk"
        with zipfile.ZipFile(path) as source, zipfile.ZipFile(out, "x") as dest:
            for name in sorted(source.namelist()):
                entry = source.getinfo(name)
                require(not entry.is_dir() and entry.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED))
                info = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
                info.create_system = 3
                info.external_attr = 0o100644 << 16
                info.compress_type = entry.compress_type
                with source.open(entry) as src, dest.open(info, "w") as dst:
                    shutil.copyfileobj(src, dst)
        check_archive(out, True)
        os.replace(out, path)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kind", choices=("designer", "apk"))
    parser.add_argument("path", type=Path)
    args = parser.parse_args()
    require(args.path.is_file() and not args.path.is_symlink())
    if args.kind == "designer":
        require(args.path.name == DESIGNER)
        content = args.path.read_bytes()
        stable = normalize_designer(content)
        if stable != content:
            args.path.write_bytes(stable)
    else:
        normalize_apk(args.path)

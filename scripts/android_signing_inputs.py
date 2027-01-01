"""Stage reviewed native inputs from the private engine build without cross-repo credentials."""
import argparse
import hashlib
from pathlib import Path
import re
import zipfile

PROJECT = Path("src/clients/Ma.Vpn.Android")
NOTICES = "THIRD-PARTY-NOTICES.txt"
LIBS = [f"{abi}/{name}.so" for abi in ("armeabi-v7a", "arm64-v8a", "x86_64")
        for name in ("libmavpn", "libmavpntun")]


def pack(archive, engine, notices):
    with zipfile.ZipFile(archive, "x") as output:
        for name in LIBS + [NOTICES]:
            source = notices if name == NOTICES else engine / name
            output.writestr(zipfile.ZipInfo(name), source.read_bytes())


def stage(archive, expected, engine, notices):
    if not re.fullmatch("[0-9a-f]{64}", expected):
        raise ValueError("invalid input pin")
    with archive.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != expected:
            raise ValueError("unexpected signing inputs")
        with zipfile.ZipFile(stream) as inputs:
            if sorted(inputs.namelist()) != sorted(LIBS + [NOTICES]):
                raise ValueError("unexpected files in signing inputs")
            for name in LIBS + [NOTICES]:
                info = inputs.getinfo(name)
                if not 0 < info.file_size <= 128 * 1024 * 1024 or info.compress_type != zipfile.ZIP_STORED:
                    raise ValueError("invalid signing input")
                target = notices if name == NOTICES else engine / name
                target.parent.mkdir(parents=True, exist_ok=True)
                with target.open("xb") as out:
                    out.write(inputs.read(name))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("notices", type=Path)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--pack-from", type=Path)
    mode.add_argument("--sha256")
    args = parser.parse_args()
    if args.pack_from:
        pack(args.archive, args.pack_from, args.notices)
    else:
        stage(args.archive, args.sha256, PROJECT / "obj/engine", args.notices)

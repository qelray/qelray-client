"""Align, sign and verify an Android release offline. Supply credentials only to sign."""
import argparse
import hashlib
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
import xml.etree.ElementTree as ET
import zipfile

from check_android_apk import check_archive, check_libraries, check_manifest
from check_android_version import PROJECT, validate


def run(*command: str | Path) -> str:
    # Do not echo the signing command, tool diagnostics, or prompts on failure.
    try:
        result = subprocess.run(command, check=True, capture_output=True, stdin=subprocess.DEVNULL,
                                text=True, timeout=120, env={**os.environ, "LC_ALL": "C"})
    except (OSError, subprocess.SubprocessError) as error:
        raise ValueError(f"{command[0]} failed") from error
    return result.stdout


def check_signer(report: str, expected: str) -> None:
    signers = re.findall(r"^Number of signers: (.*)$", report, re.MULTILINE)
    fingerprints = re.findall(r"^Signer #(\d+) certificate SHA-256 digest: (.*)$", report, re.MULTILINE)
    if signers != ["1"] or fingerprints != [("1", expected)]:
        raise ValueError("expected one signer with the pinned SHA-256 certificate")
    if "Verified using v3 scheme (APK Signature Scheme v3): true" not in report.splitlines():
        raise ValueError("APK Signature Scheme v3 required")


def inspect(apk: Path, unsigned: bool, notices: Path) -> None:
    check_archive(apk, unsigned, notices)
    check_manifest(str(apk), True)
    check_libraries(str(apk), True)


def verify(apk: Path, certificate: str, notices: Path) -> None:
    report = run("apksigner", "verify", "--verbose", "--print-certs", "--Werr", apk)
    check_signer(report, certificate)
    run("zipalign", "-c", "-P", "16", "4", apk)
    inspect(apk, False, notices)


def checksum(apk: Path, name: str) -> bytes:
    digest = hashlib.sha256()
    with apk.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return f"{digest.hexdigest()}  {name}\n".encode()


def protected(path: Path) -> Path:
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077
            or not info.st_size or path.resolve().is_relative_to(PROJECT.parents[3])):
        raise ValueError("use a private owner-only credential file outside the source tree")
    return path.resolve()


def sign(args: argparse.Namespace, sidecar: Path) -> None:
    if any(os.path.lexists(path) for path in (args.output, sidecar)):
        raise ValueError("output APK or checksum already exists")
    store = protected(args.keystore)
    store_pass = protected(args.store_pass_file)
    key_pass = protected(args.key_pass_file)
    with tempfile.TemporaryDirectory(dir=args.output.parent) as directory:
        stage = Path(directory)
        unsigned, aligned, signed = stage / "unsigned.apk", stage / "aligned.apk", stage / "signed.apk"
        shutil.copyfile(args.apk, unsigned)
        inspect(unsigned, True, args.notices)
        run("zipalign", "-P", "16", "4", unsigned, aligned)
        # Check the alias before giving the signer any APK to sign.
        cert = stage / "cert.der"
        run("keytool", "-exportcert", "-alias", args.alias, "-keystore", store,
            "-storepass:file", store_pass, "-file", cert)
        if hashlib.sha256(cert.read_bytes()).hexdigest() != args.certificate_sha256:
            raise ValueError("keystore certificate does not match the pinned SHA-256 certificate")
        command = ["apksigner", "sign", "--ks", store, "--ks-key-alias", args.alias,
                   "--ks-pass", f"file:{store_pass}", "--v4-signing-enabled", "false"]
        # apksigner consumes successive lines when both options point to the same file.
        if key_pass != store_pass:
            command += ["--key-pass", f"file:{key_pass}"]
        run(*command, "--out", signed, aligned)
        verify(signed, args.certificate_sha256, args.notices)
        staged_checksum = stage / "checksum"
        staged_checksum.write_bytes(checksum(signed, args.output.name))
        # Link the final APK last, and never replace an existing file or symlink.
        os.link(staged_checksum, sidecar)
        try:
            os.link(signed, args.output)
        except BaseException:
            sidecar.unlink()
            raise


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("sign", "verify"):
        sub = commands.add_parser(name, allow_abbrev=False)
        sub.add_argument("apk", type=Path)
        sub.add_argument("--tag", required=True)
        sub.add_argument("--previous-code", required=True)
        sub.add_argument("--certificate-sha256", required=True, type=str.lower)
        sub.add_argument("--notices", type=Path, required=True, help="require this exact third-party notices asset")
        if name == "sign":
            sub.add_argument("output", type=Path)
            sub.add_argument("--keystore", type=Path, required=True)
            sub.add_argument("--alias", required=True)
            sub.add_argument("--store-pass-file", type=Path, required=True)
            sub.add_argument("--key-pass-file", type=Path, required=True)
    args = parser.parse_args()
    try:
        validate(ET.parse(PROJECT).getroot(), args.tag, args.previous_code)
        if not re.fullmatch("[0-9a-f]{64}", args.certificate_sha256):
            raise ValueError("expected a 64-digit SHA-256 certificate fingerprint")
        if args.apk.is_symlink() or not args.apk.is_file():
            raise ValueError("expected a regular input APK")
        output = args.output if args.command == "sign" else args.apk
        if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]*\.apk", output.name):
            raise ValueError("expected a simple .apk file name")
        sidecar = output.with_name(output.name + ".sha256")
        if args.command == "sign":
            sign(args, sidecar)
        else:
            if sidecar.is_symlink() or sidecar.read_bytes() != checksum(output, output.name):
                raise ValueError("APK checksum mismatch")
            verify(output.resolve(), args.certificate_sha256, args.notices)
        print("Verified Android release signature, alignment, package, version and native libraries.")
    except (ValueError, OSError, subprocess.SubprocessError, ET.ParseError, zipfile.BadZipFile) as error:
        parser.error(str(error) if isinstance(error, ValueError) else "Android release check failed")


if __name__ == "__main__":
    main()

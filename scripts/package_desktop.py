"""Build a self-contained, unsigned desktop candidate with a pinned engine."""
import argparse
import hashlib
import os
from pathlib import Path
import re
import subprocess
import tempfile

CLIENT = Path(__file__).resolve().parents[1]
DESKTOP = CLIENT / "src/clients/Ma.Vpn.Desktop"
PROJECT = DESKTOP / "Ma.Vpn.Desktop.csproj"
TARGETS = ("linux-x64", "linux-arm64", "win-x64", "win-x86", "win-arm64", "osx-x64", "osx-arm64")


def pin(source, pattern):
    matches = re.findall(pattern, (DESKTOP / source).read_text(encoding="utf8"))
    if len(matches) != 1:
        raise ValueError("Invalid or ambiguous pin")
    return matches[0]


def expected(rid):
    if rid not in TARGETS:
        raise ValueError("Unsupported target")
    return pin("EnginePins.cs", rf'"{re.escape(rid)}" => "([0-9a-f]{{64}})"')


def check(path, digest):
    if path.is_symlink() or not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest() != digest:
        raise ValueError("Missing or mismatched executable")


def run(*args, cwd=CLIENT, env=None):
    subprocess.run(args, cwd=cwd, env=env, check=True, timeout=600)


def build_engine(engine, rid, stage):
    system, cpu = rid.split("-")
    goos = {"osx": "darwin", "win": "windows", "linux": "linux"}[system]
    env = dict(os.environ, GOOS=goos, GOARCH={"x64": "amd64", "arm64": "arm64", "x86": "386"}[cpu],
               GOWORK="off", GOTOOLCHAIN="local", CGO_ENABLED="0", GOFLAGS="", GOENV="off",
               GOAMD64="v1", GOARM64="v8.0", GO386="sse2")
    root = engine / ("linux" if system == "linux" else "windows/engine")
    version = subprocess.check_output(["go", "env", "GOVERSION"], cwd=root, env=env, timeout=30).strip()
    if version != b"go1.26.12":
        raise ValueError("Expected Go 1.26.12")
    run("go", "mod", "download", cwd=root, env=env)
    run("go", "mod", "verify", cwd=root, env=env)
    command = ["go", "build", "-mod=readonly", "-buildvcs=false", "-trimpath"]
    binary = stage / ("mavpn.exe" if system == "win" else "mavpn")
    flags = "-s -w" if system == "win" else "-s -w -buildid="
    run(*command, "-tags=with_utls", "-ldflags=" + flags, "-o", binary, ".", cwd=root, env=env)
    check(binary, expected(rid))
    if rid == "win-x64":
        helper = stage / "mavpn-system-proxy.exe"
        run(*command, "-ldflags=-s -w -buildid=", "-o", helper, "./cmd/system-proxy-adapter", cwd=root, env=env)
        check(helper, pin("WindowsHttpProxyAdapter.cs", r'ExpectedSha256\s*=\s*"([0-9a-f]{64})"'))


def publish_client(rid, stage):
    lock = "packages.lock.json" if rid == "linux-x64" else f"packages.{rid}.lock.json"
    common = [PROJECT, "-r", rid, "-p:NuGetLockFilePath=" + str(DESKTOP / lock),
              "-p:NuGetAudit=true", "-p:NuGetAuditMode=all", "-p:NuGetAuditLevel=low"]
    run("dotnet", "restore", *common, "--locked-mode")
    run("dotnet", "publish", *common, "--no-restore", "--self-contained", "true", "-c", "Release", "-o", stage)
    app = stage / ("Ma.Vpn.Desktop.exe" if rid.startswith("win-") else "Ma.Vpn.Desktop")
    if not app.is_file() or app.is_symlink():
        raise ValueError("Missing apphost")


def package(rid, engine, output):
    if os.path.lexists(output):
        raise FileExistsError("Choose a new output directory")
    with tempfile.TemporaryDirectory(dir=output.parent) as scratch:
        stage = Path(scratch) / "package"
        stage.mkdir()
        publish_client(rid, stage)
        build_engine(engine, rid, stage)
        if os.path.lexists(output):
            raise FileExistsError("Output already exists")
        stage.rename(output)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rid", choices=TARGETS)
    parser.add_argument("output", type=Path)
    parser.add_argument("--engine", type=Path, default=CLIENT.parent / "qelray-engine")
    args = parser.parse_args()
    package(args.rid, args.engine.resolve(strict=True), args.output.absolute())

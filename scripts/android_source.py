"""Build a deterministic, private Android source review ZIP from two exact Git trees."""
import argparse
import base64
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import tempfile
import zipfile

from android_licenses import ENGINES, sbom
from android_vendor import NATIVE_DIR, include, index_modules, manifest, select_engine, suffix_sources

CLIENT = Path(__file__).resolve().parents[1]
CLIENT_PATHS = """
Directory.Build.props Directory.Packages.props global.json
docs/android-rebuild.md scripts/android_source.py scripts/check_android_apk.py scripts/check_android_version.py
scripts/android_licenses.py scripts/sign_android.py scripts/android_vendor.py scripts/android_determinism.py
scripts/licenses/tun_offload_linux.go.txt scripts/licenses/stack_gvisor_tcpbuf_default.go.txt
""".split()
ANDROID = "src/clients/Ma.Vpn.Android/"
SHARED = "src/clients/Ma.Vpn.Shared/"
CLIENT_PATHS += [ANDROID + item for item in """
AndroidEngine.cs AndroidLeaseRetry.cs AndroidRouting.cs App.axaml App.axaml.cs DeviceVpn.cs
Ma.Vpn.Android.csproj MainActivity.cs MainView.axaml MainView.axaml.cs MainView.Notices.cs
ManagedConnection.cs ManagedEngine.cs Properties/AndroidManifest.xml
Resources/drawable/mavpn.png Resources/values/styles.xml TelegramLogin.cs
build-tun.sh build.sh packages.lock.json
""".split()]
CLIENT_PATHS += [SHARED + item for item in """
App.cs Client.props Core/ManagedLease.cs Core/ManagedReconnectPolicy.cs Core/NoticePages.cs
Core/PanelLink.cs Core/UpstreamProxy.cs CustomerSession.cs EnrollmentForm.axaml
EnrollmentForm.axaml.cs Infrastructure/ManagedDeviceSession.cs ProxyAccess.cs
SubscriptionUsage.cs SubscriptionView.axaml SubscriptionView.axaml.cs Theme/ClientPalette.axaml
Theme/ClientStyles.axaml UpgradeOffer.cs
""".split()]
ENGINE_PATHS = """
linux/go.mod linux/go.sum linux/android_pilot.go linux/managed_deadline.go linux/profile.go
linux/hybrid.go linux/upstream.go linux/internal/dnsprobe/reply.go
linux/internal/tunforward/forward.go linux/internal/tunforward/gvisor_linux.go
""".split()
ENGINE_PATHS += ["windows/engine/" + item for item in """
go.mod go.sum endpoint_observation.go main.go managed_budget.go managed_clock_linux.go
managed_controller.go managed_endpoint.go selected_app_main.go internal/managedbroker/broker.go
internal/managedbroker/frame.go
""".split()]


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def git(repo, *args):
    return subprocess.check_output(["git", "-C", repo, "--no-replace-objects", *args],
                                   stderr=subprocess.DEVNULL, timeout=30)


def tree(repo, revision, paths):
    require(re.fullmatch("[0-9a-f]{64}", revision), "full SHA-256 commit required")
    require(git(repo, "rev-parse", "--show-object-format").strip() == b"sha256" and
            git(repo, "cat-file", "-t", revision).strip() == b"commit", "unexpected object")
    entries = {}
    for record in git(repo, "ls-tree", "-rz", revision).split(b"\0")[:-1]:
        meta, name = record.split(b"\t", 1)
        name = name.decode()
        if name not in paths:
            require(not name.startswith((ANDROID, SHARED)), "unreviewed Android or shared input")
            continue
        mode, kind, oid = meta.decode().split()
        require(kind == "blob" and mode in {"100644", "100755"}, "unsafe tree entry")
        data = git(repo, "cat-file", "blob", oid)
        require(hashlib.sha256(b"blob %d\0" % len(data) + data).hexdigest() == oid, "source drift")
        entries[name] = data
    require(len(entries) == len(paths), "incomplete reviewed source set")
    return entries


def go_hash(zipped, prefix):
    h = hashlib.sha256()
    with zipfile.ZipFile(io.BytesIO(zipped)) as archive:
        names = archive.namelist()
        require(names and len(names) == len(set(names)), "invalid module ZIP")
        for name in sorted(names):
            item = archive.getinfo(name)
            require(name.startswith(prefix + "/") and ".." not in PurePosixPath(name).parts and
                    not any(c in name for c in "\n\r\\") and not stat.S_ISLNK(item.external_attr >> 16),
                    "unsafe module path")
            h.update(f"{hashlib.sha256(archive.read(name)).hexdigest()}  {name}\n".encode())
    return "h1:" + base64.b64encode(h.digest()).decode()


def escape(value):
    return re.sub("[A-Z]", lambda m: "!" + m[0].lower(), value)


def module_inputs(report, engine, cache):
    expected = {}
    for item in report["go"]:
        name, version = item["name"], item["version"]
        require(re.fullmatch(r"[a-zA-Z0-9._~-]+(?:/[a-zA-Z0-9._~-]+)*", name)
                and not {".", ".."}.intersection(name.split("/"))
                and re.fullmatch(r"v[0-9][a-zA-Z0-9.+~-]*", version), "invalid module")
        require(name not in expected and item["engines"], "ambiguous module selection")
        expected[name] = version
        for key in item["engines"]:
            path = {"proxy": "windows/engine/go.sum", "tunnel": "linux/go.sum"}[key]
            line = f'{name} {version} {item["sum"]}'
            require(line in engine[path].decode().splitlines(), "module absent from go.sum")
        key = f"{escape(name)}/@v/{escape(version)}"
        path = cache / "cache/download" / (key + ".zip")
        require(path.resolve(strict=True).is_relative_to(cache.resolve()), "module path escaped cache")
        data = path.read_bytes()
        require(go_hash(data, name + "@" + version) == item["sum"], "module checksum mismatch")
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            mod = name + "@" + version + "/go.mod"
            if mod in archive.namelist():
                module = archive.read(mod)
            else:
                module = path.with_suffix(".mod").read_bytes()
        mod_hash = hashlib.sha256((hashlib.sha256(module).hexdigest() + "  go.mod\n").encode()).digest()
        mod_line = f"{name} {version}/go.mod h1:" + base64.b64encode(mod_hash).decode()
        require(any(mod_line in engine[p].decode().splitlines() for p in ("windows/engine/go.sum", "linux/go.sum")),
                "unverified module definition")
        yield "go-proxy/" + key + ".zip", data
        yield "go-proxy/" + key + ".mod", module
        yield "go-proxy/" + key + ".info", json.dumps({"Version": version}).encode()
    require(expected, "empty module selection")
    # go mod verify resolves the graph even for modules not linked into the APK.
    definitions = {line for p in ("windows/engine/go.sum", "linux/go.sum")
                   for line in engine[p].decode().splitlines() if "/go.mod " in line}
    for line in sorted(definitions):
        name, ver, digest = line.split()
        version = ver.removesuffix("/go.mod")
        if expected.get(name) == version:
            continue
        key = f"{escape(name)}/@v/{escape(version)}"
        require(not key.startswith("/") and ".." not in key.split("/") and "\\" not in key,
                "unsafe module definition")
        path = cache / "cache/download" / (key + ".mod")
        require(path.resolve(strict=True).is_relative_to(cache.resolve()), "definition escaped cache")
        data = path.read_bytes()
        check = hashlib.sha256((hashlib.sha256(data).hexdigest() + "  go.mod\n").encode()).digest()
        require("h1:" + base64.b64encode(check).decode() == digest, "module definition mismatch")
        yield "go-proxy/" + key + ".mod", data
        yield "go-proxy/" + key + ".info", json.dumps({"Version": version}).encode()


def add(archive, name, data):
    entry = zipfile.ZipInfo(name)
    entry.create_system = 3
    entry.external_attr = (0o100755 if name.endswith(".sh") else 0o100644) << 16
    entry.compress_type = zipfile.ZIP_STORED if name.endswith(".zip") else zipfile.ZIP_DEFLATED
    archive.writestr(entry, data)


def compare_build(info, expected, arch, system, tunnel):
    settings = {i["Key"]: i["Value"] for i in info["Settings"]}
    require(info["GoVersion"] == "go1.26.12" and settings["GOARCH"] == arch
            and settings["GOOS"] == system and settings["CGO_ENABLED"] == "0"
            and settings["-trimpath"] == "true", "unexpected engine build")
    deps = list(info["Deps"])
    if tunnel:
        deps.remove({"Path": "mavpn/linux", "Version": "(devel)"})
    else:
        require(info["Main"]["Path"] == "mavpn/linux", "unexpected proxy module")
    require(expected and len(deps) == len(expected) and all("Replace" not in i for i in deps)
            and {(i["Path"], i["Version"], i["Sum"]) for i in deps} == expected,
            "linked modules differ from reviewed dependencies")


def check_engines(apk, report):
    platforms = {"arm64-v8a": ("arm64", "android"), "armeabi-v7a": ("arm", "linux"),
                 "x86_64": ("amd64", "linux")}
    with zipfile.ZipFile(apk) as package, tempfile.TemporaryDirectory() as work:
        binary = Path(work) / "engine"
        for abi, (arch, system) in platforms.items():
            for role, filename in (("proxy", "libmavpn.so"), ("tunnel", "libmavpntun.so")):
                name = f"lib/{abi}/{filename}"
                require(package.namelist().count(name) == 1, "missing or ambiguous engine")
                binary.write_bytes(package.read(name))
                info = json.loads(subprocess.check_output(["go", "version", "-m", "-json", binary],
                                  stderr=subprocess.DEVNULL, timeout=30))
                expected = {(i["name"], i["version"], i["sum"]) for i in report["go"]
                            if role in i["engines"] and abi in i["targets"]}
                compare_build(info, expected, arch, system, role == "tunnel")


def create(args):
    client = tree(args.client, args.client_commit, CLIENT_PATHS)
    engine = tree(args.engine, args.engine_commit, ENGINE_PATHS)
    report = json.loads((args.review / "review.json").read_bytes())
    require(report["scope"] == "android-source-inputs" and report["schema"] == 1,
            "expected Android dependency evidence")
    require(report["distributionApproved"] is False and
            hashlib.sha256(client[ANDROID + "packages.lock.json"]).hexdigest() == report["lockSha256"]
            and all(hashlib.sha256(client[ANDROID + path]).hexdigest() == report["buildScripts"][path]
                    for path in ("build.sh", "build-tun.sh")), "stale dependency review")
    notices = (args.review / "THIRD-PARTY-NOTICES.txt").read_bytes()
    require(notices.strip() and hashlib.sha256(notices).hexdigest() == report["noticesSha256"],
            "stale notices")
    inventory = sbom(report)
    require(inventory == json.loads((args.review / "sbom.json").read_bytes()), "stale inventory")
    require(bool(args.apk) != args.android_only, "choose APK audit or Android source-only build")
    if args.apk:
        check_engines(args.apk, report)
    versions = {"client": args.client_commit, "engine": args.engine_commit}
    with tempfile.TemporaryDirectory(dir=args.output.parent) as work:
        path = Path(work) / "source.zip"
        files = {"revisions.json": json.dumps(versions, sort_keys=True).encode(),
                 "THIRD-PARTY-NOTICES.txt": notices,
                 "sbom.json": (json.dumps(inventory, indent=2, sort_keys=True) + "\n").encode()}
        for project, entries in (("qelray-client", client), (NATIVE_DIR, engine)):
            for name, data in entries.items():
                include(files, project + "/" + name, data)
        inputs = module_inputs(report, engine, args.go_cache)
        if args.android_only:
            cache = args.go_cache.resolve()
            require(Path(os.environ["GOMODCACHE"]).resolve() == cache, "wrong module cache")
            modules = index_modules(report, inputs, files)
            suffix_sources(files, modules, args.public_suffix_list)
            # Never query packages from a mutable checkout. Use the exact selected Git blobs.
            for name, data in engine.items():
                target = Path(work).resolve() / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(data)
            for role, (sub, _, _) in ENGINES.items():
                select_engine(Path(work).resolve() / sub, role, modules, report, files)
            files["SHA256SUMS"] = manifest(files)
        else:
            files.update(inputs)
        with zipfile.ZipFile(path, "x") as archive:
            for name, data in sorted(files.items()):
                add(archive, name, data)
        os.link(path, args.output)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--client", type=Path, default=CLIENT)
    parser.add_argument("--engine", type=Path, default=CLIENT.parent / NATIVE_DIR)
    for project in ("client", "engine"):
        parser.add_argument("--" + project + "-commit", required=True)
    parser.add_argument("--public-suffix-list", type=Path, help="pinned public_suffix_list.dat for --android-only")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--apk", type=Path, help="audit original module-mode APK and retain full private cache")
    mode.add_argument("--android-only", action="store_true", help="stage verified Android sources before building")
    for option in ("review", "go-cache", "output"):
        parser.add_argument("--" + option, required=True, type=Path)
    os.umask(0o077)
    try:
        create(parser.parse_args())
    except (ValueError, KeyError, TypeError, OSError, zipfile.BadZipFile, subprocess.SubprocessError):
        parser.exit(1, "Source review blocked. Check revisions, inputs and module checksums.\n")
    print("Private source candidate created. Rebuild and rights review required.")

"""Collect private Android source dependency evidence from trusted, restored local inputs.

A successful run means the inputs were read and checked. Review gaps, verify the
signed APK separately and obtain approval before distributing any artifacts.
"""
import argparse
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import re
import struct
import subprocess
from urllib.parse import quote
import xml.etree.ElementTree as ET
import zipfile


TARGETS = {"armeabi-v7a": ("linux", "arm"), "arm64-v8a": ("android", "arm64"),
           "x86_64": ("linux", "amd64")}
ENGINES = {
    "proxy": ("windows/engine", "with_utls", ["."]),
    "tunnel": ("linux", "with_utls,with_gvisor,androidpilot",
               "android_pilot.go managed_deadline.go profile.go hybrid.go upstream.go".split()),
}
NOTICE = re.compile(r"(?:licen[cs]e|unlicense|copying|copyright|patents|authors|notice[s]?|"
                    r"third[-_]party[-_]notice[s]?|ofl)(?:[.-].*)?", re.I)
GPL3 = {"3972dc9744f6499f0f9b2dbf76696f2ae7ad8af9b23dde66d6af86c9dfb36986",
        "8ceb4b9ee5adedde47b31e975c1d90c73ad27b6b165a1dcd80c7c545eb65b903"}
# These labels identify reviewed root texts only. Nested terms may differ.
ROOT_TERMS = {
    "650d5e3b99a446fb38e820fa87a49562e0c79eab868fff58618ac487a58e554c":
        "GPL-3.0-or-later with additional naming and association terms",
    "2f02b7486bcfa90d115c71a20437f3906b6fd5bef81c5dc0efd341399e89d0fd": "GPL-3.0-or-later",
    "ba36895caa0717b51eacc64ad50ef0b399482e1b82b93cfcdd065307409b3d9d": "MPL-2.0",
}
# Upstream MIT texts indexed by package release. The MicroCom manifest omits
# the source revision, so retain that provenance gap even with its release text.
UPSTREAM = {
    "Avalonia-MIT.txt": (
        "AvaloniaUI/Avalonia/33b76110c35c1e5843fecb309f56f995bd4b0c14/licence.md",
        "213814d306090074d234d760239ff0f67eb9b8d20eefb4d5631bb39dbe0b769b", "11.3.24",
        {"Avalonia", "Avalonia.Android", "Avalonia.Fonts.Inter", "Avalonia.Remote.Protocol",
         "Avalonia.Skia", "Avalonia.Themes.Fluent"}),
    "BuildServices-MIT.txt": (
        "AvaloniaUI/Avalonia.BuildServices/777f975b0a0cecf0311273711d56697212c558c0/LICENSE",
        "94162c40c663bd96ec1b870e6aba6ef0a43f44c9eb500807e7965e7078f6dc47", "11.3.2",
        {"Avalonia.BuildServices"}),
    "dotnet-MIT.txt": (
        "dotnet/dotnet/70751fcf866e05a69b085a8d9e233b5da81aef80/LICENSE.TXT",
        "ae48df11a335dc1a615f4f938b69cba73bcf4485c4f97af49b38efb0f216353b", "10.0.16",
        {"Microsoft.NET.ILLink.Tasks"}),
    "MicroCom-MIT.txt": (
        "kekekeks/MicroCom/7e773759cfc1012a5d080d4129c4718a662884b0/LICENSE",
        "6ee769c9ac4dac9abb16b98b1341e9528ff9f4ab685481410d3376d14148f3a9", "0.11.0",
        {"MicroCom.Runtime"}),
}
GAPS = [
    "Confirm rights, combined-work scope, corresponding source, modifications, installation "
    "information and source access for the GPL and MPL inputs. Review naming restrictions.",
    "Review nested and file-specific terms, copyrights, font terms, and native and Java assets.",
    "Authenticate package signatures and provenance. A content hash does not verify a signer.",
    "Reconcile the signed APK, Go build information, .NET and Android runtime packs, assets, "
    "assemblies, DEX and native libraries. Lock groups include build tools and other platforms.",
    "Verify complete offline notices, version-matched source delivery and recipient rebuild.",
]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def add_notice(texts, entry, filename, data):
    if not data.decode("utf-8-sig").strip() or b"\0" in data:
        raise ValueError(f"invalid notice text in {filename}")
    digest = sha(data)
    texts[digest] = data
    entry["notices"].append({"file": filename, "sha256": digest})


def notice_bundle(entries, texts):
    lines = ["Android source inputs | third-party notices | incomplete pending review\n",
             "Includes dependencies and nested materials that may be absent from the APK.\n"
             "These notices describe third-party terms. No project license is granted here.\n"]
    for entry in entries:
        lines.append(f"\n{entry['name']} {entry['version']}\n")
        for key in ("declared", "copyright", "rootTerms"):
            if entry.get(key):
                lines.append(f"  {key}  {entry[key]}\n")
        for notice in entry["notices"]:
            lines.append(f"  {notice['sha256']}  {notice['file']}\n")
        if not entry["notices"]:
            lines.append("  No license or notice text found in package.\n")
    result = bytearray("".join(lines).encode())
    for digest, data in sorted(texts.items()):
        result.extend(f"\n----- SHA-256 {digest} -----\n".encode() + data + b"\n")
    return result


def go(directory, *args, **target):
    env = dict(os.environ, GOENV="off", GOFLAGS="", GOWORK="off", GOTOOLCHAIN="local",
               GOPROXY="off", CGO_ENABLED="0", GOARM="7", **target)
    return subprocess.check_output(["go", *args], cwd=directory, env=env, text=True, timeout=180)


def selected(directory, tags, files):
    template = ('{{with .Module}}{{if not .Main}}{{if .Replace}}REPLACEMENT{{end}}'
                '{{.Path}}\t{{.Version}}\t{{.Sum}}\t{{.Dir}}{{end}}{{end}}')
    sums = set((directory / "go.sum").read_text().splitlines())
    go(directory, "mod", "verify")
    expected = None
    for abi, (system, arch) in TARGETS.items():
        lines = go(directory, "list", "-deps", "-mod=readonly", "-tags", tags, "-f", template,
                   *files, GOOS=system, GOARCH=arch)
        modules = {}
        for line in set(lines.splitlines()) - {""}:
            name, version, digest, root = line.split("\t")
            if (name.startswith("REPLACEMENT") or not root or not digest.startswith("h1:")
                    or f"{name} {version} {digest}" not in sums or name in modules):
                raise ValueError(f"ambiguous or unpinned Go module for {abi}: {name}")
            modules[name] = (version, digest, Path(root))
        if not modules or (expected is not None and modules != expected):
            raise ValueError(f"review changed Go dependency selection for {abi}")
        expected = modules
    return expected


# Source and supplemental notice digests for Android-selected sing-tun files.
# MIT terms from WireGuard/wireguard-go LICENSE and BSD terms from tailscale/tailscale LICENSE.
TUN_FILES = {
    "tun_offload_linux.go": (
        "e139e10f9614be93c41795b298545850c46acf82d20f986690ccc180454e29df",
        "4985d3702d23d823425b915626bdb5b2f65b8db1a6ea2d2c76a801c5abd00a75"),
    "stack_gvisor_tcpbuf_default.go": (
        "3f355daa293370a3f349fe7573b4533e2760e4ba150a1dd33d259f2025a4ee05",
        "d53fde610842b0d8133a3f0bae88f78de2e1ecf308b96e9d8af32250acbfd3e4"),
}


def tun_notices(root, entry, texts):
    for name, (source_hash, terms_hash) in TUN_FILES.items():
        if sha((root / name).read_bytes()) != source_hash:
            raise ValueError(f"review changed sing-tun source: {name}")
        path = Path(__file__).parent / "licenses" / (name + ".txt")
        terms = path.read_bytes()
        if sha(terms) != terms_hash:
            raise ValueError(f"review changed sing-tun terms: {name}")
        add_notice(texts, entry, "supplement/" + path.name, terms)


PSL_REVISION = "d6c92f1bbb7433e5db7b8405c25d4035fb8ff376"
PSL_SHA256 = "a5638281157e8c902b127a5376f9ea2d024bf2ee11524133a6a76cd1d14ee7be"


def suffix_notice(root, entry, texts):
    table = root / "publicsuffix/table.go"
    if sha(table.read_bytes()) != "00add19ece14eec90b1320a81dc2c680474e88255e08df82f2d942bcf414979a":
        raise ValueError("review changed Public Suffix List tables")
    notice = ("Public Suffix List data, generated by golang.org/x/net/publicsuffix.\n"
              "The list is under Mozilla Public License 2.0 (https://mozilla.org/MPL/2.0/).\n"
              f"Source: https://github.com/publicsuffix/list/blob/{PSL_REVISION}/public_suffix_list.dat\n"
              f"SHA-256: {PSL_SHA256}\n")
    add_notice(texts, entry, "supplement/Public-Suffix-List.txt", notice.encode())


def go_inputs(engine, texts, gaps):
    version = go(engine, "env", "GOVERSION").strip()
    if version != "go1.26.12":
        raise ValueError("unexpected Go toolchain")
    runtime = {"name": "Go", "version": version, "notices": []}
    goroot = Path(go(engine, "env", "GOROOT").strip())
    for filename in ("LICENSE", "PATENTS"):
        add_notice(texts, runtime, filename, (goroot / filename).read_bytes())
    entries = {}
    for kind, (folder, tags, files) in ENGINES.items():
        for name, (ver, digest, root) in sorted(selected(engine / folder, tags, files).items()):
            if name in entries:
                if (entries[name]["version"], entries[name]["sum"]) != (ver, digest):
                    raise ValueError(f"conflicting engine module: {name}")
                entries[name]["engines"].append(kind)
                continue
            entry = {"name": name, "version": ver, "sum": digest, "engines": [kind],
                     "targets": sorted(TARGETS), "notices": []}
            for path in sorted(root.rglob("*")):
                if path.is_file() and NOTICE.fullmatch(path.name):
                    add_notice(texts, entry, path.relative_to(root).as_posix(), path.read_bytes())
            licenses = [n for n in entry["notices"] if re.fullmatch(r"LICEN[CS]E(\.\w+)?", n["file"], re.I)]
            if len(licenses) != 1:
                gaps.append(f"{name} {ver} needs root license identification.")
            elif licenses[0]["sha256"] in ROOT_TERMS:
                entry["rootTerms"] = ROOT_TERMS[licenses[0]["sha256"]]
            if name == "github.com/sagernet/sing-tun":
                tun_notices(root, entry, texts)
            if name == "golang.org/x/net":
                suffix_notice(root, entry, texts)
            entries[name] = entry
    return runtime, [entries[name] for name in sorted(entries)]


def content_hash(archive, raw):
    """NuGet lock hash covers the unsigned ZIP. Accept only a final, appended
    signature and conventional single-disk ZIP32 layout for signed packages.
    This does not validate the signature. Fail on unsupported layouts.
    """
    digest = hashlib.sha512()
    if ".signature.p7s" not in archive.namelist():
        digest.update(raw)
    else:
        signature = archive.getinfo(".signature.p7s")
        count = len(archive.infolist()) - 1
        start = archive.start_dir
        end = len(raw) - 22
        last = end - 46 - len(signature.filename)
        offset = signature.header_offset
        if (archive.infolist()[-1] != signature or signature.extra or signature.comment
                or raw[last:last+4] != b"PK\x01\x02" or raw[last+46:end] != b".signature.p7s"
                or raw[end:] != struct.pack("<4s4H2IH", b"PK\x05\x06", 0, 0, count + 1, count + 1,
                                             end - start, start, 0)):
            raise ValueError("unsupported signed NuGet ZIP layout")
        digest.update(memoryview(raw)[:offset])
        digest.update(raw[start:last])
        digest.update(struct.pack("<4s4H2IH", b"PK\x05\x06", 0, 0, count, count, last - start, offset, 0))
    return base64.b64encode(digest.digest()).decode()


def unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate lock key")
    return result


def locked(path):
    lock = json.loads(path.read_bytes(), object_pairs_hook=unique)
    groups = lock["dependencies"]
    base = [group for group in groups if "/" not in group]
    if (lock["version"] != 2 or len(base) != 1 or not re.fullmatch(r"net[\d.]+-android[\d.]+", base[0])
            or set(groups) != {base[0] + rid for rid in ("", "/android-arm", "/android-arm64", "/android-x64")}):
        raise ValueError("unexpected Android lock targets")
    packages = {}
    for group, records in sorted(groups.items()):
        if not records:
            raise ValueError("empty Android lock group")
        for name, record in records.items():
            ver = record["resolved"]
            if (not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", name)
                    or not re.fullmatch(r"[0-9][A-Za-z0-9.+-]*", ver)):
                raise ValueError("invalid NuGet identity")
            key = name.lower(), ver.lower()
            entry = packages.setdefault(key, {"name": name, "version": ver, "targets": [],
                                               "contentHash": record["contentHash"], "notices": []})
            if entry["name"] != name or entry["contentHash"] != record["contentHash"]:
                raise ValueError(f"conflicting lock records for {name}")
            entry["targets"].append(group)
    return [packages[key] for key in sorted(packages)]


def scan_archive(archive, entry, texts, prefix="", depth=0):
    if depth > 4 or len(set(archive.namelist())) != len(archive.namelist()) or archive.testzip():
        raise ValueError(f"invalid archive in {entry['name']}")
    for filename in sorted(archive.namelist()):
        if filename.endswith("/"):
            continue
        if NOTICE.fullmatch(Path(filename).name):
            add_notice(texts, entry, prefix + filename, archive.read(filename))
        elif filename.lower().endswith((".jar", ".aar")):
            data = archive.read(filename)
            entry["embedded"].append({"file": prefix + filename, "sha256": sha(data)})
            with zipfile.ZipFile(io.BytesIO(data)) as nested:
                scan_archive(nested, entry, texts, prefix + filename + "!/", depth + 1)


def upstream_license(entry, metadata, licenses, texts, gaps):
    if any(re.fullmatch(r"LICEN[CS]E(\.\w+)?", n["file"], re.I) for n in entry["notices"]):
        return
    for filename, (source, expected, version, names) in UPSTREAM.items():
        if not licenses or entry["name"] not in names or entry["version"] != version:
            continue
        repository = metadata.find("{*}repository")
        revision = source.split("/")[2]
        if entry["name"] == "MicroCom.Runtime":
            gaps.append("MicroCom.Runtime declares no commit. Confirm provenance against the 0.11.0 version change.")
        elif repository is None or repository.get("commit") != revision:
            raise ValueError("upstream license revision mismatch")
        data = (licenses / filename).read_bytes()
        if sha(data) != expected or entry.get("declared") != "MIT":
            raise ValueError("upstream license text or declaration mismatch")
        entry["supplementSource"] = "https://raw.githubusercontent.com/" + source
        add_notice(texts, entry, "supplement/" + filename, data)
        return
    gaps.append(f"{entry['name']} {entry['version']} has no root license file. Verify the upstream text.")


def nuget_inputs(lock, cache, texts, gaps, licenses=None):
    entries = locked(lock)
    for entry in entries:
        name, ver = entry["name"].lower(), entry["version"].lower()
        raw = (cache / name / ver / f"{name}.{ver}.nupkg").read_bytes()
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            if content_hash(archive, raw) != entry["contentHash"]:
                raise ValueError(f"NuGet content hash mismatch for {name}")
            entry["sha256"] = sha(raw)
            entry["embedded"] = []
            scan_archive(archive, entry, texts)
            manifest, = [n for n in archive.namelist() if "/" not in n and n.lower().endswith(".nuspec")]
            metadata = ET.fromstring(archive.read(manifest)).find("{*}metadata")
            if (metadata is None or metadata.findtext("{*}id", "").lower() != name
                    or metadata.findtext("{*}version", "").lower() != ver):
                raise ValueError(f"NuGet manifest identity mismatch for {name}")
            license_node = metadata.find("{*}license")
            if license_node is not None and license_node.get("type") == "expression" and license_node.text:
                entry["declared"] = license_node.text
            else:
                gaps.append(f"{name} {ver} has no declared license expression.")
            entry["copyright"] = metadata.findtext("{*}copyright", "")
            upstream_license(entry, metadata, licenses, texts, gaps)
    return entries


def supplement(go_modules, nuget, gpl3, ofl, texts, gaps):
    if gpl3:
        data = gpl3.read_bytes()
        if sha(data) not in GPL3:
            raise ValueError("unrecognized GPLv3 text")
        for entry in go_modules:
            if entry.get("rootTerms", "").startswith("GPL-3.0-or-later"):
                add_notice(texts, entry, "supplement/GPL-3.0.txt", data)
    else:
        gaps.append("Supply the complete GPLv3 text.")
    if ofl:
        data = ofl.read_bytes()
        if sha(data) != "4d7d9c95e7d7f2f0ebf76d5e0b344826b74e903a34028ee18ab54bb639e45906":
            raise ValueError("unrecognized Inter v3.19 text")
        font, = [e for e in nuget if (e["name"], e["version"]) == ("Avalonia.Fonts.Inter", "11.3.24")]
        add_notice(texts, font, "supplement/Inter-v3.19-OFL.txt", data)
    else:
        gaps.append("Supply the matching Inter font copyright and SIL OFL text.")


def component(kind, entry):
    name, version = entry["name"], entry["version"]
    purl = f"pkg:{kind}/{quote(name)}@{quote(version, safe='')}"
    props = {"targets": ",".join(entry["targets"])}
    for field in ("sum", "contentHash", "rootTerms", "declared"):
        if field in entry:
            props[field] = entry[field]
    if "engines" in entry:
        props["engines"] = ",".join(entry["engines"])
    result = {"type": "library", "name": name, "version": version, "bom-ref": purl, "purl": purl,
              "properties": [{"name": "qelray:" + key, "value": value} for key, value in props.items()]}
    if "sha256" in entry:
        result["hashes"] = [{"alg": "SHA-256", "content": entry["sha256"]}]
    if entry.get("declared") in ("MIT", "MIT AND Apache-2.0"):
        result["licenses"] = [{"expression": entry["declared"]}]
    return result


def sbom(review):
    components = [component("golang", item) for item in review["go"]]
    components.extend(component("nuget", item) for item in review["nuget"])
    components.extend(component("nuget", item) for item in review.get("runtimePacks", []))
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "metadata": {"component": {"type": "application", "name": review["applicationId"],
                                       "version": review["version"],
                                       "description": "Android source inputs only. APK reconciliation pending."},
                         "properties": [{"name": "qelray:goToolchain", "value": review["runtime"]["version"]},
                                        {"name": "qelray:lockSha256", "value": review["lockSha256"]}]},
            "components": components}


def runtime_packs(root, texts):
    packs = [("Microsoft.Android.Runtime.36.android", "36.1.2")]
    for abi in ("arm", "arm64", "x64"):
        packs.extend([(f"Microsoft.Android.Runtime.Mono.36.android-{abi}", "36.1.2"),
                      (f"Microsoft.NETCore.App.Runtime.Mono.android-{abi}", "10.0.16")])
    entries = []
    for name, version in packs:
        entry = {"name": name, "version": version, "notices": [], "targets": ["android"]}
        entry["sha256"] = sha((root / name / version / (name + ".nupkg")).read_bytes())
        for filename in ("LICENSE.TXT", "THIRD-PARTY-NOTICES.TXT"):
            add_notice(texts, entry, filename, (root / name / version / filename).read_bytes())
        entries.append(entry)
    return entries


def generate(client, engine, nuget, output, gpl3=None, ofl=None, licenses=None, packs=None):
    if output.exists():
        raise ValueError("use a new evidence directory")
    android = client / "src/clients/Ma.Vpn.Android"
    lock = android / "packages.lock.json"
    project = ET.parse(android / "Ma.Vpn.Android.csproj")
    texts, gaps = {}, list(GAPS)
    runtime, modules = go_inputs(engine, texts, gaps)
    packages = nuget_inputs(lock, nuget, texts, gaps, licenses)
    supplement(modules, packages, gpl3, ofl, texts, gaps)
    frameworks = runtime_packs(packs, texts)
    notices = notice_bundle([runtime, *modules, *packages, *frameworks], texts)
    review = {"schema": 1, "scope": "android-source-inputs", "distributionApproved": False,
              "applicationId": project.findtext(".//ApplicationId"),
              "version": project.findtext(".//ApplicationDisplayVersion"),
              "versionCode": project.findtext(".//ApplicationVersion"),
              "lockSha256": sha(lock.read_bytes()), "noticesSha256": sha(notices),
              "buildScripts": {p: sha((android / p).read_bytes()) for p in ("build.sh", "build-tun.sh")},
              "runtimePacks": frameworks, "runtime": runtime, "go": modules, "nuget": packages, "gaps": gaps}
    output.mkdir(mode=0o700, parents=True)
    (output / "THIRD-PARTY-NOTICES.txt").write_bytes(notices)
    for filename, report in (("sbom.json", sbom(review)), ("review.json", review)):
        (output / filename).write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"{len(modules)} Go modules, {len(packages)} NuGet packages, {len(texts)} distinct texts. "
          f"Distribution pending review ({len(gaps)} open items).")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("client", "engine", "nuget", "output", "packs"):
        parser.add_argument("--" + arg, type=Path, required=True)
    parser.add_argument("--licenses", type=Path, help="directory of upstream MIT texts listed in UPSTREAM")
    parser.add_argument("--gpl3", type=Path, help="full GPL version 3 text")
    parser.add_argument("--ofl", type=Path, help="Inter v3.19 LICENSE.txt")
    try:
        generate(**vars(parser.parse_args()))
    except (OSError, ValueError, KeyError, TypeError, ET.ParseError, zipfile.BadZipFile,
            struct.error, subprocess.SubprocessError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()

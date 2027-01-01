"""Select Android inputs from verified Go modules. No downloads or vendor -e."""
import io
import json
from pathlib import Path
import re
import zipfile

from android_licenses import ENGINES, NOTICE, PSL_SHA256, TARGETS, go, sha

NATIVE_DIR = "native"
FIELDS = ("GoFiles CgoFiles CFiles CXXFiles MFiles HFiles FFiles SFiles SwigFiles "
          "SwigCXXFiles SysoFiles EmbedFiles").split()


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def package_list(folder, tags, args, system, arch):
    fields = ",".join(["Standard", "Dir", "Module", "ImportPath", *FIELDS])
    text = go(folder, "list", "-deps", "-mod=readonly", "-buildvcs=false", "-tags", tags,
              "-json=" + fields, *args, GOOS=system, GOARCH=arch)
    decoder = json.JSONDecoder()
    pos = 0
    while pos < len(text):
        item, pos = decoder.raw_decode(text, pos)
        while pos < len(text) and text[pos].isspace():
            pos += 1
        if not item.get("Standard"):
            yield item


def include(files, name, data):
    check(name and not name.startswith("/") and not set(name.split("/")) & {"", ".", ".."}
          and not re.search(r"[\\\x00-\x1f]", name), "unsafe source path")
    check(not name.lower().endswith((".exe", ".dll", ".zip", ".gz", ".so", ".a", ".o", ".pem",
                                     ".jks", ".pfx", ".key", "_test.go")) and "/testdata/" not in name
          and not data.startswith((b"MZ", b"PK\x03\x04", b"\x7fELF"))
          and not re.search(rb"-----BEGIN [A-Z ]*PRIVATE KEY-----", data), "excluded source input")
    check(files.setdefault(name, data) == data, "conflicting source input")


def index_modules(report, verified_inputs, files):
    modules = {}
    for path, blob in verified_inputs:
        if not path.endswith(".zip"):
            continue
        archive = zipfile.ZipFile(io.BytesIO(blob))
        # The full module path can contain multiple slashes.
        key = archive.namelist()[0].split("@", 1)
        prefix = key[0] + "@" + key[1].split("/", 1)[0]
        check(prefix not in modules, "duplicate module")
        modules[prefix] = archive
    for item in report["go"]:
        prefix = item["name"] + "@" + item["version"]
        archive = modules[prefix]
        expected = {(n["file"], n["sha256"]) for n in item["notices"]}
        for member in archive.namelist():
            if NOTICE.fullmatch(Path(member).name):
                data = archive.read(member)
                check((member[len(prefix)+1:], sha(data)) in expected, "unreviewed upstream terms")
                include(files, "upstream/" + member, data)
    return modules


def suffix_sources(files, modules, source):
    # Preserve the preferred form of the generated MPL data, even though the
    # compiler consumes only the generated tables.
    check(source is not None, "supply the reviewed Public Suffix List")
    data = source.read_bytes()
    check(sha(data) == PSL_SHA256, "unexpected Public Suffix List")
    key = "golang.org/x/net@v0.64.0"
    generator = modules[key].read(key + "/publicsuffix/gen.go")
    include(files, "upstream/publicsuffix/public_suffix_list.dat", data)
    include(files, "upstream/publicsuffix/gen.go", generator)


def select_engine(folder, role, modules, report, files):
    sub, tags, args = ENGINES[role]
    config = json.loads(go(folder, "mod", "edit", "-json"))
    check(not config.get("Replace") and not config.get("Exclude"), "module redirection")
    requirements = {r["Path"]: r["Version"] for r in config["Require"]}
    expected = {m["name"]: (m["version"], m["sum"]) for m in report["go"] if role in m["engines"]}
    packages = {}
    root = f"{NATIVE_DIR}/{sub}/"
    base = root + "vendor/"
    for system, arch in TARGETS.values():
        selected = {}
        for item in package_list(folder, tags, args, system, arch):
            mod = item.get("Module", {})
            pkg = item["ImportPath"]
            names = [n for field in FIELDS for n in item.get(field, [])]
            if mod.get("Main") or pkg == "command-line-arguments":
                for name in names:
                    path = Path(item["Dir"]) / name
                    relative = path.relative_to(folder).as_posix()
                    check(files[root + relative] == path.read_bytes(),
                          "first-party input drift")
                continue
            name, version = mod["Path"], mod["Version"]
            check(not mod.get("Replace") and requirements.get(name) == version and
                  (pkg == name or pkg.startswith(name + "/")), "unexpected dependency")
            selected[name] = (version, mod["Sum"])
            packages.setdefault(name, (mod.get("GoVersion"), set()))[1].add(pkg)
            key = name + "@" + version
            for filename in names:
                member = key + pkg[len(name):] + "/" + filename
                data = modules[key].read(member)
                check(data == (Path(item["Dir"]) / filename).read_bytes(), "selected input drift")
                include(files, base + pkg + "/" + filename, data)
        check(selected == expected and selected, "target differs from reviewed module graph")
    lines = []
    for name, version in sorted(requirements.items()):
        go_version, imports = packages.get(name, (None, set()))
        lines.extend(["# " + name + " " + version, "## explicit" + ("; go " + go_version if go_version else ""),
                      *sorted(imports)])
    include(files, base + "modules.txt", ("\n".join(lines) + "\n").encode())


def manifest(files):
    return "".join(sha(data) + "  " + name + "\n" for name, data in sorted(files.items())).encode()


def verify_tree(root, expected):
    # Called before creating obj/, with the separately reviewed manifest digest.
    check(re.fullmatch("[0-9a-f]{64}", expected), "invalid manifest digest")
    entries = list(root.rglob("*"))
    check(not any(p.is_symlink() for p in entries), "source symlink")
    files = {p.relative_to(root).as_posix(): p.read_bytes() for p in entries if p.is_file()}
    sums = files.pop("SHA256SUMS")
    check(sha(sums) == expected and manifest(files) == sums, "unreviewed source tree")


if __name__ == "__main__":
    import sys
    verify_tree(Path(__file__).resolve().parents[2], sys.argv[1])

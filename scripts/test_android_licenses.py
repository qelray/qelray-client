import base64
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET
import zipfile

import android_licenses as audit
from android_vendor import NATIVE_DIR


ANDROID = Path(__file__).resolve().parents[1] / "src/clients/Ma.Vpn.Android"


def package(files):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, data in files.items():
            archive.writestr(zipfile.ZipInfo(name), data)
    return buffer.getvalue()


def sha512(data):
    return base64.b64encode(hashlib.sha512(data).digest()).decode()


class LicenseTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.lock = self.root / "packages.lock.json"
        self.pkg = self.root / "sample/1.0.0/sample.1.0.0.nupkg"
        self.pkg.parent.mkdir(parents=True)
        self.files = {
            "Sample.nuspec": '<package xmlns="urn:test"><metadata><id>Sample</id>'
                             '<version>1.0.0</version><license type="expression">MIT</license>'
                             '</metadata></package>',
            "lib/sample.aar": package({"classes.jar": package({"META-INF/NOTICE": "credit"})}),
        }
        self.record = {"resolved": "1.0.0", "contentHash": sha512(package(self.files))}
        self.groups = {"net10.0-android36.0" + rid: {"Sample": dict(self.record)}
                       for rid in ("", "/android-arm", "/android-arm64", "/android-x64")}
        self.write_lock()
        self.pkg.write_bytes(package({**self.files, ".signature.p7s": "fixture signature"}))

    def write_lock(self):
        self.lock.write_text(json.dumps({"version": 2, "dependencies": self.groups}))

    def test_signed_content_hash_and_nested_notices(self):
        texts, gaps = {}, []
        entry, = audit.nuget_inputs(self.lock, self.root, texts, gaps)
        self.assertEqual(entry["contentHash"], self.record["contentHash"])
        self.assertEqual(entry["sha256"], hashlib.sha256(self.pkg.read_bytes()).hexdigest())
        self.assertEqual(entry["declared"], "MIT")
        self.assertEqual(len(entry["targets"]), 4)
        self.assertEqual(len(entry["embedded"]), 2)
        self.assertEqual(entry["notices"][0]["file"], "lib/sample.aar!/classes.jar!/META-INF/NOTICE")
        self.assertIn(b"credit", texts.values())
        self.assertIn("no root license", gaps[0])
        self.assertNotIn(str(self.root), json.dumps(entry))

    def test_changed_bytes_rejected_even_if_archive_is_well_formed(self):
        self.pkg.write_bytes(package({**self.files, "LICENSE": "different", ".signature.p7s": "fixture"}))
        with self.assertRaisesRegex(ValueError, "content hash mismatch"):
            audit.nuget_inputs(self.lock, self.root, {}, [])

    def test_manifest_identity_must_match_even_if_hash_matches(self):
        self.files["Sample.nuspec"] = self.files["Sample.nuspec"].replace("Sample", "Other")
        self.pkg.write_bytes(package(self.files))
        for group in self.groups.values():
            group["Sample"]["contentHash"] = sha512(self.pkg.read_bytes())
        self.write_lock()
        with self.assertRaisesRegex(ValueError, "manifest identity"):
            audit.nuget_inputs(self.lock, self.root, {}, [])

    def test_ambiguous_signature_layout_rejected(self):
        data = package({".signature.p7s": "fixture", **self.files})
        with zipfile.ZipFile(io.BytesIO(data)) as archive, self.assertRaisesRegex(ValueError, "layout"):
            audit.content_hash(archive, data)

    def test_conflicting_rid_or_missing_target_rejected(self):
        group = "net10.0-android36.0/android-arm"
        self.groups[group]["Sample"]["contentHash"] = "conflict"
        self.write_lock()
        with self.assertRaisesRegex(ValueError, "conflicting lock"):
            audit.locked(self.lock)
        del self.groups[group]
        self.write_lock()
        with self.assertRaisesRegex(ValueError, "lock targets"):
            audit.locked(self.lock)

    def test_duplicate_json_keys_and_path_traversal_rejected(self):
        self.lock.write_text('{"version":2,"version":2}')
        with self.assertRaisesRegex(ValueError, "duplicate lock"):
            audit.locked(self.lock)
        for group in self.groups.values():
            group["../x"] = group.pop("Sample")
        self.write_lock()
        with self.assertRaisesRegex(ValueError, "invalid NuGet"):
            audit.locked(self.lock)

    def test_go_selection_must_match_all_abis_and_go_sum(self):
        (self.root / "go.sum").write_text("test/a v1 h1:A\ntest/b v1 h1:B\n")
        first = "test/a\tv1\th1:A\t/cache/a\n"
        second = "test/b\tv1\th1:B\t/cache/b\n"
        with patch.object(audit, "go", side_effect=["", first, first, first]) as go:
            self.assertEqual(set(audit.selected(self.root, "tags", ["."])), {"test/a"})
            self.assertEqual(go.call_args_list[0].args[1:], ("mod", "verify"))
            self.assertEqual([call.kwargs["GOARCH"] for call in go.call_args_list[1:]],
                             ["arm", "arm64", "amd64"])
        for last in ("", first + second, first.replace("h1:A", "h1:C"), "REPLACEMENT" + first):
            with self.subTest(last=last), patch.object(audit, "go", side_effect=["", first, first, last]):
                with self.assertRaises(ValueError):
                    audit.selected(self.root, "tags", ["."])

    def test_shipping_scripts_and_lock_still_match_inventory(self):
        packages = audit.locked(ANDROID / "packages.lock.json")
        self.assertEqual(len(packages), 61)
        for kind, (directory, tags, files) in audit.ENGINES.items():
            script = (ANDROID / ("build.sh" if kind == "proxy" else "build-tun.sh")).read_text()
            self.assertIn(f"cd ../../../../{NATIVE_DIR}/{directory}", script)
            self.assertIn("CGO_ENABLED=0", script)
            self.assertEqual(script.count("-tags " + tags + " "), 3 if kind == "proxy" else 1)
            if kind == "tunnel":
                self.assertIn(" ".join(files) + "\n", script)
            for abi, (system, arch) in audit.TARGETS.items():
                command, = [line for line in script.splitlines() if line.strip().startswith(
                    f"GOOS={system} GOARCH={arch} ")]
                self.assertIn(abi, command)
                if arch == "arm":
                    self.assertIn("GOARM=7", command)

    def test_text_dedup_preserves_all_mappings_and_exact_bytes(self):
        entry = {"name": "sample", "version": "1", "notices": []}
        data = b"Copyright\r\nexample"
        texts = {}
        for filename in ("LICENSE", "other/NOTICE"):
            audit.add_notice(texts, entry, filename, data)
        bundle = audit.notice_bundle([entry], texts)
        self.assertEqual(bundle.count(data), 1)
        self.assertIn(b"other/NOTICE", bundle)
        self.assertIn(b"LICENSE", bundle)
        self.assertEqual(bundle.count(hashlib.sha256(data).hexdigest().encode()), 3)

    def test_missing_or_incorrect_supplements_cannot_grant_rights(self):
        gaps = []
        audit.supplement([], [], None, None, {}, gaps)
        self.assertEqual(len(gaps), 2)
        for files in ((self.pkg, None), (None, self.pkg)):
            with self.assertRaisesRegex(ValueError, "unrecognized"):
                audit.supplement([], [], *files, {}, [])

    def test_upstream_supplement_requires_matching_revision_and_bytes(self):
        entry = {"name": "Avalonia", "version": "11.3.24", "declared": "MIT", "notices": []}
        metadata = ET.fromstring('<metadata><repository commit="wrong" /></metadata>')
        with self.assertRaisesRegex(ValueError, "revision mismatch"):
            audit.upstream_license(entry, metadata, self.root, {}, [])
        metadata.find("repository").set("commit", audit.UPSTREAM["Avalonia-MIT.txt"][0].split("/")[2])
        (self.root / "Avalonia-MIT.txt").write_bytes(b"truncated")
        with self.assertRaisesRegex(ValueError, "text or declaration mismatch"):
            audit.upstream_license(entry, metadata, self.root, {}, [])
        self.assertEqual(entry["notices"], [])

    def test_runtime_packs_require_both_texts_for_every_target(self):
        with self.assertRaises(FileNotFoundError):
            audit.runtime_packs(self.root, {})
        with patch.object(Path, "read_bytes", return_value=b"runtime terms"):
            texts = {}
            packs = audit.runtime_packs(self.root, texts)
            self.assertEqual(len(packs), 7)
            self.assertEqual(len(texts), 1)
            self.assertTrue(all(len(item["notices"]) == 2 for item in packs))

    def test_sing_tun_file_credits_and_terms(self):
        import android_source
        texts = {}
        entry = {"name": "github.com/sagernet/sing-tun", "version": "fixture", "notices": []}
        source = b"reviewed fixture"
        for filename, (file_digest, notice_digest) in audit.TUN_FILES.items():
            (self.root / filename).write_bytes(source)
            self.assertIn("scripts/licenses/" + filename + ".txt", android_source.CLIENT_PATHS)
        with self.assertRaisesRegex(ValueError, "source"):
            audit.tun_notices(self.root, entry, texts)
        pins = {name: (audit.sha(source), pin) for name, (_, pin) in audit.TUN_FILES.items()}
        with patch.object(audit, "TUN_FILES", pins):
            audit.tun_notices(self.root, entry, texts)
        self.assertEqual(len(entry["notices"]), 2)
        bundle = audit.notice_bundle([entry], texts)
        for credit in (b"Copyright (C) 2017-2023 WireGuard LLC. All Rights Reserved.",
                       b"Copyright (c) Tailscale Inc & AUTHORS", b"Permission is hereby granted",
                       b"Redistribution and use in source and binary forms"):
            self.assertIn(credit, bundle)
        with patch.object(audit, "TUN_FILES", {filename: (audit.sha(source), "0" * 64)}):
            with self.assertRaisesRegex(ValueError, "terms"):
                audit.tun_notices(self.root, entry, {})

    def test_existing_output_is_never_reused(self):
        with self.assertRaisesRegex(ValueError, "new evidence"):
            audit.generate(self.root, self.root, self.root, self.root)


if __name__ == "__main__":
    unittest.main()

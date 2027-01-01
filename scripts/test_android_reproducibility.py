import hashlib
from pathlib import Path
import tempfile
import unittest
import zipfile

from android_determinism import normalize_apk, normalize_designer
from android_vendor import include, manifest, suffix_sources, verify_tree


class ReproducibilityTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def test_normalizes_metadata_and_order_without_changing_payloads(self):
        files = {"AndroidManifest.xml": b"manifest", "classes.dex": b"dex"}
        outputs = []
        for i, names in enumerate((list(files), list(reversed(files)))):
            path = self.root / f"{i}.apk"
            with zipfile.ZipFile(path, "x") as package:
                for name in names:
                    entry = zipfile.ZipInfo(name, (2000+i, 1, 1, 0, 0, 0))
                    entry.external_attr = (0o600+i) << 16
                    package.writestr(entry, files[name], compress_type=zipfile.ZIP_DEFLATED)
            normalize_apk(path)
            outputs.append(path.read_bytes())
            with zipfile.ZipFile(path) as package:
                self.assertEqual({n: package.read(n) for n in package.namelist()}, files)
                for item in package.infolist():
                    self.assertEqual(item.date_time, (1980, 1, 1, 0, 0, 0))
                    self.assertEqual(item.external_attr >> 16, 0o100644)
        self.assertEqual(*outputs)

    def test_signed_archive_untouched(self):
        path = self.root / "signed.apk"
        with zipfile.ZipFile(path, "x") as package:
            for name in ("classes.dex", "AndroidManifest.xml", "META-INF/CERT.RSA"):
                package.writestr(name, b"fixture")
        before = path.read_bytes()
        with self.assertRaises(ValueError):
            normalize_apk(path)
        self.assertEqual(before, path.read_bytes())

    def test_invalid_designer_refused(self):
        with self.assertRaises(ValueError):
            normalize_designer(bytes(256))

    def test_missing_or_wrong_suffix_source(self):
        path = self.root / "list.dat"
        path.write_bytes(b"wrong revision")
        for source in (None, path):
            with self.assertRaises(ValueError):
                suffix_sources({}, {}, source)

    def test_vendor_exclusions(self):
        for name in ("a.zip", "a.dll", "a.EXE", "a.gz", "x/testdata/a", "../a", "a_test.go"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                include({}, name, b"fixture")
        for data in (b"MZ", b"PK\x03\x04", b"\x7fELF"):
            with self.assertRaises(ValueError):
                include({}, "input", data)

    def test_tree_requires_external_pin_and_exact_membership(self):
        sums = manifest({"source": b"input"})
        pin = hashlib.sha256(sums).hexdigest()
        (self.root / "SHA256SUMS").write_bytes(sums)
        source = self.root / "source"
        source.write_bytes(b"input")
        verify_tree(self.root, pin)
        with self.assertRaises(ValueError):
            verify_tree(self.root, "0" * 64)
        extra = self.root / "extra"
        extra.touch()
        with self.assertRaises(ValueError):
            verify_tree(self.root, pin)
        extra.unlink()
        source.write_bytes(b"changed")
        with self.assertRaises(ValueError):
            verify_tree(self.root, pin)
        source.unlink()
        with self.assertRaises(ValueError):
            verify_tree(self.root, pin)
        source.symlink_to("SHA256SUMS")
        with self.assertRaises(ValueError):
            verify_tree(self.root, pin)

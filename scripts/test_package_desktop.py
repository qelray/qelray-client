import hashlib
from pathlib import Path
import tempfile
import unittest

import package_desktop as package


class PackageTests(unittest.TestCase):
    def test_pins(self):
        pins = {package.expected(rid) for rid in package.TARGETS}
        self.assertEqual(len(pins), 7)
        with self.assertRaises(ValueError):
            package.expected("osx-x86")

    def test_mismatch_and_existing_output(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            path = root / "engine"
            data = b"fixture"
            digest = hashlib.sha256(data).hexdigest()
            with self.assertRaises(ValueError):
                package.check(path, digest)
            path.write_bytes(data)
            package.check(path, digest)
            path.write_bytes(data + b"changed")
            with self.assertRaises(ValueError):
                package.check(path, digest)
            with self.assertRaises(FileExistsError):
                package.package("linux-x64", root, root)
            self.assertEqual(path.read_bytes(), data + b"changed")


if __name__ == "__main__":
    unittest.main()

from pathlib import Path
import hashlib
import tempfile
import unittest
import zipfile

from android_signing_inputs import LIBS, pack, stage


class SigningInputs(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.archive = self.root / "inputs.zip"
        self.native = self.root / "native"
        self.notice = self.root / "notices"
        for name in LIBS:
            source = self.root / name
            source.parent.mkdir(exist_ok=True)
            source.write_text(name)
        self.text = self.root / "text"
        self.text.write_text("reviewed")
        pack(self.archive, self.root, self.text)

    def load(self):
        stage(self.archive, hashlib.sha256(self.archive.read_bytes()).hexdigest(), self.native, self.notice)

    def test_exact_inputs_only(self):
        self.load()
        self.assertEqual(self.notice.read_text(), "reviewed")
        for name in LIBS:
            self.assertEqual((self.native / name).read_text(), name)
        with self.assertRaises(FileExistsError):
            self.load()

    def test_wrong_digest(self):
        with self.assertRaises(ValueError):
            stage(self.archive, "0" * 64, self.native, self.notice)
        self.assertFalse(self.native.exists())

    def test_extra_member(self):
        with zipfile.ZipFile(self.archive, "a") as output:
            output.writestr("../unexpected", "unexpected")
        with self.assertRaises(ValueError):
            self.load()
        self.assertFalse(self.native.exists())

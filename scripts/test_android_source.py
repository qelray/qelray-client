import io
import unittest
import zipfile

from android_source import add, compare_build, go_hash, tree


class AndroidSourceTests(unittest.TestCase):
    @staticmethod
    def pack(names):
        output = io.BytesIO()
        with zipfile.ZipFile(output, "w") as archive:
            for name in names:
                add(archive, name, b"input")
        return output.getvalue()

    def test_reproducible_entries_and_order_independent_module_digest(self):
        names = ["m@v1/a", "m@v1/b"]
        first = self.pack(names)
        self.assertEqual(first, self.pack(names))
        self.assertEqual(go_hash(first, "m@v1"), go_hash(self.pack(reversed(names)), "m@v1"))
        self.assertNotEqual(go_hash(first, "m@v1"), go_hash(self.pack(names[:1]), "m@v1"))

    def test_reject_path_escape_and_unpinned_revision(self):
        for name in ("m@v1/../file", "m@v1/a\\b", "other@v1/file"):
            with self.assertRaises(ValueError):
                go_hash(self.pack([name]), "m@v1")
        with self.assertRaises(ValueError):
            tree(".", "HEAD", [])

    def test_reject_drift_and_replacements(self):
        dep = {"Path": "m", "Version": "v1", "Sum": "h1:test"}
        settings = {"GOOS": "android", "GOARCH": "arm64", "-trimpath": "true", "CGO_ENABLED": "0"}
        info = {"Main": {"Path": "mavpn/linux"}, "GoVersion": "go1.26.12", "Deps": [dep],
                "Settings": [{"Key": k, "Value": v} for k, v in settings.items()]}
        args = (info, {("m", "v1", "h1:test")}, "arm64", "android", False)
        compare_build(*args)
        for change in ({"Replace": {}}, {"Sum": "h1:other"}, {"Version": "v2"}):
            info["Deps"] = [{**dep, **change}]
            with self.assertRaises(ValueError):
                compare_build(*args)

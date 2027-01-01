import argparse
from contextlib import redirect_stderr
import io
from pathlib import Path
import re
import struct
import tempfile
import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET
import zipfile

from check_android_apk import check_archive, check_manifest
from check_android_version import PROJECT
from sign_android import check_signer, main, protected, sign


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.apk = self.root / "example.apk"

    def test_manifest(self):
        project = ET.parse(PROJECT)
        version = project.findtext(".//ApplicationDisplayVersion")
        code = int(project.findtext(".//ApplicationVersion"))
        manifest = f"""  E: manifest (line=1)
    A: android:versionCode(0x0101021b)=(type 0x10){code:#x}
    A: android:versionName(0x0101021c)="{version}" (Raw: "{version}")
    A: package="app.qelray.android" (Raw: "app.qelray.android")
    E: application (line=2)
      E: service (line=3)
        A: android:name(0x01010003)="android.DeviceVpn"
        A: android:permission(0x01010006)="android.permission.BIND_VPN_SERVICE"
        A: android:exported(0x01010010)=(type 0x12)0x0
        E: intent-filter (line=4)
          E: action (line=5)
            A: android:name(0x01010003)="android.net.VpnService"
"""
        with patch("check_android_apk.output", return_value=manifest):
            check_manifest("example.apk", True)
        proxy = manifest.split("      E: service")[0]
        with patch("check_android_apk.output", return_value=proxy):
            check_manifest("example.apk", False)
        for changed in ("", proxy, manifest + manifest, manifest.replace("app.qelray.android", "other"),
                        manifest.replace(version, "bad"), manifest.replace(f"{code:#x}\n", "0x0\n"),
                        manifest.replace("0x12)0x0", "0x12)0xffffffff"),
                        manifest.replace("BIND_VPN_SERVICE", "OTHER"),
                        manifest.replace("E: intent-filter", "E: meta-data"),
                        manifest.replace("E: service", "A: android:debuggable(0x0101000f)=(type 0x12)0xffffffff\n      E: service"),
                        manifest.replace("E: intent-filter", "A: android:exported(0x01010010)=(type 0x12)0xffffffff\n        E: intent-filter")):
            with self.subTest(changed=changed), patch("check_android_apk.output", return_value=changed):
                with self.assertRaises(ValueError):
                    check_manifest("example.apk", True)

    def test_production_certificate_matches_verification_guide(self):
        root = Path(__file__).resolve().parents[1]
        workflow = (root / ".github/workflows/release.yml").read_text()
        guide = (root / "docs/android-certificate.md").read_text()
        pins = re.findall(r"^([a-f0-9]{64})$", guide, re.MULTILINE)
        self.assertEqual(len(pins), 1)
        self.assertIn("`app.qelray.android`", guide)
        configured = re.findall(r"^ +CERT_SHA256: (.+)$", workflow, re.MULTILINE)
        self.assertEqual(configured, [f"'{pins[0]}'"])
        self.assertNotIn("vars.ANDROID_CERT_SHA256", workflow)

    def test_pinned_signer(self):
        pin = "a" * 64
        certificate = f"Signer #1 certificate SHA-256 digest: {pin}\n"
        report = "Number of signers: 1\nVerified using v3 scheme (APK Signature Scheme v3): true\n" + certificate
        check_signer(report, pin)
        for changed in ("", report.replace(pin, "b" * 64), report + certificate,
                        report.replace("true", "false"), report.replace("signers: 1", "signers: 2"),
                        report + certificate.replace("#1", "#2")):
            with self.subTest(report=changed), self.assertRaises(ValueError):
                check_signer(changed, pin)

    def archive(self, extra=None):
        with zipfile.ZipFile(self.apk, "w") as archive:
            archive.writestr("AndroidManifest.xml", b"manifest")
            archive.writestr("classes.dex", b"dex")
            if extra:
                archive.writestr(extra, b"fixture")

    def test_unsigned_rejects_stale_signature_metadata(self):
        self.archive()
        check_archive(self.apk, True)
        for signature in ("META-INF/MANIFEST.MF", "META-INF/old.rsa", "META-INF/old.SF"):
            self.archive(signature)
            with self.subTest(signature=signature), self.assertRaises(ValueError):
                check_archive(self.apk, True)
        self.archive()
        with zipfile.ZipFile(self.apk) as archive:
            start = archive.start_dir
        data = self.apk.read_bytes()
        for block in (b"APK Sig Block 42", b"damaged block"):
            modified = bytearray(data[:start] + block + data[start:])
            struct.pack_into("<I", modified, len(modified) - 6, start + len(block))
            self.apk.write_bytes(modified)
            with self.subTest(block=block), self.assertRaises(ValueError):
                check_archive(self.apk, True)

    def test_cli_requires_notices(self):
        common = ["--tag", "v1.0.0", "--previous-code", "20", "--certificate-sha256", "a" * 64]
        options = ["out.apk", "--keystore", "store", "--alias", "name",
                   "--store-pass-file", "storefile", "--key-pass-file", "keyfile"]
        for command, extra in (("verify", []), ("sign", options)):
            args = ["sign_android.py", command, "in.apk", *common, *extra]
            with self.subTest(command=command), patch("sys.argv", args), redirect_stderr(io.StringIO()) as err:
                with self.assertRaises(SystemExit) as failure:
                    main()
                self.assertEqual(failure.exception.code, 2)
                self.assertIn("required: --notices", err.getvalue())

    def test_notices_must_match(self):
        notices = self.root / "notices.txt"
        notices.write_bytes(b"fixture")
        self.archive()
        with self.assertRaises(ValueError):
            check_archive(self.apk, True, notices)
        self.archive("assets/THIRD-PARTY-NOTICES.txt")
        check_archive(self.apk, True, notices)
        notices.write_bytes(b"changed")
        with self.assertRaises(ValueError):
            check_archive(self.apk, True, notices)

    def test_existing_outputs_and_dangling_links(self):
        sidecar = self.root / "example.apk.sha256"
        for target in (self.apk, sidecar):
            target.write_bytes(b"existing")
            with self.assertRaisesRegex(ValueError, "already exists"):
                sign(argparse.Namespace(output=self.apk), sidecar)
            self.assertEqual(target.read_bytes(), b"existing")
            target.unlink()
            target.symlink_to(self.root / "absent")
            with self.assertRaisesRegex(ValueError, "already exists"):
                sign(argparse.Namespace(output=self.apk), sidecar)
            self.assertTrue(target.is_symlink())
            target.unlink()

    def test_private_files(self):
        path = self.root / "private"
        path.write_bytes(b"fixture")
        path.chmod(0o600)
        self.assertEqual(protected(path), path.resolve())
        link = self.root / "link"
        link.symlink_to(path)
        with self.assertRaises(ValueError):
            protected(link)
        path.chmod(0o640)
        with self.assertRaises(ValueError):
            protected(path)


if __name__ == "__main__":
    unittest.main()

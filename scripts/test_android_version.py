import unittest
import xml.etree.ElementTree as ET

from check_android_version import PROJECT, check_evaluated, validate


def project(name="1.0.0", code="21", package="app.qelray.android"):
    root = ET.Element("Project")
    group = ET.SubElement(root, "PropertyGroup")
    for key, value in (("ApplicationId", package), ("ApplicationDisplayVersion", name),
                       ("ApplicationVersion", code)):
        ET.SubElement(group, key).text = value
    return root


class VersionTests(unittest.TestCase):
    def test_checked_in_project(self):
        validate(ET.parse(PROJECT).getroot(), None, None)

    def test_supported_releases(self):
        validate(project(), "v1.0.0", "20")
        validate(project("1.0.0-rc.1", "2100000000"), "v1.0.0-rc.1", "2099999999")

    def test_evaluated_overrides(self):
        root = project()
        properties = {node.tag: node.text for node in root.find("PropertyGroup")}
        check_evaluated(root, properties)
        for name in properties:
            with self.subTest(name=name), self.assertRaises(ValueError):
                check_evaluated(root, {**properties, name: "changed"})

    def test_invalid_names(self):
        for name in ("", "1.0", "01.0.0", "1.00.0", "1.0.01", "1.0.0-rc.0",
                     "1.0.0-rc.01", "1.0.0-beta", "1.0.0+build", "1.0.0\n"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                validate(project(name), "v" + name, "20")

    def test_invalid_codes(self):
        for value in ("", "0", "-1", "21.0", "021", " 21", "2100000001", "20"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                validate(project(code=value), None, None)

    def test_release_context(self):
        for tag, previous in (("v1.0.1", "20"), ("1.0.0", "20"), ("v1.0.0", None),
                              (None, "20"), ("v1.0.0", "21"), ("v1.0.0", "22"),
                              ("v1.0.0", "19"), ("v1.0.0", ""), ("", "20")):
            with self.subTest(tag=tag, previous=previous), self.assertRaises(ValueError):
                validate(project(), tag, previous)

    def test_identity_and_ambiguous_metadata(self):
        with self.assertRaises(ValueError):
            validate(project(package="app.mavpn.pilot"), None, None)
        root = project()
        ET.SubElement(root, "ApplicationVersion").text = "25"
        with self.assertRaises(ValueError):
            validate(root, None, None)


if __name__ == "__main__":
    unittest.main()

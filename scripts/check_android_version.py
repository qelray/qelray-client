"""Validate Qelray's Android project and, on release builds, its tag and code floor."""
import argparse
import json
import sys
from pathlib import Path
import re
import xml.etree.ElementTree as ET

PROJECT = Path(__file__).resolve().parents[1] / "src/clients/Ma.Vpn.Android/Ma.Vpn.Android.csproj"
PACKAGE = "app.qelray.android"
PILOT_CODE = 20
COMPONENT = r"(?:0|[1-9][0-9]*)"
VERSION = re.compile(rf"{COMPONENT}\.{COMPONENT}\.{COMPONENT}(?:-rc\.[1-9][0-9]*)?")


def code(value: str) -> int:
    if not re.fullmatch(r"[1-9][0-9]{0,9}", value) or int(value) > 2_100_000_000:
        raise ValueError("expected a canonical version code between 1 and 2100000000")
    return int(value)


def validate(project: ET.Element, tag: str | None, previous: str | None) -> None:
    def field(name: str) -> str:
        nodes = project.findall(f".//{name}")
        if len(nodes) != 1 or not nodes[0].text:
            raise ValueError(f"expected one {name}")
        return nodes[0].text

    if field("ApplicationId") != PACKAGE:
        raise ValueError(f"ApplicationId must be {PACKAGE}")
    name = field("ApplicationDisplayVersion")
    if not VERSION.fullmatch(name):
        raise ValueError("expected X.Y.Z or X.Y.Z-rc.N")
    current = code(field("ApplicationVersion"))
    if (tag is None) != (previous is None):
        raise ValueError("release validation requires both --tag and --previous-code")
    if tag is not None and tag != f"v{name}":
        raise ValueError("tag does not match ApplicationDisplayVersion")
    floor = PILOT_CODE if previous is None else code(previous)
    if floor < PILOT_CODE or current <= floor:
        raise ValueError("previous code must be at least 20 and current code must increase")


def check_evaluated(project: ET.Element, properties: dict[str, str]) -> None:
    for name in ("ApplicationId", "ApplicationDisplayVersion", "ApplicationVersion"):
        if properties.get(name) != project.findtext(f".//{name}"):
            raise ValueError(f"evaluated {name} differs from the checked-in project")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag")
    parser.add_argument("--previous-code")
    parser.add_argument("--evaluated", action="store_true", help="compare MSBuild JSON from stdin")
    args = parser.parse_args()
    try:
        project = ET.parse(PROJECT).getroot()
        validate(project, args.tag, args.previous_code)
        if args.evaluated:
            result = json.load(sys.stdin)
            if not isinstance(result, dict) or not isinstance(result.get("Properties"), dict):
                raise ValueError("missing MSBuild Properties")
            check_evaluated(project, result["Properties"])
    except (ValueError, OSError, ET.ParseError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()

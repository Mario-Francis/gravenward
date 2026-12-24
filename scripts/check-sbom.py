#!/usr/bin/env python3
"""Checks the CycloneDX SBOM of one platform of the gateway image (T26, REL-3). Standard library only.

    python3 -I scripts/check-sbom.py --arch <amd64|arm64> [--props <Directory.Packages.props>] <sbom.cdx.json>

The SBOM is Syft's CycloneDX JSON of the image of one platform. It must hold:

- the operating system, a component of type operating-system named ubuntu;
- the image's Debian packages, as pkg:deb/ubuntu/ package URLs, libc6 for the given architecture among them, and
  none for another architecture (an entry with no arch qualifier passes);
- the gateway's top-level runtime NuGet packages (RUNTIME_PACKAGES below), each as pkg:nuget/<name>@<version> with
  the version that Directory.Packages.props gives it, so that a package update cannot leave this check behind.

Names in package URLs are compared case-insensitively. Prints the number of components of each package URL type, then
one line per problem; exit 0 the SBOM passes, 1 it does not, 2 usage error or a file that cannot be read or parsed.
"""

import argparse
import collections
import json
import sys
import urllib.parse
import xml.etree.ElementTree as ElementTree
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# The gateway's own package references (src/Gravenward.Gateway/Gravenward.Gateway.csproj) that ship runtime DLLs,
# and YamlDotNet, which comes to it through Gravenward.Core.
RUNTIME_PACKAGES = (
    "Yarp.ReverseProxy",
    "OpenTelemetry",
    "OpenTelemetry.Exporter.OpenTelemetryProtocol",
    "Microsoft.AspNetCore.Authentication.JwtBearer",
    "YamlDotNet",
)
DEB_REQUIRED = ("libc6",)


class Purl:
    def __init__(self, text):
        self.text = text
        rest = text[len("pkg:"):] if text.startswith("pkg:") else ""
        rest, _, qualifiers = rest.partition("?")
        rest = rest.partition("#")[0]
        path, _, version = rest.partition("@")
        parts = path.split("/")
        self.type = parts[0].lower() if parts and parts[0] else ""
        self.namespace = "/".join(urllib.parse.unquote(p) for p in parts[1:-1]).lower()
        self.name = urllib.parse.unquote(parts[-1]) if len(parts) > 1 else ""
        self.version = urllib.parse.unquote(version)
        self.qualifiers = dict(urllib.parse.parse_qsl(qualifiers.partition("#")[0]))


def components(bom):
    """Every component of the SBOM, nested ones included."""
    pending = list(bom.get("components") or [])
    while pending:
        component = pending.pop(0)
        if isinstance(component, dict):
            yield component
            pending.extend(component.get("components") or [])


def package_versions(props):
    tree = ElementTree.parse(props)
    versions = {}
    for item in tree.iter():
        if item.tag.rpartition("}")[2] == "PackageVersion" and item.get("Include") and item.get("Version"):
            versions[item.get("Include").lower()] = item.get("Version")
    return versions


def check(bom, arch, versions):
    problems = []
    if not isinstance(bom, dict) or bom.get("bomFormat") != "CycloneDX":
        return {}, ["not a CycloneDX document (bomFormat is not CycloneDX)"]
    if not isinstance(bom.get("specVersion"), str):
        problems.append("no specVersion")

    all_components = list(components(bom))
    if not any(c.get("type") == "operating-system" and c.get("name") == "ubuntu" for c in all_components):
        problems.append("no operating-system component named ubuntu")

    purls = [Purl(c["purl"]) for c in all_components if isinstance(c.get("purl"), str)]
    counts = collections.Counter(p.type or "(unparsed)" for p in purls)

    debs = [p for p in purls if p.type == "deb" and p.namespace == "ubuntu"]
    if not debs:
        problems.append("no pkg:deb/ubuntu/ packages")
    for p in debs:
        print(f"deb: {p.text}")
        # Syft gives no arch to some entries of a chiseled image's dpkg status (gcc-14, for one), so only an arch
        # that is given has to match: one of another platform would mean the wrong image was scanned.
        given = p.qualifiers.get("arch")
        if given is not None and given not in (arch, "all"):
            problems.append(f"{p.text}: arch is {given!r}, not {arch!r} or 'all'")
    for name in DEB_REQUIRED:
        if not any(p.name == name and p.qualifiers.get("arch") == arch for p in debs):
            problems.append(f"no pkg:deb/ubuntu/{name}@...?arch={arch}")

    nugets = [p for p in purls if p.type == "nuget"]
    for name in RUNTIME_PACKAGES:
        version = versions.get(name.lower())
        if version is None:
            problems.append(f"{name} has no PackageVersion in Directory.Packages.props")
            continue
        found = sorted({p.version for p in nugets if p.name.lower() == name.lower()})
        if version not in found:
            seen = f" (found {', '.join(found)})" if found else ""
            problems.append(f"no pkg:nuget/{name}@{version}{seen}")
    return counts, problems


def main(argv):
    parser = argparse.ArgumentParser(description="Checks the CycloneDX SBOM of one platform of the gateway image.")
    parser.add_argument("--arch", required=True, help="the platform's Debian architecture, such as amd64 or arm64")
    parser.add_argument("--props", type=Path, default=ROOT / "Directory.Packages.props")
    parser.add_argument("sbom", type=Path)
    args = parser.parse_args(argv)
    try:
        with args.sbom.open(encoding="utf-8") as f:
            bom = json.load(f)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        print(f"{args.sbom}: cannot be read as JSON: {error}", file=sys.stderr)
        return 2
    try:
        versions = package_versions(args.props)
    except (OSError, ElementTree.ParseError) as error:
        print(f"{args.props}: cannot be read: {error}", file=sys.stderr)
        return 2

    counts, problems = check(bom, args.arch, versions)
    print(f"{args.sbom}: {sum(counts.values())} components with a package URL", end="")
    print("".join(f", {name} {count}" for name, count in sorted(counts.items())))
    for problem in problems:
        print(f"{args.sbom}: {problem}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

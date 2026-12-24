#!/usr/bin/env python3
"""Line coverage of Gravenward.Core and Gravenward.Audit from Cobertura reports (T25, TST-1). Standard library only.

    python3 -I scripts/coverage-summary.py <folder> [<assembly>...]

Reads every Cobertura report under <folder> (coverlet.MTP names them *.cobertura*.xml), one per test project, and
merges them: a line counts as covered when any report gives it a hit, and as a line once however many reports or
classes list it (by package, file and line number). The assemblies default to Gravenward.Core and Gravenward.Audit.
Prints each assembly's line coverage, writes a table to $GITHUB_STEP_SUMMARY when that is set, and emits a GitHub
Actions ::warning:: for each assembly below the 80% target of TST-1. Coverage below the target never fails: exit 0.
Exit 1 when there is no report or an assembly is in none of them (coverage was not collected as CI expects), 2 for a
usage error or a report that cannot be read.
"""

import math
import os
import sys
import xml.etree.ElementTree as ElementTree
from pathlib import Path, PurePosixPath, PureWindowsPath

TARGET = 80.0
DEFAULT_ASSEMBLIES = ["Gravenward.Core", "Gravenward.Audit"]


def read_lines(report, assemblies, lines):
    """Adds report's lines of the given assemblies to lines: {assembly: {(file, number): covered}}."""
    root = ElementTree.parse(report).getroot()
    # A file name is relative to the report's one <source> folder, which differs between reports, or absolute (with a
    # deterministic build, /_/src/...); key lines by the full name so that reports agree.
    sources = [s.text or "" for s in root.findall("./sources/source")]
    found = set()
    for package in root.iter("package"):
        name = package.get("name")
        if name not in assemblies:
            continue
        found.add(name)
        merged = lines.setdefault(name, {})
        for cls in package.iter("class"):
            filename = cls.get("filename", "")
            absolute = PurePosixPath(filename).is_absolute() or PureWindowsPath(filename).is_absolute()
            if len(sources) == 1 and not absolute:
                filename = sources[0].rstrip("/\\") + "/" + filename
            # Only the class's own <lines>, not those repeated under <methods>.
            for line in cls.findall("./lines/line"):
                key = (filename, int(line.get("number")))
                merged[key] = merged.get(key, False) or int(line.get("hits", "0")) > 0
    return found


def main(args):
    if not args or args[0].startswith("-"):
        print(__doc__.strip().splitlines()[2].strip(), file=sys.stderr)
        return 2
    folder = Path(args[0])
    assemblies = args[1:] or DEFAULT_ASSEMBLIES
    reports = sorted(p for p in folder.rglob("*.xml") if ".cobertura" in p.name)
    if not reports:
        print(f"no Cobertura report under {folder}")
        return 1

    lines = {}
    for report in reports:
        try:
            found = read_lines(report, assemblies, lines)
        except (OSError, ElementTree.ParseError, ValueError) as error:
            print(f"{report}: cannot be read: {error}", file=sys.stderr)
            return 2
        print(f"{report.relative_to(folder)}: {', '.join(sorted(found)) or 'none of the assemblies'}")

    missing = [a for a in assemblies if a not in lines]
    rows = []
    for assembly in assemblies:
        if assembly in missing:
            continue
        covered = sum(1 for hit in lines[assembly].values() if hit)
        total = len(lines[assembly])
        percent = 100.0 * covered / total if total else 0.0
        # Rounded down, so a figure just under the target never shows as 80.0%.
        shown = math.floor(percent * 10) / 10
        rows.append((assembly, covered, total, percent, shown))
        print(f"{assembly}: {shown:.1f}% line coverage ({covered} of {total} lines)")
        if percent < TARGET:
            print(f"::warning title=Line coverage below {TARGET:.0f}%::{assembly} has {shown:.1f}% line coverage "
                  f"({covered} of {total} lines), below the {TARGET:.0f}% target of TST-1")
    for assembly in missing:
        print(f"{assembly}: in none of the {len(reports)} reports")

    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as file:
            file.write("### Line coverage (TST-1, target 80%)\n\n")
            file.write("| Assembly | Line coverage | Lines covered | Target met |\n|---|---|---|---|\n")
            for assembly, covered, total, percent, shown in rows:
                file.write(f"| {assembly} | {shown:.1f}% | {covered} of {total} | "
                           f"{'yes' if percent >= TARGET else 'no'} |\n")
            for assembly in missing:
                file.write(f"| {assembly} | not collected | | |\n")
            file.write(f"\nMerged from {len(reports)} Cobertura reports of the unit test projects.\n")
    return 1 if missing else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

#!/usr/bin/env python3
"""Prints the CHANGELOG.md section of a release, the gate and the body of the release workflow (T26, REL-6).
Standard library only.

    python3 -I scripts/release-notes.py [--changelog <CHANGELOG.md>] --version <version> [--output <file>]
    python3 -I scripts/release-notes.py [--changelog <CHANGELOG.md>] --newest
    git tag --list 'v*.*.*' | python3 -I scripts/release-notes.py --is-highest <version>

The changelog follows Keep a Changelog 1.1.0: `## [Unreleased]` first, then one section per release, newest first,
each headed by its version in brackets, a spaced hyphen and the release date:

    ## [0.1.0-rc.1] - 2027-01-15
    ## [0.1.0] - 2027-02-01

<version> is a SemVer 2.0.0 version without the leading v of its tag, a pre-release suffix allowed (0.1.0-rc.1) and
build metadata (+...) not, since a container image tag cannot hold a +. A release candidate has a section of its own,
headed by its full version; the final release has its own too, which may repeat what the candidates listed. The
release section is written by moving the Unreleased entries under a new header in the pull request that prepares the
release; this script never edits the file.

--version prints the body of that version's section: every line after its header up to the next `## ` header, with
leading and trailing blank lines and the link reference definitions at the end of the file (`[0.1.0]: https://...`)
left out. It fails when the section is missing, appears twice or has no text. --newest prints the version of the first
release section, the one under Unreleased. Either fails on a `## [` header that is neither `## [Unreleased]` nor a
release header of the form above, so that a mistyped header is never skipped. A line inside a fenced code block (from
a line of three or more ` or ~ to a line of at least as many of the same) is never a header.

--is-highest reads tag names from standard input, one per line, and prints `true` when <version>, which must have no
pre-release suffix, is at least as high in SemVer order as every tag v<X.Y.Z> without a pre-release suffix, and
`false` otherwise; any other tag is ignored. The release workflow moves `latest` only on `true`.

Exit 0 found (or true or false printed), 1 not found or the file breaks these rules, 2 usage error or a file that
cannot be read.
"""

import argparse
import datetime
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# SemVer 2.0.0 (https://semver.org/spec/v2.0.0.html), its suggested regular expression without build metadata.
IDENT = r"(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)"
VERSION = re.compile(rf"\A(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:-{IDENT}(?:\.{IDENT})*)?\Z")
RELEASE_HEADER = re.compile(r"\A## \[(?P<version>[^\]]+)\] - (?P<date>[0-9]{4}-[0-9]{2}-[0-9]{2})\Z")
UNRELEASED_HEADER = "## [Unreleased]"
LINK_DEFINITION = re.compile(r"\A\[[^\]]+\]:\s*\S+")
# CommonMark's fenced code blocks: up to three spaces of indentation, then three or more backticks or tildes.
FENCE = re.compile(r"\A {0,3}(?P<fence>`{3,}|~{3,})")


class ChangelogError(Exception):
    pass


def parse(text):
    """Returns the release sections in file order as (version, line number, body lines)."""
    sections = []
    current = None
    fence = None
    for number, line in enumerate(text.splitlines(), start=1):
        line = line.rstrip()
        opening = FENCE.match(line)
        if opening and opening["fence"][0] == "`" and "`" in line[opening.end():]:
            opening = None  # an inline code span, not a fence: a backtick fence's info string has no backtick
        in_fence = fence is not None or opening is not None
        if fence is not None:
            # Closed by a line of the same character, at least as long, with nothing after it.
            if opening and opening["fence"][0] == fence[0] and len(opening["fence"]) >= len(fence) \
                    and line.strip() == opening["fence"]:
                fence = None
        elif opening:
            fence = opening["fence"]
        if not in_fence and line.startswith("## "):
            current = None
            if line == UNRELEASED_HEADER:
                continue
            match = RELEASE_HEADER.match(line)
            if not match:
                if line.startswith("## ["):
                    raise ChangelogError(
                        f"line {number}: {line!r} is not '## [Unreleased]' or a release header "
                        "'## [<version>] - YYYY-MM-DD'")
                continue
            version, date = match["version"], match["date"]
            if not VERSION.match(version):
                raise ChangelogError(f"line {number}: {version!r} is not a SemVer version without build metadata")
            try:
                datetime.date.fromisoformat(date)
            except ValueError:
                raise ChangelogError(f"line {number}: {date!r} is not a date") from None
            current = (version, number, [])
            sections.append(current)
        elif current is not None:
            current[2].append(line)
    return sections


def body(lines):
    lines = list(lines)
    while lines and (not lines[-1].strip() or LINK_DEFINITION.match(lines[-1])):
        lines.pop()
    while lines and not lines[0].strip():
        lines.pop(0)
    return "\n".join(lines)


def section(text, version):
    if not VERSION.match(version):
        raise ChangelogError(f"{version!r} is not a SemVer version without build metadata (and without a leading v)")
    found = [s for s in parse(text) if s[0] == version]
    if not found:
        raise ChangelogError(f"no section '## [{version}] - YYYY-MM-DD'")
    if len(found) > 1:
        lines = ", ".join(str(s[1]) for s in found)
        raise ChangelogError(f"section {version} appears {len(found)} times (lines {lines})")
    notes = body(found[0][2])
    if not notes:
        raise ChangelogError(f"section {version} (line {found[0][1]}) has no text")
    return notes


def newest(text):
    sections = parse(text)
    if not sections:
        raise ChangelogError("no release section '## [<version>] - YYYY-MM-DD' under Unreleased")
    return sections[0][0]


def is_highest(version, tags):
    if not VERSION.match(version) or "-" in version:
        raise ChangelogError(f"{version!r} is not a SemVer version without a pre-release suffix or build metadata")
    key = tuple(int(part) for part in version.split("."))
    for tag in tags:
        other = tag[1:] if tag.startswith("v") else ""
        if VERSION.match(other) and "-" not in other and tuple(int(part) for part in other.split(".")) > key:
            return False
    return True


def main(argv):
    parser = argparse.ArgumentParser(description="Prints the CHANGELOG.md section of a release.")
    parser.add_argument("--changelog", type=Path, default=ROOT / "CHANGELOG.md")
    which = parser.add_mutually_exclusive_group(required=True)
    which.add_argument("--version", help="the release's version, without the leading v of its tag")
    which.add_argument("--newest", action="store_true", help="print the version of the newest release section")
    which.add_argument("--is-highest", metavar="VERSION",
                       help="print true if VERSION is the highest release among the tags on standard input")
    parser.add_argument("--output", type=Path, help="write the section to this file instead of standard output")
    args = parser.parse_args(argv)
    if args.output and not args.version:
        parser.error("--output goes with --version")
    if args.is_highest is not None:
        try:
            print("true" if is_highest(args.is_highest, sys.stdin.read().split()) else "false")
        except ChangelogError as error:
            print(f"--is-highest: {error}", file=sys.stderr)
            return 1
        return 0
    try:
        text = args.changelog.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as error:
        print(f"{args.changelog}: cannot be read: {error}", file=sys.stderr)
        return 2
    try:
        result = newest(text) if args.newest else section(text, args.version)
    except ChangelogError as error:
        print(f"{args.changelog}: {error}", file=sys.stderr)
        return 1
    if args.output:
        try:
            args.output.write_text(result + "\n", encoding="utf-8")
        except OSError as error:
            print(f"{args.output}: cannot be written: {error}", file=sys.stderr)
            return 2
    else:
        print(result)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

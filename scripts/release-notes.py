#!/usr/bin/env python3
"""Prints the CHANGELOG.md section of a release, the gate and the body of the release workflow (T26, REL-6).
Standard library only.

    python3 -I scripts/release-notes.py [--changelog <CHANGELOG.md>] --version <version> [--output <file>]
    python3 -I scripts/release-notes.py [--changelog <CHANGELOG.md>] --newest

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
release header of the form above, so that a mistyped header is never skipped. Exit 0 found, 1 not found or the file
breaks these rules, 2 usage error or a file that cannot be read.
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


class ChangelogError(Exception):
    pass


def parse(text):
    """Returns the release sections in file order as (version, line number, body lines)."""
    sections = []
    current = None
    for number, line in enumerate(text.splitlines(), start=1):
        line = line.rstrip()
        if line.startswith("## "):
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


def main(argv):
    parser = argparse.ArgumentParser(description="Prints the CHANGELOG.md section of a release.")
    parser.add_argument("--changelog", type=Path, default=ROOT / "CHANGELOG.md")
    which = parser.add_mutually_exclusive_group(required=True)
    which.add_argument("--version", help="the release's version, without the leading v of its tag")
    which.add_argument("--newest", action="store_true", help="print the version of the newest release section")
    parser.add_argument("--output", type=Path, help="write the section to this file instead of standard output")
    args = parser.parse_args(argv)
    if args.output and args.newest:
        parser.error("--output goes with --version")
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

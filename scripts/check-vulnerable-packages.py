#!/usr/bin/env python3
"""Reads the JSON report of `dotnet package list --vulnerable --include-transitive --format json` (T25, NFR-6).
Standard library only.

    python3 -I scripts/check-vulnerable-packages.py <report.json> <exit code of the command> <solution.slnx>

Prints every vulnerable package, top-level or transitive, with its project, framework, severity and advisory, and every
problem the report lists. Fails (exit 1) on any vulnerable package of any severity, on any problem (an error, or a
warning such as an audit source that gave no vulnerability data, which would make an empty report mean nothing), on a
command that exited non-zero, and when the report does not list every project of the solution. Exit 2 for a usage
error or a report or solution that cannot be read.
"""

import json
import sys
import xml.etree.ElementTree as ElementTree
from pathlib import PurePosixPath


def solution_projects(path):
    """The project paths of a .slnx file, relative to its folder, with forward slashes."""
    root = ElementTree.parse(path).getroot()
    return sorted(str(PurePosixPath(p.get("Path").replace("\\", "/"))) for p in root.iter("Project"))


def main(args):
    if len(args) != 3:
        print(__doc__.strip().splitlines()[3].strip(), file=sys.stderr)
        return 2
    report_path, code_text, solution = args
    try:
        code = int(code_text)
    except ValueError:
        print(f"exit code {code_text!r} is not a number", file=sys.stderr)
        return 2
    try:
        expected = solution_projects(solution)
    except (OSError, ElementTree.ParseError) as error:
        print(f"{solution}: cannot be read: {error}", file=sys.stderr)
        return 2
    try:
        with open(report_path, encoding="utf-8") as file:
            text = file.read()
    except (OSError, UnicodeDecodeError) as error:
        print(f"{report_path}: cannot be read: {error}", file=sys.stderr)
        return 2
    try:
        report = json.loads(text)
    except ValueError as error:
        print(f"{report_path}: not JSON ({error}); the command printed:\n{text}")
        return 1
    if not isinstance(report, dict) or not all(
            isinstance(item, dict) for key in ("problems", "projects") for item in report.get(key, [])):
        print(f"{report_path}: not the report shape this script reads; the command printed:\n{text}", file=sys.stderr)
        return 2

    failed = code != 0
    if failed:
        print(f"the command exited {code}")
    print(f"sources: {', '.join(report.get('sources', [])) or '(none listed)'}")
    for problem in report.get("problems", []):
        where = f"{problem['project']}: " if problem.get("project") else ""
        print(f"problem ({problem.get('level', '?')}): {where}{problem.get('text', '')}")
        failed = True

    findings = 0
    listed = set()
    for project in report.get("projects", []):
        path = project.get("path", "")
        listed.add(path)
        for framework in project.get("frameworks", []):
            for kind in ("topLevelPackages", "transitivePackages"):
                for package in framework.get(kind, []):
                    for vulnerability in package.get("vulnerabilities", []):
                        findings += 1
                        print(f"vulnerable: {package.get('id')} {package.get('resolvedVersion')} "
                              f"({'top-level' if kind == 'topLevelPackages' else 'transitive'}) in {path} "
                              f"[{framework.get('framework')}]: {vulnerability.get('severity') or 'unknown severity'}, "
                              f"{vulnerability.get('advisoryurl')}")

    # The report gives full paths; the solution, paths relative to its folder.
    missing = [p for p in expected if not any(path.endswith("/" + p) or path == p for path in listed)]
    for project in missing:
        print(f"not in the report: {project}")
    failed = failed or bool(missing) or findings > 0

    print(f"{len(listed)} projects of {len(expected)} in {solution} checked, {findings} vulnerable package "
          f"{'entry' if findings == 1 else 'entries'}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

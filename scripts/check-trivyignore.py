#!/usr/bin/env python3
"""Checks the entries of .trivyignore, the image scan's accepted findings (T25, NFR-6). Standard library only.

    python3 -I scripts/check-trivyignore.py [--today YYYY-MM-DD] [<.trivyignore>]

The default file is .trivyignore at the root of this repository, and the default day is today in UTC. Each entry is
one line:

    <ID> exp:<review-by> added:<date added> reason: <why the finding is accepted>

<ID> is a CVE ID, or a GHSA ID for a finding without one; both dates are YYYY-MM-DD; the review-by date is after the
date added and no more than 90 days later, and the date added is not after today. An entry fails once its review-by
date is reached: Trivy reads exp: as the entry's expiry and stops honouring it from the start of that day (UTC), so
the scan would fail on the finding again then too. Blank lines and lines starting with # are comments. Prints
file:line: what for each problem; exit 0 all entries are valid, 1 some are not, 2 usage error or a file that cannot be
read.
"""

import datetime
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MAX_DAYS = 90
ID = re.compile(r"\A(?:CVE-[0-9]{4}-[0-9]{4,}|GHSA(?:-[23456789cfghjmpqrvwx]{4}){3})\Z")
DATE = re.compile(r"\A[0-9]{4}-[0-9]{2}-[0-9]{2}\Z")
ENTRY = re.compile(r"\A(?P<id>\S+)\s+exp:(?P<exp>\S+)\s+added:(?P<added>\S+)\s+reason:(?P<reason>.*)\Z")


def parse_date(text):
    if not DATE.match(text):
        return None
    try:
        return datetime.date.fromisoformat(text)
    except ValueError:
        return None


def check_line(line, today):
    """Returns the problems of one entry line, an empty list when it is valid."""
    match = ENTRY.match(line)
    if not match:
        return ["not an entry of the form '<ID> exp:<review-by> added:<date added> reason: <text>'"]
    problems = []
    if not ID.match(match["id"]):
        problems.append(f"{match['id']!r} is not a CVE or GHSA ID")
    reason = match["reason"].strip()
    if not reason:
        problems.append("the reason is empty")
    # Trivy takes the first field that starts with exp: as the expiry; a second one would only confuse a reader.
    if any(field.startswith("exp:") for field in reason.split()):
        problems.append("the reason holds another exp: field")
    review_by = parse_date(match["exp"])
    added = parse_date(match["added"])
    if review_by is None:
        problems.append(f"review-by date {match['exp']!r} is not a date in the form YYYY-MM-DD")
    if added is None:
        problems.append(f"date added {match['added']!r} is not a date in the form YYYY-MM-DD")
    if review_by is None or added is None:
        return problems
    if added > today:
        problems.append(f"date added {added} is after today ({today})")
    if review_by <= added:
        problems.append(f"review-by date {review_by} is not after the date added ({added})")
    elif (review_by - added).days > MAX_DAYS:
        problems.append(f"review-by date {review_by} is {(review_by - added).days} days after the date added "
                        f"({added}), more than {MAX_DAYS}")
    if today >= review_by:
        problems.append(f"review-by date {review_by} reached (today is {today}): review the finding, then remove the "
                        "entry or add it again with new dates")
    return problems


def main(args):
    today = datetime.datetime.now(datetime.timezone.utc).date()
    if len(args) >= 2 and args[0] == "--today":
        today = parse_date(args[1])
        if today is None:
            print(f"--today {args[1]!r} is not a date in the form YYYY-MM-DD", file=sys.stderr)
            return 2
        args = args[2:]
    if len(args) > 1 or (args and args[0].startswith("-")):
        print(__doc__.strip().splitlines()[2].strip(), file=sys.stderr)
        return 2
    path = Path(args[0]) if args else ROOT / ".trivyignore"
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError) as error:
        print(f"{path}: cannot be read: {error}", file=sys.stderr)
        return 2

    failed = False
    entries = 0
    seen = {}
    for number, raw in enumerate(lines, start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        entries += 1
        problems = check_line(line, today)
        finding = line.split()[0]
        if finding in seen:
            problems.append(f"{finding} is listed again (first on line {seen[finding]})")
        seen.setdefault(finding, number)
        for problem in problems:
            print(f"{path}:{number}: {problem}")
        failed = failed or bool(problems)
    print(f"{path}: {entries} entries, {'some not valid' if failed else 'all valid'} on {today}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

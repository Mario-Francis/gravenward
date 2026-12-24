#!/usr/bin/env python3
"""Line edits and result checks for scripts/tamper-test.sh (T17, TST-5). Standard library only.

Run with python3 -I. The script calls it as:
    tamper-edit.py anchors <folder> <out>               write the anchors of an untouched chain; print their count
    tamper-edit.py field-change <folder>                change one value in the middle of the first file
    tamper-edit.py delete-line <folder>                 remove one entry from the middle of a file
    tamper-edit.py swap-lines <folder>                  swap two neighbouring entries
    tamper-edit.py cut-end <folder> <count> <anchors>   remove the last <count> entries of the newest file
    tamper-edit.py replace-file <folder> <other>        put the second file of another chain in place of the second file
    tamper-edit.py rewrite-target <folder> <anchors>    choose the entry and the change for Gravenward.ChainRewrite
    tamper-edit.py judge <case> <exit> <json> <expect>  read what verify reported; print one result line

An edit changes the folder in place and prints what verify should report, as one JSON object; rewrite-target prints
that, then the seq, member and JSON value to pass to the rewrite tool, one per line. An edit that the folder or the
anchors give no way to check exits 3 and prints why. judge exits 0 when verify reported what was expected, else 1.
Lines are kept as bytes, so every line not edited stays exactly as written, and bytes after the last LF stay too, except
where the end is cut off. Hashes are never computed here: the rewrite tool uses the C# hash rules (section 7.3).
"""

import json
import re
import sys
from pathlib import Path

LOG_NAME = re.compile(r"^audit-(\d{6})\.jsonl$")
UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
TS_MILLISECONDS = re.compile(rb'"ts":"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d\d)(\d)Z"')
REWRITE_FROM_END = 50
NOT_CHECKABLE = 3


class NotCheckable(Exception):
    """The edit cannot be checked with this folder or these anchors."""


class LogFile:
    """One log file: its complete lines without their LF, and any bytes after the last LF."""

    def __init__(self, path):
        self.path = path
        self.name = path.name
        data = path.read_bytes()
        cut = data.rfind(b"\n") + 1
        self.lines = data[:cut].split(b"\n")[:-1] if cut else []
        self.tail = data[cut:]

    def seq(self, line):
        """The seq of the entry at a 1-based line."""
        return json.loads(self.lines[line - 1])["seq"]

    def write(self, lines, tail):
        self.path.write_bytes(b"".join(line + b"\n" for line in lines) + tail)


def log_files(folder):
    """The folder's log files in number order (section 7.5), as the verify tool lists them."""
    found = []
    for path in Path(folder).iterdir():
        match = LOG_NAME.match(path.name)
        if match and int(match.group(1)) >= 1 and path.is_file():
            found.append((int(match.group(1)), path))
    found.sort()
    if not found:
        raise SystemExit("tamper-edit: %s holds no audit log files" % folder)
    return [LogFile(path) for _, path in found]


def instance_id(folder, files):
    path = Path(folder) / "instance_id"
    if path.is_file():
        return path.read_text(encoding="utf-8").strip()
    for log in files:
        if log.lines:
            return json.loads(log.lines[0])["instance_id"]
    raise SystemExit("tamper-edit: %s has no instance_id file and no entries" % folder)


def normalize_instance(value):
    """As the verify tool compares anchors: a UUID in lowercase, anything else as it is."""
    return value.lower() if UUID.match(value) else value


def chain_range(files):
    with_lines = [log for log in files if log.lines]
    if not with_lines:
        raise SystemExit("tamper-edit: the log files hold no entries")
    return with_lines[0].seq(1), with_lines[-1].seq(len(with_lines[-1].lines))


def anchored_seqs(anchors_path, instance, files):
    """Seq numbers of the chain's own anchors in the anchors file that lie within the chain."""
    first, last = chain_range(files)
    wanted = normalize_instance(instance)
    seqs = set()
    with open(anchors_path, "rb") as anchors:
        for raw in anchors:
            raw = raw.strip().lstrip(b"\xef\xbb\xbf")
            if not raw:
                continue
            anchor = json.loads(raw)
            seq = anchor.get("seq")
            # As the verify tool reads it: a JSON integer, or a string of decimal digits.
            if isinstance(seq, str) and re.match(r"^[0-9]+$", seq):
                seq = int(seq)
            if (isinstance(anchor.get("instance_id"), str) and normalize_instance(anchor["instance_id"]) == wanted
                    and isinstance(seq, int) and not isinstance(seq, bool) and first <= seq <= last):
                seqs.add(seq)
    return seqs


def locate(files, seq):
    """The file and 1-based line of the entry with the seq, or None."""
    for log in files:
        if log.lines and log.seq(1) <= seq <= log.seq(len(log.lines)):
            line = seq - log.seq(1) + 1
            if line <= len(log.lines) and log.seq(line) == seq:
                return log, line
            for number in range(1, len(log.lines) + 1):
                if log.seq(number) == seq:
                    return log, number
    return None


def pick(files, preferred, least):
    """The preferred file if it has at least `least` complete lines, else the file with the most."""
    if len(preferred.lines) >= least:
        return preferred
    largest = max(files, key=lambda log: len(log.lines))
    if len(largest.lines) < least:
        raise NotCheckable("no log file has %d complete lines" % least)
    return largest


def changed_value(line):
    """A copy of the line with one value changed and still in canonical form, and the member, old and new value.

    A decision entry gets the other decision; any other entry the last digit of its ts milliseconds. Both edits keep the
    member order and need no escaping, so the line stays canonical and only its hash no longer matches."""
    entry = json.loads(line)
    candidates = []
    if entry.get("decision") in ("allow", "deny"):
        new = "deny" if entry["decision"] == "allow" else "allow"
        old_bytes = b'"decision":"' + entry["decision"].encode() + b'"'
        if line.count(old_bytes) == 1:
            candidates.append(("decision", new, line.replace(old_bytes, b'"decision":"' + new.encode() + b'"')))
    matches = TS_MILLISECONDS.findall(line)
    if len(matches) == 1:
        head, digit = matches[0]
        new_ts = (head + str((int(digit) + 1) % 10).encode() + b"Z").decode()
        candidates.append(("ts", new_ts, TS_MILLISECONDS.sub(b'"ts":"' + new_ts.encode() + b'"', line)))
    for member, new, edited in candidates:
        expected = dict(entry)
        expected[member] = new
        if json.loads(edited) == expected:
            return member, entry[member], new, edited
    raise NotCheckable("the entry at the chosen line has no decision or ts this script can change")


def print_expect(expect):
    print(json.dumps(expect, separators=(",", ":")))


def write_anchors(folder, out):
    """Section 7.8 shape: the last entry of each file, and the newest entry (the last of the newest non-empty file)."""
    files = log_files(folder)
    instance = instance_id(folder, files)
    version = "unknown"
    for log in files:
        for line in log.lines:
            if b'"type":"gateway_start"' in line:
                entry = json.loads(line)
                if entry.get("type") == "gateway_start" and isinstance(entry.get("version"), str):
                    version = entry["version"]
    anchors = []
    for log in files:
        if log.lines:
            entry = json.loads(log.lines[-1])
            anchors.append({"instance_id": instance, "seq": entry["seq"], "hash": entry["hash"], "ts": entry["ts"],
                            "gateway_version": version})
    Path(out).write_text("".join(json.dumps(anchor, separators=(",", ":")) + "\n" for anchor in anchors),
                         encoding="utf-8")
    print(len(anchors))


def field_change(folder):
    files = log_files(folder)
    log = pick(files, files[0], 3)
    line = (len(log.lines) + 1) // 2
    member, old, new, edited = changed_value(log.lines[line - 1])
    log.lines[line - 1] = edited
    log.write(log.lines, log.tail)
    print_expect({"problem": "changed_entry", "file": log.name, "line": line, "seq": log.seq(line),
                  "edit": "%s %s to %s" % (member, old, new)})


def delete_line(folder):
    files = log_files(folder)
    log = pick(files, files[len(files) // 2], 3)
    line = (len(log.lines) + 1) // 2
    removed = log.seq(line)
    after = log.seq(line + 1)
    del log.lines[line - 1]
    log.write(log.lines, log.tail)
    print_expect({"problem": "missing_entry", "file": log.name, "line": line, "seq": after,
                  "edit": "seq %d removed" % removed})


def swap_lines(folder):
    files = log_files(folder)
    log = pick(files, files[-1], 4)
    line = len(log.lines) // 2
    first, second = log.seq(line), log.seq(line + 1)
    log.lines[line - 1], log.lines[line] = log.lines[line], log.lines[line - 1]
    log.write(log.lines, log.tail)
    print_expect({"problem": "reordered_entry", "file": log.name, "line": line, "seq": second,
                  "edit": "seq %d and %d swapped" % (first, second)})


def cut_end(folder, count, anchors_path):
    """Removes the last `count` entries of the newest file, and any bytes after its last LF, which belong to the end
    too. The cut must take an anchored entry: with anchors from an export, it reaches back to the newest anchored entry
    of that file when that lies further back, and a newest file with no anchored entry after its first line cannot be
    checked this way."""
    files = log_files(folder)
    log = [log for log in files if log.lines][-1]
    if len(log.lines) <= count:
        raise NotCheckable("the newest file %s holds %d entries, not more than %d" % (log.name, len(log.lines), count))
    start = len(log.lines) - count + 1
    newest = max(anchored_seqs(anchors_path, instance_id(folder, files), files), default=None)
    if newest is None:
        raise NotCheckable("the anchors file has no anchor within the chain")
    if newest < log.seq(start):
        if newest <= log.seq(1):
            raise NotCheckable("the newest anchor, seq %d, is not in %s after its first line" % (newest, log.name))
        start = locate([log], newest)[1]
    first_cut, last_cut = log.seq(start), log.seq(len(log.lines))
    log.write(log.lines[:start - 1], b"")
    print_expect({"problem": None, "anchor": "missing_from_chain", "min_seq": first_cut,
                  "edit": "seq %d to %d cut from %s" % (first_cut, last_cut, log.name)})


def replace_file(folder, other):
    files = log_files(folder)
    if len(files) < 2:
        raise NotCheckable("the folder holds only one log file")
    others = log_files(other)
    if len(others) < 2:
        raise SystemExit("tamper-edit: the other chain in %s holds only one log file" % other)
    target = files[1]
    target.path.write_bytes(others[1].path.read_bytes())
    print_expect({"problem": "break_between_files", "file": target.name, "line": 1,
                  "edit": "%s replaced with %s of another chain" % (target.name, others[1].name)})


def rewrite_target(folder, anchors_path):
    """An entry near the end of the newest file, or the newest anchored entry if that lies further back, since only an
    anchor at or after the rewritten entry can show the change (section 10.1)."""
    files = log_files(folder)
    log = [log for log in files if log.lines][-1]
    line = max(1, len(log.lines) - REWRITE_FROM_END + 1)
    target = log.seq(line)
    _, last = chain_range(files)
    newest = max(anchored_seqs(anchors_path, instance_id(folder, files), files), default=None)
    if newest is None:
        raise NotCheckable("the anchors file has no anchor within the chain")
    if newest < target:
        target = newest
        log, line = locate(files, target)
    member, old, new, _ = changed_value(log.lines[line - 1])
    print_expect({"problem": None, "anchor": "hash_differs", "min_seq": target,
                  "edit": "%s %s to %s at seq %d, seq %d to %d rehashed" % (member, old, new, target, target, last)})
    print(target)
    print(member)
    print(json.dumps(new))


def count(number, one, many):
    return "%d %s" % (number, one if number == 1 else many)


def words(name):
    return name.replace("_", " ")


def where(finding):
    text = "%s at %s" % (words(finding.get("type", "?")), finding.get("file", "?"))
    if "line" in finding:
        text += " line %d" % finding["line"]
    if "seq" in finding:
        text += ", seq %d" % finding["seq"]
    return text


def anchor_counts(anchors):
    names = ("matched", "hash_differs", "missing_from_chain", "outside_retained_log", "not_checked", "other_instance")
    return ", ".join("%d %s" % (anchors.get(name, 0), words(name)) for name in names if anchors.get(name, 0))


def summary(code, report):
    if report.get("result") == "error":
        return "exit %d, error: %s" % (code, report.get("error", ""))
    text = "exit %d, result %s" % (code, report.get("result"))
    if report.get("problem"):
        text += ", " + where(report["problem"])
    if report.get("anchors"):
        text += ", anchors: " + (anchor_counts(report["anchors"]) or "none")
    return text


def judge(case, code, report_path, expect):
    """Prints one line for the case and returns whether verify reported what the edit should give."""
    code = int(code)
    expect = json.loads(expect)
    try:
        report = json.loads(Path(report_path).read_text(encoding="utf-8").strip().splitlines()[0])
    except (ValueError, IndexError):
        report = {"result": "error", "error": "verify printed no JSON object"}
    anchors = report.get("anchors") or {}
    problem = report.get("problem")

    if expect.get("control"):
        wanted = expect.get("anchors")
        ok = (code == 0 and report.get("result") == "ok" and problem is None and anchors.get("problem_count") == 0
              and anchors.get("not_checked") == 0 and anchors.get("matched", 0) >= 1
              and (wanted is None or anchors.get("matched") == wanted))
        checked = report.get("checked", {})
        if ok:
            detail = "untouched copy: exit 0, %s in %s, %s matched, %s" % (
                count(checked.get("entries", 0), "entry", "entries"),
                count(checked.get("files", 0), "file", "files"),
                count(anchors["matched"], "anchor", "anchors"),
                count(report.get("warning_count", 0), "warning", "warnings"))
            if anchor_counts(anchors) != "%d matched" % anchors["matched"]:
                detail += " (anchors: %s)" % anchor_counts(anchors)
        else:
            detail = "untouched copy should verify with every anchor matched; got " + summary(code, report)
        print_result("ok" if ok else "FAILED", case, detail)
        return ok

    if expect["problem"] is not None:
        ok = (code == 1 and report.get("result") == "problem" and problem is not None
              and problem.get("type") == expect["problem"] and problem.get("file") == expect["file"]
              and problem.get("line") == expect["line"]
              and ("seq" not in expect or problem.get("seq") == expect["seq"]))
        if ok:
            detail = where(problem)
            if expect["problem"] == "break_between_files" and anchors.get("not_checked"):
                detail += "; %s after it not checked" % count(anchors["not_checked"], "anchor", "anchors")
        else:
            wanted = dict(expect, type=expect["problem"])
            detail = "expected %s; got %s" % (where(wanted), summary(code, report))
    else:
        category = expect["anchor"]
        listed = [anchor for anchor in anchors.get("problems", []) if anchor.get("type") == category]
        others = sum(anchors.get(name, 0) for name in ("hash_differs", "missing_from_chain") if name != category)
        ok = (code == 1 and report.get("result") == "problem" and problem is None and anchors.get(category, 0) >= 1
              and others == 0 and listed and all(anchor.get("seq", -1) >= expect["min_seq"] for anchor in listed))
        if ok:
            seqs = ", ".join(str(anchor["seq"]) for anchor in listed)
            detail = "%s: anchor seq %s, no chain problem" % (words(category), seqs)
        else:
            detail = "expected no chain problem and %s for an anchor at seq %d or later; got %s" % (
                words(category), expect["min_seq"], summary(code, report))
    detail += " (%s)" % expect["edit"]
    print_result("caught" if ok else "MISSED", case, detail)
    return ok


def print_result(status, case, detail):
    print("%-8s%-16s%s" % (status, case, detail))


def main(args):
    commands = {
        "anchors": (2, write_anchors),
        "field-change": (1, field_change),
        "delete-line": (1, delete_line),
        "swap-lines": (1, swap_lines),
        "cut-end": (3, lambda folder, count, anchors: cut_end(folder, int(count), anchors)),
        "replace-file": (2, replace_file),
        "rewrite-target": (2, rewrite_target),
    }
    if args and args[0] == "judge" and len(args) == 5:
        return 0 if judge(*args[1:]) else 1
    if not args or args[0] not in commands or len(args) - 1 != commands[args[0]][0]:
        print(__doc__, file=sys.stderr)
        return 2
    try:
        commands[args[0]][1](*args[1:])
    except NotCheckable as reason:
        print(reason)
        return NOT_CHECKABLE
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

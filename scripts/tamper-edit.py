#!/usr/bin/env python3
"""Line edits and result checks for scripts/tamper-test.sh (T17, TST-5). Standard library only.

Run with python3 -I. The script calls it as:
    tamper-edit.py anchors <folder> <out>                   write the anchors of an untouched chain; print their count
    tamper-edit.py field-change <folder>                    change one value in the middle of the first file
    tamper-edit.py delete-line <folder>                     remove one entry from the middle of a file, outside any
                                                            fsync-recovery window
    tamper-edit.py swap-lines <folder>                      swap two neighbouring entries
    tamper-edit.py cut-end <folder> <count> <anchors>       remove the last <count> entries of the newest file
    tamper-edit.py replace-file <folder> <other> <anchors>  put the second file of another chain in place of file 2
    tamper-edit.py rewrite-target <folder> <anchors>        choose the entry and the change for Gravenward.ChainRewrite
    tamper-edit.py set-member <folder> seq <seq> <member> <json>
    tamper-edit.py set-member <folder> request <id> <member> <json>
                                                            set one member of one entry (by seq, or the decision entry
                                                            of a request ID) to a string, integer or boolean (T19)
    tamper-edit.py judge <case> <exit> <json> <expect>      read what verify reported; print one result line
    tamper-edit.py snapshot <folder> <out>                  record the size and SHA-256 of each file in the folder
                                                            but the owner record (gravenward.owner)
    tamper-edit.py unchanged <folder> <snapshot>            exit 1, naming them, if any of those files was changed

An edit changes the folder in place and prints what verify should report, as one JSON object; rewrite-target prints
that, then the seq, member and JSON value to pass to the rewrite tool, one per line. An edit that the folder or the
anchors give no way to check exits 3 and prints why. judge exits 0 when verify reported what was expected, else 1; for
the control, 3 when it passed but no anchor matched, so that the anchor cases cannot be checked. scripts/demo.sh
(T19) uses set-member.
Lines are kept as bytes, so every line not edited stays exactly as written, and bytes after the last LF stay too, except
where the end is cut off. Each step reads whole only the log file it edits: of the others, at most the first or last
line, or a scan line by line. Hashes are never computed here: the rewrite tool uses the C# hash rules (section 7.3).
"""

import hashlib
import json
import re
import shutil
import sys
from pathlib import Path

# fullmatch, and [0-9] with re.ASCII: \d would take other digits, and $ would allow a final LF.
LOG_NAME = re.compile(r"audit-([0-9]{6})\.jsonl", re.ASCII)
OWNER_RECORD = "gravenward.owner"
UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", re.ASCII)
INSTANCE_ID_FILE = re.compile(rb"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\n")
DIGITS = re.compile(r"[0-9]+", re.ASCII)
TS_MILLISECONDS = re.compile(rb'"ts":"([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{2})([0-9])Z"')
REWRITE_FROM_END = 50
# The members that place an entry in the chain.
CHAIN_MEMBERS = ("seq", "prev_hash", "hash", "instance_id")
MAX_INTEGER = 2 ** 53 - 1
NOT_CHECKABLE = 3
CHUNK = 1 << 20


class NotCheckable(Exception):
    """The edit cannot be checked with this folder or these anchors."""


class LogFile:
    """One log file. lines (its complete lines without their LF) and tail (any bytes after the last LF) read the whole
    file on first use; first_line, last_line, line_count and scan do not."""

    def __init__(self, path):
        self.path = path
        self.name = path.name
        self._lines = None
        self._tail = None
        self._first = self._last = self._count = None

    def _load(self):
        if self._lines is None:
            data = self.path.read_bytes()
            cut = data.rfind(b"\n") + 1
            self._lines = data[:cut].split(b"\n")[:-1] if cut else []
            self._tail = data[cut:]

    @property
    def lines(self):
        self._load()
        return self._lines

    @property
    def tail(self):
        self._load()
        return self._tail

    def first_line(self):
        """The first complete line, or None."""
        if self._lines is not None:
            return self._lines[0] if self._lines else None
        if self._first is None:
            parts = []
            with open(self.path, "rb") as stream:
                for chunk in iter(lambda: stream.read(CHUNK), b""):
                    end = chunk.find(b"\n")
                    if end >= 0:
                        parts.append(chunk[:end])
                        self._first = (b"".join(parts),)
                        break
                    parts.append(chunk)
                else:
                    self._first = (None,)
        return self._first[0]

    def last_line(self):
        """The last complete line, or None, read back from the end of the file."""
        if self._lines is not None:
            return self._lines[-1] if self._lines else None
        if self._last is None:
            self._last = (None,)
            with open(self.path, "rb") as stream:
                position = stream.seek(0, 2)
                buffer = b""
                end = None
                while position > 0:
                    step = min(CHUNK, position)
                    position -= step
                    stream.seek(position)
                    buffer = stream.read(step) + buffer
                    if end is None:
                        end = buffer.rfind(b"\n")
                        if end < 0:
                            end = None
                            continue
                    else:
                        end += step
                    start = buffer.rfind(b"\n", 0, end)
                    if start >= 0 or position == 0:
                        self._last = (buffer[start + 1:end],)
                        break
        return self._last[0]

    def line_count(self):
        if self._lines is not None:
            return len(self._lines)
        if self._count is None:
            with open(self.path, "rb") as stream:
                self._count = sum(chunk.count(b"\n") for chunk in iter(lambda: stream.read(CHUNK), b""))
        return self._count

    def scan(self):
        """Each complete line, read a part at a time."""
        if self._lines is not None:
            yield from self._lines
            return
        with open(self.path, "rb") as stream:
            rest = b""
            for chunk in iter(lambda: stream.read(CHUNK), b""):
                parts = (rest + chunk).split(b"\n")
                rest = parts.pop()
                yield from parts

    def seq(self, line):
        """The seq of the entry at a 1-based line."""
        return json.loads(self.lines[line - 1])["seq"]

    def first_seq(self):
        line = self.first_line()
        return None if line is None else json.loads(line)["seq"]

    def last_seq(self):
        line = self.last_line()
        return None if line is None else json.loads(line)["seq"]

    def write(self, lines, tail):
        self.path.write_bytes(b"".join(line + b"\n" for line in lines) + tail)

    def forget(self):
        """Lets go of the lines read, to keep one large file at a time in memory."""
        self._lines = self._tail = None


def log_files(folder):
    """The folder's log files in number order (section 7.5), as the verify tool lists them. None is read yet."""
    found = []
    for path in Path(folder).iterdir():
        match = LOG_NAME.fullmatch(path.name)
        if match and int(match.group(1)) >= 1 and path.is_file():
            found.append((int(match.group(1)), path))
    found.sort()
    if not found:
        raise SystemExit("tamper-edit: %s holds no audit log files" % folder)
    return [LogFile(path) for _, path in found]


def with_entries(files):
    return [log for log in files if log.first_line() is not None]


def newest_with_entries(files):
    for log in reversed(files):
        if log.first_line() is not None:
            return log
    raise SystemExit("tamper-edit: the log files hold no entries")


def instance_id(folder, files):
    """As the verify tool reads it: the instance_id file when it is exactly a lowercase UUID and LF; otherwise, as when
    the file is missing, the instance_id of the first entry."""
    path = Path(folder) / "instance_id"
    if path.is_file():
        data = path.read_bytes()
        if INSTANCE_ID_FILE.fullmatch(data):
            return data[:-1].decode("ascii")
    for log in files:
        line = log.first_line()
        if line is not None:
            instance = json.loads(line).get("instance_id")
            if isinstance(instance, str):
                return instance
            break
    raise SystemExit("tamper-edit: %s has no readable instance_id file, and its first entry no instance_id" % folder)


def normalize_instance(value):
    """As the verify tool compares anchors: a UUID in lowercase, anything else as it is."""
    return value.lower() if UUID.fullmatch(value) else value


def chain_range(files):
    found = with_entries(files)
    if not found:
        raise SystemExit("tamper-edit: the log files hold no entries")
    return found[0].first_seq(), found[-1].last_seq()


def anchored_seqs(anchors_path, instance, files):
    """Seq numbers of the chain's own anchors in the anchors file that lie within the chain."""
    first, last = chain_range(files)
    return {seq for seq in anchor_seqs(anchors_path, instance) if first <= seq <= last}


def anchor_seqs(anchors_path, instance):
    """Seq numbers of every anchor of the instance in the anchors file."""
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
            if isinstance(seq, str) and DIGITS.fullmatch(seq):
                seq = int(seq)
            if (isinstance(anchor.get("instance_id"), str) and normalize_instance(anchor["instance_id"]) == wanted
                    and isinstance(seq, int) and not isinstance(seq, bool)):
                seqs.add(seq)
    return seqs


def locate(files, seq):
    """The file and 1-based line of the entry with the seq, or None. Reads whole only the file whose first seq is the
    last one not above it, since the control showed that seq rises through the files."""
    holder = None
    for log in files:
        first = log.first_seq()
        if first is None:
            continue
        if first > seq:
            break
        holder = log
    if holder is None:
        return None
    line = seq - holder.seq(1) + 1
    if 1 <= line <= len(holder.lines) and holder.seq(line) == seq:
        return holder, line
    for number in range(1, len(holder.lines) + 1):
        if holder.seq(number) == seq:
            return holder, number
    return None


def pick(files, preferred, least):
    """The preferred file if it has at least `least` complete lines, else the file with the most."""
    if preferred.line_count() >= least:
        return preferred
    largest = max(files, key=lambda log: log.line_count())
    if largest.line_count() < least:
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
    """Section 7.8 shape: the last entry of each file, and the newest entry (the last of the newest non-empty file).
    gateway_version is that of the last gateway_start, looked for from the newest file back."""
    files = log_files(folder)
    instance = instance_id(folder, files)
    version = "unknown"
    for log in reversed(files):
        for line in log.scan():
            if b'"type":"gateway_start"' in line:
                entry = json.loads(line)
                if entry.get("type") == "gateway_start" and isinstance(entry.get("version"), str):
                    version = entry["version"]
        if version != "unknown":
            break
    anchors = []
    for log in files:
        line = log.last_line()
        if line is not None:
            entry = json.loads(line)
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


def fsync_recoveries(log):
    """(seq, last_synced_seq) of each chain_recovered entry with reason fsync_failed in the file; -1 for a recovery that
    recorded no last_synced_seq, which knew of no entry on disk."""
    found = []
    for line in log.scan():
        if b"fsync_failed" in line:
            try:
                entry = json.loads(line)
            except ValueError:
                continue
            if (isinstance(entry, dict) and entry.get("type") == "chain_recovered"
                    and entry.get("reason") == "fsync_failed" and isinstance(entry.get("seq"), int)):
                synced = entry.get("last_synced_seq")
                found.append((entry["seq"], synced if isinstance(synced, int) else -1))
    return found


def delete_line(folder):
    """Removes an entry from the middle of a file: the one nearest the middle that no later recorded fsync failure
    could explain the loss of. The verify tool reports a gap as possible_loss_after_fsync_failure, not as tampering,
    when a later chain_recovered with reason fsync_failed has a last_synced_seq before it (section 7.6); this keeps
    clear of last_synced_seq up to the removed seq, one more than that rule needs. When every such entry of the file
    is in such a window, the other files are tried, nearest first."""
    files = log_files(folder)
    preferred = pick(files, files[len(files) // 2], 3)
    start = files.index(preferred)
    order = sorted(range(len(files)), key=lambda index: (abs(index - start), index))
    found = {}
    windows = []
    for index in order:
        log = files[index]
        if log.line_count() < 3:
            continue
        for later in range(index, len(files)):
            if later not in found:
                found[later] = fsync_recoveries(files[later])
        recoveries = [record for later in range(index, len(files)) for record in found[later]]
        middle = (len(log.lines) + 1) // 2
        # Not the first line, whose loss is a break between files, and not the last, which needs one after it.
        for line in sorted(range(2, len(log.lines)), key=lambda number: (abs(number - middle), number)):
            removed = log.seq(line)
            if not any(seq > removed and synced <= removed for seq, synced in recoveries):
                after = log.seq(line + 1)
                del log.lines[line - 1]
                log.write(log.lines, log.tail)
                print_expect({"problem": "missing_entry", "file": log.name, "line": line, "seq": after,
                              "edit": "seq %d removed" % removed})
                return
        windows.append(log.name)
        log.forget()
    seq, synced = min(record for records in found.values() for record in records)
    raise NotCheckable("every entry that could be removed from %s lies before a recorded fsync failure that could "
                       "explain its loss (as at the chain_recovered with seq %d, %s), where verify reports a possible "
                       "loss, not tampering" % (", ".join(windows), seq,
                                                "last_synced_seq %d" % synced if synced >= 0 else "no last_synced_seq"))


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
    log = newest_with_entries(files)
    if len(log.lines) <= count:
        raise NotCheckable("the newest file %s holds %d entries, not more than %d" % (log.name, len(log.lines), count))
    start = len(log.lines) - count + 1
    newest = max(anchored_seqs(anchors_path, instance_id(folder, files), files), default=None)
    if newest is None:
        raise NotCheckable("the anchors file has no anchor within the chain")
    if newest < log.seq(start):
        if newest < log.seq(1):
            raise NotCheckable("the newest anchor, seq %d, is before %s" % (newest, log.name))
        start = locate([log], newest)[1]
    first_cut, last_cut = log.seq(start), log.seq(len(log.lines))
    log.write(log.lines[:start - 1], b"")
    print_expect({"problem": None, "anchor": "missing_from_chain", "min_seq": first_cut,
                  "edit": "seq %d to %d cut from %s" % (first_cut, last_cut, log.name)})


def replace_file(folder, other, anchors_path):
    """Verify stops at the break, so the anchors of the chain after the end of the first file are not checked, and
    none is reported as hash_differs or missing_from_chain."""
    files = log_files(folder)
    if len(files) < 2:
        raise NotCheckable("the folder holds only one log file")
    others = log_files(other)
    if len(others) < 2:
        raise SystemExit("tamper-edit: the other chain in %s holds only one log file" % other)
    before = files[0].last_seq()
    if before is None:
        raise SystemExit("tamper-edit: the first log file of %s holds no entries" % folder)
    after = sum(1 for seq in anchor_seqs(anchors_path, instance_id(folder, files)) if seq > before)
    target = files[1]
    shutil.copyfile(others[1].path, target.path)
    print_expect({"problem": "break_between_files", "file": target.name, "line": 1,
                  "anchors": {"hash_differs": 0, "missing_from_chain": 0, "not_checked": after},
                  "edit": "%s replaced with %s of another chain" % (target.name, others[1].name)})


def rewrite_target(folder, anchors_path):
    """An entry near the end of the newest file, or the newest anchored entry if that lies further back, since only an
    anchor at or after the rewritten entry can show the change (section 10.1)."""
    files = log_files(folder)
    log = newest_with_entries(files)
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


def canonical_member(name, value):
    """The bytes of `"name":value` in canonical form (section 7.3), for a string, integer or boolean value. Python's
    json.dumps with ensure_ascii off escapes a string exactly as RFC 8785 does."""
    if isinstance(value, bool):
        text = "true" if value else "false"
    elif isinstance(value, int):
        if not -MAX_INTEGER <= value <= MAX_INTEGER:
            raise SystemExit("tamper-edit: %d is outside the integers an entry may hold" % value)
        text = str(value)
    elif isinstance(value, str):
        text = json.dumps(value, ensure_ascii=False)
    else:
        raise SystemExit("tamper-edit: set-member sets only a string, integer or boolean value")
    try:
        return (json.dumps(name, ensure_ascii=False) + ":" + text).encode("utf-8")
    except UnicodeEncodeError:
        raise SystemExit("tamper-edit: a lone surrogate cannot be written to an entry") from None


def shown_value(value):
    return value if isinstance(value, str) else json.dumps(value)


def find_decision(files, request_id):
    """The file and 1-based line of the request's decision entry; exactly one must exist."""
    needle = canonical_member("request_id", request_id)
    found = []
    for log in files:
        for number, line in enumerate(log.scan(), 1):
            if needle in line and b'"type":"decision"' in line:
                entry = json.loads(line)
                if entry.get("type") == "decision" and entry.get("request_id") == request_id:
                    found.append((log, number))
    if len(found) != 1:
        raise SystemExit("tamper-edit: %d decision entries for request %s, not 1" % (len(found), request_id))
    return found[0]


def set_member(folder, selector, key, member, value):
    """Sets one top-level member of one entry to a new value of a type section 7.3 allows, keeping the line in
    canonical form: the member keeps its place, so only its hash no longer matches. The members that place an entry in
    the chain are refused, since verify would report a change to one of them as another problem."""
    files = log_files(folder)
    if selector == "seq" and DIGITS.fullmatch(key):
        found = locate(files, int(key))
        if found is None:
            raise SystemExit("tamper-edit: no entry with seq %s" % key)
    elif selector == "request":
        found = find_decision(files, key)
    else:
        raise SystemExit("tamper-edit: set-member takes seq <seq> or request <id>, not %s %s" % (selector, key))
    log, line = found
    if member in CHAIN_MEMBERS:
        raise SystemExit("tamper-edit: set-member does not change %s" % member)
    try:
        new = json.loads(value)
    except ValueError:
        raise SystemExit("tamper-edit: %s is not a JSON value" % value) from None
    text = log.lines[line - 1]
    entry = json.loads(text)
    if member not in entry:
        raise SystemExit("tamper-edit: the entry at seq %d has no member %s" % (entry["seq"], member))
    old = entry[member]
    if type(old) is type(new) and old == new:
        raise SystemExit("tamper-edit: %s is already %s" % (member, value))
    old_bytes, new_bytes = canonical_member(member, old), canonical_member(member, new)
    edited = text.replace(old_bytes, new_bytes)
    expected = dict(entry)
    expected[member] = new
    # Count and comparison together: an integer's bytes can also start a longer number, as 1 does 12.
    if text.count(old_bytes) != 1 or json.loads(edited) != expected:
        raise SystemExit("tamper-edit: cannot change %s in place at seq %d" % (member, entry["seq"]))
    log.lines[line - 1] = edited
    log.write(log.lines, log.tail)
    print_expect({"problem": "changed_entry", "file": log.name, "line": line, "seq": entry["seq"],
                  "edit": "%s %s to %s at seq %d" % (member, shown_value(old), shown_value(new), entry["seq"])})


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
    """Prints one line for the case and returns 0 when verify reported what the edit should give, else 1. A control
    that passed with anchors from an export of which none matched returns NOT_CHECKABLE: the cases that only an anchor
    can catch cannot be checked then, but the others can."""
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
        matched = anchors.get("matched", 0)
        ok = (code == 0 and report.get("result") == "ok" and problem is None and anchors.get("problem_count") == 0
              and anchors.get("not_checked") == 0 and (wanted is None or matched == wanted))
        checked = report.get("checked", {})
        if ok:
            detail = "untouched copy: exit 0, %s in %s, %s matched, %s" % (
                count(checked.get("entries", 0), "entry", "entries"),
                count(checked.get("files", 0), "file", "files"),
                count(matched, "anchor", "anchors"),
                count(report.get("warning_count", 0), "warning", "warnings"))
            if anchor_counts(anchors) != "%d matched" % matched:
                detail += " (anchors: %s)" % (anchor_counts(anchors) or "none")
            if matched == 0:
                detail += "; no anchor matched, so the cases that need one are not checkable"
        else:
            detail = "untouched copy should verify with every anchor matched; got " + summary(code, report)
        print_result("ok" if ok else "FAILED", case, detail)
        return (NOT_CHECKABLE if matched == 0 else 0) if ok else 1

    if expect["problem"] is not None:
        ok = (code == 1 and report.get("result") == "problem" and problem is not None
              and problem.get("type") == expect["problem"] and problem.get("file") == expect["file"]
              and problem.get("line") == expect["line"]
              and ("seq" not in expect or problem.get("seq") == expect["seq"])
              and all(anchors.get(name) == number for name, number in expect.get("anchors", {}).items()))
        if ok:
            detail = where(problem)
            if expect["problem"] == "break_between_files" and anchors.get("not_checked"):
                detail += "; %s after it not checked" % count(anchors["not_checked"], "anchor", "anchors")
        else:
            wanted = dict(expect, type=expect["problem"])
            detail = "expected %s" % where(wanted)
            if expect.get("anchors"):
                detail += " with anchors: " + ", ".join(
                    "%d %s" % (number, words(name)) for name, number in expect["anchors"].items())
            detail += "; got " + summary(code, report)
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
    return 0 if ok else 1


def print_result(status, case, detail):
    print("%-8s%-16s%s" % (status, case, detail))


def file_digest(path, size):
    """SHA-256 of the file's first `size` bytes."""
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        while size > 0:
            chunk = stream.read(min(CHUNK, size))
            if not chunk:
                break
            digest.update(chunk)
            size -= len(chunk)
    return digest.hexdigest()


def snapshot(folder, out):
    """The size and SHA-256 of each file in the folder, links followed, for unchanged. The owner record
    (gravenward.owner, section 7.5) is left out: a running gateway writes it again every 5 seconds, and like the lock
    it is not part of the chain."""
    files = {}
    for path in sorted(Path(folder).iterdir()):
        if path.is_file() and path.name != OWNER_RECORD:
            # Only as many bytes as the size says: a running gateway may append while the file is read.
            size = path.stat().st_size
            files[path.name] = [size, file_digest(path, size)]
    Path(out).write_text(json.dumps(files, indent=0) + "\n", encoding="utf-8")


def unchanged(folder, snapshot_path):
    """Exits 1, naming them, if any file that the snapshot lists is gone or no longer starts with the bytes it had. A
    running gateway only appends to its newest log file, so a file that only grew counts as unchanged."""
    changed = []
    for name, (size, digest) in sorted(json.loads(Path(snapshot_path).read_text(encoding="utf-8")).items()):
        path = Path(folder) / name
        if not path.is_file():
            changed.append("%s is gone" % name)
        elif path.stat().st_size < size:
            changed.append("%s is shorter: %d bytes, was %d" % (name, path.stat().st_size, size))
        elif file_digest(path, size) != digest:
            changed.append("%s has other bytes in its first %d" % (name, size))
    for line in changed:
        print(line)
    return 1 if changed else 0


def main(args):
    commands = {
        "anchors": (2, write_anchors),
        "field-change": (1, field_change),
        "delete-line": (1, delete_line),
        "swap-lines": (1, swap_lines),
        "cut-end": (3, lambda folder, count, anchors: cut_end(folder, int(count), anchors)),
        "replace-file": (3, replace_file),
        "rewrite-target": (2, rewrite_target),
        "set-member": (5, set_member),
        "snapshot": (2, snapshot),
    }
    if args and args[0] == "judge" and len(args) == 5:
        return judge(*args[1:])
    if args and args[0] == "unchanged" and len(args) == 3:
        return unchanged(*args[1:])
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

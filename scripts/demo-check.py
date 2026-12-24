#!/usr/bin/env python3
"""Reads the answers of the Compose stack for scripts/demo.sh (T19, DEMO-1) and checks them. Standard library only.

Run with python3 -I. The script calls it as:
    demo-check.py token <status> <response> <header-out> <username> <client> <role>
                                                          read Keycloak's token response for <username>; check that
                                                          the token is from <client> (azp) and holds <role> (roles);
                                                          only then write the Authorization header to <header-out> (a
                                                          new file, mode 0600); print one line about the token, never
                                                          the token
    demo-check.py request-id <headers>                    print the answer's X-Request-Id
    demo-check.py step <expect> <status> <headers> <body> <audit-folder>
                                                          print the gateway's answer and the request's decision entry,
                                                          and check both against <expect>
    demo-check.py stopped <audit-folder>                  print the last entry, then ok, or FAILED unless every
                                                          file ends in a whole line and the last entry is gateway_stop
    demo-check.py verify <exit> <json> <expect>           print what gravenward verify --json reported, and check it

Exit codes: 0 as expected, 1 not, 2 usage error; step exits 3 when the folder holds no decision entry for the request
yet (a deny entry is written after the answer, section 7.7), so that the script copies the folder again; once it stops
trying, it counts that as not as expected. Only complete lines of the log files are read. Nothing printed holds the
token or any part of it (IDN-8).
"""

import base64
import json
import os
import re
import sys
from pathlib import Path

LOG_NAME = re.compile(r"audit-[0-9]{6}\.jsonl", re.ASCII)
ULID = re.compile(r"[0-9A-HJKMNP-TV-Z]{26}", re.ASCII)
PERMIT_ID = re.compile(rb"<(?:[A-Za-z_][\w.-]*:)?PermitId>([A-Za-z0-9-]{1,40})</")
NOT_YET = 3


def plain(value):
    """Text from an answer or an entry, made safe to print on one line."""
    text = value if isinstance(value, str) else json.dumps(value)
    return "".join(ch if ch.isprintable() else "?" for ch in text)


def outcome(problems, indent="   "):
    if problems:
        print("%sFAILED: %s" % (indent, "; ".join(problems)))
        return 1
    print("%sok" % indent)
    return 0


def read_json(path):
    try:
        return json.loads(Path(path).read_bytes())
    except (OSError, ValueError):
        return None


def token_claims(token):
    """The token's payload, read without any check, only to say whose it is."""
    try:
        part = token.split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
    except (IndexError, ValueError):
        return {}
    return claims if isinstance(claims, dict) else {}


def token(status, response_path, header_path, username, client, role):
    response = read_json(response_path)
    if not isinstance(response, dict):
        response = {}
    access = response.get("access_token")
    if status != "200" or not isinstance(access, str) or not access:
        # An error response holds Keycloak's error code and description, never a token.
        print("the token request was answered %s: %s%s" % (
            plain(status), plain(response.get("error", "no error code")),
            ": " + plain(response.get("error_description")) if response.get("error_description") else ""))
        return 1
    if not re.fullmatch(r"[A-Za-z0-9_.-]+", access, re.ASCII):
        print("the token response holds an access_token that is not a JWT")
        return 1
    # The realm's access tokens carry no preferred_username (only the basic scope), so the user is the one asked for,
    # and the claims the gateway's rules use, the client (azp) and the roles, are checked against what is expected.
    claims = token_claims(access)
    roles = claims.get("roles") if isinstance(claims.get("roles"), list) else []
    azp = claims.get("azp")
    if azp != client or role not in roles:
        print("the token for %s is from client %s with %s; expected client %s with role %s" % (
            plain(username), plain(azp if azp is not None else "none"),
            "roles " + ", ".join(plain(item) for item in roles) if roles else "no roles", plain(client), plain(role)))
        return 1
    descriptor = os.open(header_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="ascii") as header:
        header.write("Authorization: Bearer %s\n" % access)
    expires = response.get("expires_in")
    print("got a token for %s (%s) from client %s, expires in %s s" % (
        plain(username), plain(role), plain(client), expires if isinstance(expires, int) else "?"))
    return 0


def header_value(headers_path, name):
    """The value of a header in the last response of a curl -D file."""
    try:
        blocks = Path(headers_path).read_bytes().decode("latin-1").replace("\r\n", "\n").split("\n\n")
    except OSError:
        return None
    blocks = [block for block in blocks if block.strip()]
    if not blocks:
        return None
    for line in blocks[-1].split("\n")[1:]:
        key, _, value = line.partition(":")
        if key.strip().lower() == name.lower():
            return value.strip()
    return None


def request_id(headers_path):
    value = header_value(headers_path, "X-Request-Id")
    if value is None or not ULID.fullmatch(value):
        return None
    return value


def print_request_id(headers_path):
    value = request_id(headers_path)
    if value is None:
        return 1
    print(value)
    return 0


def decision_entry(folder, wanted):
    """The decision entry of the request in the folder's log files, in file order, or None."""
    needle = b'"request_id":"' + wanted.encode("ascii") + b'"'
    for path in sorted(path for path in Path(folder).iterdir() if LOG_NAME.fullmatch(path.name)):
        data = path.read_bytes()
        for line in data[:data.rfind(b"\n") + 1].split(b"\n"):
            if needle in line:
                entry = json.loads(line)
                if entry.get("type") == "decision" and entry.get("request_id") == wanted:
                    return entry
    return None


def caller_text(caller):
    if caller is None:
        return "none (no token was checked)"
    if not isinstance(caller, dict):
        return plain(caller)
    parts = [plain(caller.get("issuer", "no issuer"))]
    for name, label in (("client", "client"), ("roles", "roles"), ("scopes", "scopes")):
        value = caller.get(name)
        if isinstance(value, list):
            value = ",".join(plain(item) for item in value)
        if value:
            parts.append("%s %s" % (label, plain(value)))
    return ", ".join(parts)


def step(expect, status, headers_path, body_path, folder):
    """expect: status, reason (the gateway's error code, or null for a forwarded answer), decision, audit_reason, route,
    rule and operation (null: left out of the entry), caller (null: left out; else issuer, client and one role it must
    hold, with a subject). A forwarded 200 must hold a PermitId."""
    expect = json.loads(expect)
    problems = []
    rid = request_id(headers_path)
    body = Path(body_path).read_bytes() if Path(body_path).is_file() else b""
    error = None
    permit = None
    if status != "200":
        answer = read_json(body_path)
        if isinstance(answer, dict) and isinstance(answer.get("error"), str):
            error = answer["error"]
            if answer.get("request_id") != rid:
                problems.append("the error body's request_id is not the X-Request-Id header")
    if status == "000":
        text = "no answer from the gateway"
    elif error is not None:
        text = "%s, reason %s" % (status, plain(error))
    elif status == "200":
        permit = PERMIT_ID.search(body)
        text = "200, forwarded to LegacyPermits%s" % (
            ", which gave permit " + permit.group(1).decode("ascii") if permit else "")
    else:
        text = "%s, with no gateway error body" % plain(status)
    print("   answer: %s, request %s" % (text, rid or "(no X-Request-Id)"))
    if expect["status"] == 200 and status == "200" and not permit:
        problems.append("the answer holds no PermitId")
    if status != str(expect["status"]):
        problems.append("expected status %d, got %s" % (expect["status"], plain(status)))
    if error != expect["reason"]:
        problems.append("expected reason %s, got %s" % (expect["reason"] or "none", plain(error or "none")))
    if rid is None:
        print("   audit:  no request ID to look for")
        return outcome(problems + ["the answer has no X-Request-Id"])

    entry = decision_entry(folder, rid)
    if entry is None:
        print("   audit:  no decision entry for request %s in the audit log" % rid)
        outcome(problems + ["no decision entry"])
        return NOT_YET
    print("   audit:  seq %s, decision %s, reason %s, route %s, rule %s, operation %s, caller %s" % (
        entry.get("seq"), plain(entry.get("decision", "?")), plain(entry.get("reason", "?")),
        plain(entry.get("route_id", "none")), plain(entry.get("rule_id", "none")),
        plain(entry.get("operation", "none")),
        caller_text(entry.get("caller"))))
    for member, wanted in (("decision", expect["decision"]), ("reason", expect["audit_reason"]),
                           ("route_id", expect["route"]), ("rule_id", expect["rule"]),
                           ("operation", expect["operation"])):
        if entry.get(member) != wanted:
            problems.append("expected %s in the entry, got %s" % (
                "%s %s" % (member, wanted) if wanted else "no " + member, plain(entry.get(member, "none"))))
    caller = entry.get("caller")
    wanted = expect["caller"]
    if wanted is None:
        if caller is not None:
            problems.append("expected no caller in the entry, got %s" % caller_text(caller))
    elif not (isinstance(caller, dict) and caller.get("issuer") == wanted["issuer"]
              and caller.get("client") == wanted["client"]
              and wanted["role"] in (caller.get("roles") if isinstance(caller.get("roles"), list) else [])):
        problems.append("expected the caller %s, client %s, with role %s; got %s" % (
            wanted["issuer"], wanted["client"], wanted["role"], caller_text(caller)))
    elif not (isinstance(caller.get("sub"), str) and caller["sub"]):
        problems.append("the entry's caller has no sub")
    return outcome(problems)


def counted(number, one, many):
    if not isinstance(number, int):
        return "? " + many
    return "%d %s" % (number, one if number == 1 else many)


def stopped(folder):
    logs = sorted(path for path in Path(folder).iterdir() if LOG_NAME.fullmatch(path.name))
    entries = 0
    last = None
    for path in logs:
        data = path.read_bytes()
        if data and not data.endswith(b"\n"):
            return outcome(["%s ends in a partly written line" % path.name])
        lines = data.split(b"\n")[:-1]
        entries += len(lines)
        if lines:
            try:
                last = json.loads(lines[-1])
            except ValueError:
                return outcome(["the last line of %s is not JSON" % path.name])
    if not isinstance(last, dict):
        return outcome(["the audit copy holds no entries"])
    print("   copy:   %s in %s, the last one seq %s, %s" % (
        counted(entries, "entry", "entries"), counted(len(logs), "file", "files"), last.get("seq"),
        plain(last.get("type", "?"))))
    return outcome([] if last.get("type") == "gateway_stop" else ["the last entry is not gateway_stop"])


def where(problem):
    text = "%s at %s" % (plain(problem.get("type", "?")).replace("_", " "), plain(problem.get("file", "?")))
    if "line" in problem:
        text += " line %s" % problem["line"]
    if "seq" in problem:
        text += ", seq %s" % problem["seq"]
    return text


def verify(code, report_path, expect):
    """expect: {"result": "ok"}, or a tamper-edit.py edit's output: problem, file, line, seq."""
    expect = json.loads(expect)
    try:
        report = json.loads(Path(report_path).read_text(encoding="utf-8").strip().splitlines()[0])
    except (OSError, ValueError, IndexError):
        report = {"result": "error", "error": "verify printed no JSON object"}
    problem = report.get("problem")
    checked = report.get("checked") or {}
    if report.get("result") == "error":
        text = "error: %s" % plain(report.get("error", "?"))
    elif problem:
        text = "%s: %s" % (where(problem), plain(problem.get("detail", "")))
    else:
        text = "%s: %s in %s, seq %s to %s, %s" % (
            plain(report.get("result", "?")), counted(checked.get("entries"), "entry", "entries"),
            counted(checked.get("files"), "file", "files"), checked.get("first_seq", "?"),
            checked.get("last_seq", "?"), counted(report.get("warning_count"), "warning", "warnings"))
    if "edit" in expect:
        print("   edit:   %s, %s line %s" % (plain(expect["edit"]), plain(expect["file"]), expect["line"]))
    print("   verify: exit %s, %s" % (code, text))
    if expect.get("result") == "ok":
        ok = code == "0" and report.get("result") == "ok" and problem is None
        return outcome([] if ok else ["expected exit 0 and result ok"])
    ok = (code == "1" and report.get("result") == "problem" and isinstance(problem, dict)
          and problem.get("type") == expect["problem"] and problem.get("file") == expect["file"]
          and problem.get("line") == expect["line"] and problem.get("seq") == expect["seq"])
    return outcome([] if ok else ["expected exit 1 with %s" % where(dict(expect, type=expect["problem"]))])


def main(args):
    commands = {
        "token": (6, token),
        "request-id": (1, print_request_id),
        "step": (5, step),
        "stopped": (1, stopped),
        "verify": (3, verify),
    }
    if not args or args[0] not in commands or len(args) - 1 != commands[args[0]][0]:
        print(__doc__, file=sys.stderr)
        return 2
    return commands[args[0]][1](*args[1:])


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

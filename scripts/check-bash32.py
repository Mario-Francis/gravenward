#!/usr/bin/env python3
"""Looks for bash 4 and 5 features in shell scripts, which macOS's bash 3.2 does not have (T19). Standard library only.

    python3 -I scripts/check-bash32.py <script>...

Prints file:line: what for each one found; exit 0 none, 1 some, 2 usage error. Comments, single-quoted text and the
bodies of quoted here-documents are skipped, and syntax (operators, builtins and their options) is looked for only
outside quotes, so that text such as '[-1]' or "a |& b" in a string is not taken for code; expansions (${x,,}, $BASHPID)
are looked for in double-quoted text and unquoted here-documents too. A line-based look, not a parser: CI's macOS job
also runs bash -n and --help with /bin/bash 3.2, and neither can see everything, an empty "${array[@]}" under set -u
for one.
"""

import re
import sys

NAME = r"[A-Za-z_][A-Za-z0-9_]*"
# Found outside quotes only.
SYNTAX = [
    (re.compile(r"(?:^|[\s;&|(])(?:declare|local|typeset|readonly)\s+(?:-[a-zA-Z]*\s+)*-[a-zA-Z]*[Anglu]"),
     "declare/local -A, -n, -g, -l or -u (bash 4)"),
    (re.compile(r"(?:^|[\s;&|(])(?:mapfile|readarray|coproc)(?:\s|$)"), "mapfile, readarray or coproc (bash 4)"),
    (re.compile(r"&>>"), "&>> (bash 4)"),
    (re.compile(r"\|&"), "|& (bash 4)"),
    (re.compile(r";;&|(?:^|[^;]);&"), "case ;& or ;;& (bash 4)"),
    (re.compile(r"(?:^|[\s;&|(])wait\s+(?:-[a-zA-Z]*\s+)*-[a-zA-Z]*[nfp]"), "wait -n, -f or -p (bash 4.3+)"),
    (re.compile(r"(?:\[\[|(?:^|[\s;&|(])(?:\[|test))\s+(?:!\s+)?-[vR]\s"), "[[ -v ]], test -v or -R (bash 4.2+)"),
    (re.compile(r"(?:^|[\s;&|(])read\s+(?:-[a-zA-Z]+\s+(?:\S+\s+)?)*-t\s*[0-9]*\."),
     "read -t with a fraction (bash 4)"),
    (re.compile(r"(?:^|[^$\w])\{" + NAME + r"\}(?:<>|>>?|<|>&|<&)"),
     "exec {fd}> and other {var} redirections (bash 4.1)"),
    (re.compile(r"(?:^|[\s;&|(])shopt\s+-s\s+(?:[\w]+\s+)*(?:globstar|lastpipe|direxpand|autocd|checkjobs|"
                r"compat\d+|inherit_errexit|localvar_\w+|assoc_expand_once|patsub_replacement)\b"),
     "a shopt option bash 3.2 does not have"),
    (re.compile(r"(?:^|[^$])\{[^{}\s]+\.\.[^{}\s]+\.\.[^{}\s]+\}"), "{a..b..step} (bash 4)"),
    (re.compile(r"(?:^|[^$])\{-?0[0-9]+\.\.-?[0-9]+\}"), "zero-padded {01..10} (bash 4)"),
    (re.compile(r"(?:^|[\s;&|(])" + NAME + r"\[-[0-9]+\]\+?="), "a negative array index (bash 4.3)"),
]
# printf's format is mostly quoted, so this one is looked for in the line as written, where code has a printf.
PRINTF = re.compile(r"(?:^|[\s;&|(])printf\s")
PRINTF_TIME = re.compile(r"%(?:-?[0-9]*)\([^)]*\)T")
# Found outside single quotes: in code, double-quoted text and unquoted here-documents.
EXPANSION = [
    (re.compile(r"\$\{[!#]?" + NAME + r"(?:\[[^]]*\])?(?:,,?|\^\^?)"), "${x,,} or ${x^^} (bash 4)"),
    (re.compile(r"\$\{[!#]?(?:" + NAME + r"|[@*])(?:\[[^]]*\])?@[QEPAaUuLK]\}"),
     "${x@Q} and the other @ operators (bash 4.4+)"),
    (re.compile(r"\$\{" + NAME + r"\[-[0-9]+\]\}"), "a negative array index (bash 4.3)"),
    (re.compile(r"\$\{" + NAME + r"(?:\[[^]]*\])?:[^}:]*:\s*-[0-9]"), "${x:offset:-length} (bash 4.2)"),
    (re.compile(r"\$\{?(?:EPOCHSECONDS|EPOCHREALTIME|BASHPID|BASH_ARGV0|SRANDOM|READLINE_ARGUMENT)\b"),
     "$EPOCHSECONDS, $EPOCHREALTIME, $BASHPID, $BASH_ARGV0 or $SRANDOM (bash 4+)"),
]
HEREDOC = re.compile(r"<<(-?)[ \t]*(?:'([^'\n]*)'|\"([^\"\n]*)\"|\\?(" + NAME + r"))")


def views(text):
    """Per line: (code, expansions). code has quoted text blanked; expansions keeps double-quoted text and unquoted
    here-document bodies too. Comments, single-quoted text and quoted here-document bodies are in neither."""
    lines = text.split("\n")
    code = [[] for _ in lines]
    expansions = [[] for _ in lines]
    # The innermost context last: code, sq (single quotes), ansi ($'...'), dq (double quotes), and in dq, sub for $(
    # and paren for a ( inside it, both code again.
    stack = ["code"]
    pending = []  # here-documents that start on the next line: (strip tabs, delimiter, quoted)
    number = 0
    while number < len(lines):
        line = lines[number]
        out_code = code[number]
        out_expanded = expansions[number]
        i = 0
        while i < len(line):
            ch = line[i]
            top = stack[-1]
            if top in ("sq", "ansi"):
                width = 2 if ch == "\\" and top == "ansi" else 1
                if ch == "'":
                    stack.pop()
                out_code.append(" " * len(line[i:i + width]))
                out_expanded.append(" " * len(line[i:i + width]))
                i += width
            elif top == "dq":
                if ch == "\\":
                    out_code.append(" " * len(line[i:i + 2]))
                    out_expanded.append(line[i:i + 2])
                    i += 2
                elif ch == '"':
                    stack.pop()
                    out_code.append(" ")
                    out_expanded.append(" ")
                    i += 1
                elif line.startswith("$(", i) and not line.startswith("$((", i):
                    stack.append("sub")
                    out_code.append("$(")
                    out_expanded.append("$(")
                    i += 2
                else:
                    out_code.append(" ")
                    out_expanded.append(ch)
                    i += 1
            else:
                if ch == "\\":
                    out_code.append(" " * len(line[i:i + 2]))
                    out_expanded.append(" " * len(line[i:i + 2]))
                    i += 2
                    continue
                if ch == "#" and (i == 0 or line[i - 1] in " \t;&|()"):
                    break
                if line.startswith("$'", i):
                    stack.append("ansi")
                    out_code.append("  ")
                    out_expanded.append("  ")
                    i += 2
                    continue
                if ch in "'\"":
                    stack.append("sq" if ch == "'" else "dq")
                    out_code.append(" ")
                    out_expanded.append(" ")
                    i += 1
                    continue
                if ch == "(" and top != "code":
                    stack.append("paren")
                elif ch == ")" and top != "code":
                    stack.pop()
                elif line.startswith("<<", i) and not line.startswith("<<<", i):
                    match = HEREDOC.match(line, i)
                    if match:
                        quoted = match.group(2) is not None or match.group(3) is not None
                        delimiter = next(group for group in match.groups()[1:] if group is not None)
                        pending.append((match.group(1) == "-", delimiter, quoted))
                out_code.append(ch)
                out_expanded.append(ch)
                i += 1
        number += 1
        if stack[-1] in ("sq", "ansi", "dq"):
            continue
        for strip, delimiter, quoted in pending:
            while number < len(lines):
                body = lines[number].lstrip("\t") if strip else lines[number]
                number += 1
                if body == delimiter:
                    break
                if not quoted:
                    expansions[number - 1].append(body)
        pending = []
    return ["".join(parts) for parts in code], ["".join(parts) for parts in expansions]


def check(path):
    try:
        with open(path, encoding="utf-8") as script:
            text = script.read()
    except (OSError, UnicodeDecodeError) as error:
        print("%s: cannot read: %s" % (path, error))
        return 1
    code, expansions = views(text)
    raw = text.split("\n")
    found = 0
    for number, (line, expanded) in enumerate(zip(code, expansions), 1):
        if PRINTF.search(line) and PRINTF_TIME.search(raw[number - 1]):
            print("%s:%d: printf %%(...)T (bash 4.2)" % (path, number))
            found += 1
        for pattern, what in SYNTAX:
            if pattern.search(line):
                print("%s:%d: %s" % (path, number, what))
                found += 1
        for pattern, what in EXPANSION:
            if pattern.search(expanded):
                print("%s:%d: %s" % (path, number, what))
                found += 1
    return 1 if found else 0


def main(paths):
    if not paths:
        print(__doc__, file=sys.stderr)
        return 2
    return max(check(path) for path in paths)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

#!/usr/bin/env python3
"""Validates the control mapping against its schema with Python jsonschema in Draft 2020-12 mode (T22, DEP-5).

    python3 -I scripts/check-controls-schema.py [<controls.json> [<schema.json>]]

The defaults are controls/controls.json and schema/controls.schema.json in this repository. The schema is checked
against the 2020-12 metaschema first. Each problem is printed with its place in the file, such as
$.controls[0].status; exit 0 valid, 1 not valid, 2 usage error or a file that cannot be read as JSON. Needs jsonschema,
pinned with hashes in scripts/requirements-controls.txt; the C# tests in Gravenward.Core.Tests check what a schema
cannot.
"""

import json
import os
import sys
from importlib.metadata import version
from pathlib import Path

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError

ROOT = Path(__file__).resolve().parent.parent


def load(path):
    """Reads a JSON file, refusing a member name given twice, which a schema cannot see."""

    def no_duplicates(pairs):
        seen = {}
        for name, value in pairs:
            if name in seen:
                raise ValueError(f"member {name!r} given twice")
            seen[name] = value
        return seen

    with open(path, encoding="utf-8") as file:
        return json.load(file, object_pairs_hook=no_duplicates)


def main(args):
    if len(args) > 2 or any(arg.startswith("-") for arg in args):
        print("usage: " + __doc__.strip().splitlines()[2].strip(), file=sys.stderr)
        return 2
    controls_path = Path(args[0]) if args else ROOT / "controls" / "controls.json"
    schema_path = Path(args[1]) if len(args) > 1 else ROOT / "schema" / "controls.schema.json"

    loaded = []
    for path in (schema_path, controls_path):
        try:
            loaded.append(load(path))
        except (OSError, ValueError) as error:
            print(f"{os.path.relpath(path)}: cannot be read as JSON: {error}", file=sys.stderr)
            return 2
    schema, controls = loaded

    try:
        Draft202012Validator.check_schema(schema)
    except SchemaError as error:
        print(f"{os.path.relpath(schema_path)}: not a valid 2020-12 schema at {error.json_path}: {error.message}")
        return 1

    errors = sorted(Draft202012Validator(schema).iter_errors(controls), key=lambda error: error.json_path)
    for error in errors:
        # A uniqueItems message holds the whole array, so the middle of a long one is cut.
        message = error.message if len(error.message) <= 200 else error.message[:120] + " ... " + error.message[-60:]
        print(f"{os.path.relpath(controls_path)}: {error.json_path}: {message}")
    if errors:
        return 1

    print(f"{os.path.relpath(controls_path)} validates against {os.path.relpath(schema_path)}"
          f" (jsonschema {version('jsonschema')}, Draft 2020-12)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

# NIST SP 800-53 control mapping

This mapping is meant to help an institution with its own assessment. Using Gravenward does not by itself make a system compliant with NIST SP 800-53 or any other framework.

[`controls.json`](controls.json) lists each NIST SP 800-53 Rev. 5 control the gateway helps with (requirement DEP-5). For each control it gives:

- `id` and `name`;
- `status`: `supports` when the gateway does what the control asks of it, or `partial` when it does only part, in which case `how` says what is left to the institution or its platform;
- `how`: a plain statement of how the gateway helps;
- `requirements`: the IDs of the rows in [`docs/requirements.md`](../docs/requirements.md) that implement it;
- `evidence`: what an auditor can check, each one a file in this repository (a test, script or document, with an optional `#heading`, or for a test file `#<method>` to name one test), a `gravenward` command, or a CI step written as `.github/workflows/ci.yml (step "<name>")`.

The file's shape is [`schema/controls.schema.json`](../schema/controls.schema.json) (JSON Schema 2020-12), which any 2020-12 validator can check it against.

## Checking the file

CI checks the file in two ways.

The step "Control mapping matches its schema" in `.github/workflows/ci.yml` validates it against the schema with Python [`jsonschema`](https://github.com/python-jsonschema/jsonschema) in Draft 2020-12 mode, after checking the schema itself against the 2020-12 metaschema. The script is [`scripts/check-controls-schema.py`](../scripts/check-controls-schema.py), which prints each problem with its place in the file (such as `$.controls[0].status`) and exits 1. `jsonschema` and its dependencies, all MIT licensed, are pinned with hashes in [`scripts/requirements-controls.txt`](../scripts/requirements-controls.txt) for CPython 3.13 on x86_64 Linux, the Python the step sets up. To run it the same way:

```sh
python3.13 -m venv /tmp/controls-venv
/tmp/controls-venv/bin/python -m pip install --require-hashes --only-binary :all: -r scripts/requirements-controls.txt
/tmp/controls-venv/bin/python -I scripts/check-controls-schema.py
```

The tests in `tests/unit/Gravenward.Core.Tests/Controls` run with the rest of the solution and check what a schema cannot: that its controls are exactly DEP-5's list in its order with DEP-5's names and statuses, that every requirement ID it cites is a row of `docs/requirements.md`, that every file, heading and CI step its evidence names exists, that every test file it names defines a public class of the file's name with at least one `[Fact]` or `[Theory]` method (and that a `#<method>` it names is one of them), and that its statement, repeated above, keeps the meaning DEP-6 asks for. To run only these:

```sh
dotnet test --project tests/unit/Gravenward.Core.Tests --filter-class Gravenward.Core.Tests.Controls.ControlsMappingTests
```

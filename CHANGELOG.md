# Changelog

All notable changes to this project are recorded here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Repository scaffold (T01): solution with `Gravenward.Gateway`, `Gravenward.Core`, `Gravenward.Audit` and `Gravenward.Cli` projects, a unit test project, shared build settings (nullable on, warnings as errors, .NET analyzers), `.editorconfig`, `AGENTS.md`, a stub README, the Apache 2.0 license and a CI workflow that builds and tests every pull request.
- Sample services (T02): `LegacyPermits` (SOAP 1.1 and 1.2 permit operations) and `LegacyRecords` (REST records API with health, slow and echo endpoints), each with fake in-memory data, tests and a Dockerfile. CI builds both images and checks that they answer.
- Policy file loader (T03): strict YAML loading of the policy file with every section 6.2 check, errors that give the file, the problem and the line, the gateway stopping at startup on a broken policy, `schema/policy.v1.json`, and the section 6.1 example as `samples/policies/example.yaml`.
- Path checks and matching (T04): POL-7 path rejection (`%`, backslash, semicolon, colon, empty and dot segments, control characters, invalid Unicode, and Windows/IIS aliases: segments ending in a dot or space and, unless a route sets `allow_tilde_digit: true`, 8.3 short names), rule path patterns with `*` and trailing `**`, route path prefix matching on segment boundaries, trailing slashes ignored, and case-insensitive matching unless a route sets `case_sensitive_paths`.
- SOAP operation reader (T05): reads the operation from the SOAP 1.1 or 1.2 Body with a safe forward-only XML reader (no DTD, no external entities, depth limit 64, body limit), checks `SOAPAction`, the Content-Type `action` and a WS-Addressing `wsa:Action` against it, accepts only one Header followed by one Body in the Envelope, and returns the POL-6 error codes `invalid_soap_request`, `invalid_xml`, `soap_operation_unknown` and `soap_action_mismatch`.
- Decision engine (T06): runs the section 6.3 steps in order (route by host, with the port and one trailing dot removed and 400 `invalid_host` for a malformed Host, then longest prefix, path check, SOAP operation, public rules without a token, caller authentication, then deny-wins rule evaluation with roles, scopes, client and issuer), returns the 7.4 reason and status for every outcome, and fails closed with `internal_error` on any internal fault (NFR-2).

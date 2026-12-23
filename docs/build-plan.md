# Gravenward v0.1.0 build plan (for a coding agent)

Version 1.1, Dec 21, 2026.

**Source of truth:** `docs/requirements.md`. Every task below points to requirement IDs in that file. If this plan and the requirements disagree, the requirements win. Section numbers in the requirements skip some numbers on purpose.

---

## 1. Rules for the agent

1. Build only what the requirements mark "Must" or "Should". Items marked (v1.1), including POL-11 and DEP-7, stay out, and so do the features listed in section 3.2. Exception: the refusal behaviors section 3.2 requires must still be built (in T08): WebSocket and other HTTP upgrade requests get 400 `upgrade_not_supported`, and a CORS preflight (OPTIONS) without a token gets 401.
2. Write all code from scratch. Never use code, data, credentials, designs or internal knowledge from any employer, current or past. Use only open-source dependencies with MIT, Apache 2.0 or BSD licenses.
3. A task is done only when its listed tests exist and pass, `dotnet build` has zero warnings, and `CHANGELOG.md` is updated.
4. Never invent numbers. NFR-1, NFR-3 and NFR-4 results go in `docs/performance.md` only after they are measured, with the method and hardware.
5. Never log tokens, bodies, query string values, cookies or passwords (IDN-8, AUD-11).
6. If a requirement is unclear, or two requirements conflict, stop and ask. Do not guess.
7. Small commits with Conventional Commit messages.
8. Copy this section into `AGENTS.md` at the repo root.

## 2. Public names

| Item | Value |
|---|---|
| Repo | `github.com/<owner>/gravenward` |
| CLI command | `gravenward` (`gravenward verify`, `gravenward policy test`, `gravenward --version`) |
| Projects | `Gravenward.Gateway`, `Gravenward.Core`, `Gravenward.Audit`, `Gravenward.Cli` |
| Environment variables | `GRAVENWARD_*` (section 8) |
| Headers added by the gateway | `X-Gravenward-Subject`, `X-Gravenward-Client`, `X-Gravenward-Request-Id` (RTE-5) |
| Anchor event name | `gravenward.audit.anchor` (ANC-3) |
| Default paths | `/etc/gravenward/policy.yaml`, `/var/lib/gravenward/audit` |
| License | Apache 2.0, pending Mario's confirmation |

## 3. Tasks

Milestones match requirements section 17. Tasks inside a milestone can overlap where dependencies allow.

### M1 Core

| # | Task | Requirements | Depends on | Done when |
|---|---|---|---|---|
| T01 | Repo scaffold per section 15: solution, projects, `Directory.Build.props` (nullable, warnings as errors, analyzers), `.editorconfig`, `AGENTS.md`, stub README, basic CI (build and test) | 15, 16, REL-1 (part) | none | CI green on an empty test project |
| T02 | Sample services: `LegacyPermits` (SOAP 1.1 and 1.2, operations from the 6.1 example) and `LegacyRecords` (REST, with a health endpoint and a slow endpoint for RTE-8). Fake data only. Include an echo endpoint for RTE-3 tests | 3.1, RTE-3, RTE-8 | T01 | Each sample has small tests and runs in Docker |
| T03 | Policy model, strict YAML loader, all section 6.2 checks, `schema/policy.v1.json` | POL-1, POL-9, 6.1, 6.2, OPS-4 | T01 | Sample policy loads; each broken-file case stops startup with file, problem and line; the schema has no fields for secrets |
| T04 | Path checks and matching: segment `*`, trailing `**`, trailing slash, case rules | POL-4, POL-7, POL-8 | T03 | Every POL-7 bypass case rejected; POL-4 and POL-8 unit tests pass |
| T05 | SOAP operation reader | POL-6 | T03 | Header/body mismatch denied; DTD, external entity, depth over 64, multipart, MTOM, non-POST denied; SOAP 1.1 and 1.2 work; bad XML gives 400 |
| T06 | Decision engine following 6.3 exactly, including public rules | POL-2, POL-3, POL-5, IDN-7, 6.3, NFR-2 | T04, T05 | Table-driven tests for every step of 6.3, deny-wins, first allow recorded; fault-injection tests show any internal error ends in deny |
| T07 | Token validation: one JwtBearer scheme per issuer, keys loaded at startup, algorithm allow list, claim mapping with `MapInboundClaims = false` | IDN-1 to IDN-6, IDN-8, OPS-6 | T03 | Tests with a local signing key and with Keycloak in Testcontainers: each IDN-3 and IDN-4 rejection gives its reason; Entra-shaped and Keycloak-shaped claims map correctly |
| T08 | Gateway host: YARP routing by host and longest prefix, header rules, forwarded headers, upstream TLS with custom CA, timeouts, body limits, request ID (ULID), error shape, health port, env config, `--version`, refusal of upgrade requests and token-less CORS preflights | RTE-1 to RTE-11, OPS-1, OPS-2, OPS-5, 3.2, 7.4, 8 | T02, T06, T07 | Integration tests for every RTE test in section 5.1, using the samples; a WebSocket upgrade gets 400 `upgrade_not_supported`; an OPTIONS preflight without a token gets 401; deferred from T07: /healthz/ready is false until every issuer has loaded once and stays true after a later refresh failure (OPS-2, OPS-6) |
| T09 | `gravenward policy test` command | POL-10 | T06 | Runs in CI against the sample policy |

### M2 Audit

| # | Task | Requirements | Depends on | Done when |
|---|---|---|---|---|
| T10 | RFC 8785 canonical JSON and hashing | 7.3 | T01 | Unit tests with fixed vectors (non-ASCII, control characters, quotes, nested objects, arrays, booleans); vectors published in `docs/audit-format.md` |
| T11 | Audit writer: single writer and queue, `seq`, `instance_id`, `chain_start`, `gateway_start`, lock file | AUD-1 to AUD-6, AUD-8, AUD-13, AUD-14 | T10 | 200 concurrent callers give a valid chain; two processes on one folder: the second never becomes ready; deferred from T07: gateway_start records GRAVENWARD_ALLOW_HTTP_ISSUERS when set (IDN-12) |
| T12 | Durability: fail closed, fsync batching, rotation with `file_rotated`, crash recovery with `.partial` and `chain_recovered` | AUD-7, AUD-9, AUD-10, AUD-12 | T11 | Read-only folder gives 503 `audit_unavailable` and not ready; SIGKILL test verifies up to last synced entry; forced rotation verifies; cut last line recovers |
| T13 | Pipeline wiring: decision entry before forwarding, completion entry after, all 7.1 and 7.2 fields, graceful shutdown | AUD-1, AUD-9, AUD-11, 7.1, 7.2, OPS-3, NFR-2 | T08, T12 | Entry counts match a test run; no query values or tokens in any entry; last entry after SIGTERM is `gateway_stop`; deferred from T07: end-to-end, an http:// issuer run shows the startup warning and the gateway_start field (IDN-12); deferred from T08: a successful token with no subject claim is recorded with the subject missing in the audit entry, not as anonymous; deferred from T08: the completion entry records upstream_timeout for a response body that stalls after the headers (RTE-17) and body_too_large for a chunked request body over the limit (RTE-18); deferred from T12: a request arriving while the writer refuses appends gets 503 audit_unavailable and is not forwarded (AUD-9) |
| T14 | `gravenward verify`, including the warning when `ts` goes backwards | VER-1 to VER-5, AUD-14 | T10 | Each VER-2 problem type detected with file, line and `seq`; a backwards timestamp gives a warning, not a failure; exit codes and `--json` correct; checked files unchanged; from T11: anchors below the first retained entry are reported as outside the retained log (VER-3); from T12: a break after the last_synced_seq of a later chain_recovered with reason fsync_failed is reported as a possible loss after a recorded fsync failure; from T13: an allowed decision entry with no completion entry is not reported as a problem, since the caller may have received 503 audit_unavailable |
| T15 | Anchoring over OTLP, `anchor_emitted` entries, only fsynced entries anchored | ANC-1 to ANC-7, VER-3 | T12, T14 | Anchors on schedule, at start and at shutdown; blocked collector does not block traffic; truncation after an anchor reported by VER-3; from T13: OPS-3's final anchor at shutdown |
| T16 | Telemetry: traces with `traceparent`, all TEL-2 metrics, JSON console logs, export can be off | TEL-1 to TEL-4 | T13 | Visible in the OpenTelemetry collector in Compose; runs with no collector; from T13: the dropped deny entries metric (section 7.7) |
| T17 | Tamper test script `scripts/tamper-test.sh` | TST-5 | T14, T15 | Field change, deleted line, swapped lines, cut-off end, replaced file: each caught |

### M3 Package

| # | Task | Requirements | Depends on | Done when |
|---|---|---|---|---|
| T18 | Container image (non-root, read-only root filesystem) and Compose stack: gateway, both samples, Keycloak with a demo realm, OpenTelemetry collector | NFR-5, NFR-7, TST-2 | T13, T16 | `docker run --read-only` works; full integration suite passes against Compose; deferred from T08: the Compose demo runs LegacyPermits over HTTPS with a throwaway test CA, and the gateway trusts it through upstream_ca_file (RTE-7) |
| T19 | `scripts/demo.sh` | DEMO-1 | T17, T18 | All four DEMO-1 outcomes shown, including the SOAP mismatch case |
| T20 | Security test suite, plus fuzzing for path and SOAP parsers if time allows | TST-6 | T08, T13 | Every listed attack case is an automated test |
| T21 | Bicep template | DEP-1 to DEP-4 | T18 | `bicep lint` clean; secure-defaults checklist written; the chosen OpenTelemetry route documented; from T11: a second container on the same Azure Files share cannot take gravenward.lock, or the docs state that it can and that the single replica is the only protection |
| T22 | `controls/controls.json` and `schema/controls.schema.json` with the exact DEP-5 list and DEP-6 wording | DEP-5, DEP-6 | T13, T15 | Validates against the schema; a test confirms every requirement ID it cites exists |
| T23 | Docs: README, `docs/architecture.md`, `docs/threat-model.md` (full version of section 10), Entra setup for v1.0 and v2.0 tokens, deploy guide, log retention note | IDN-9, AUD-14, ANC-7, 10, REL-8 | T19, T21 | A new reader can run the demo from the README alone; from T07 review: the threat model notes that a junk token with an unknown key ID can use up the key refresh allowance, so tokens signed with a just-rotated key may get invalid_token for up to 5 minutes; from T11: the deploy guide explains how an operator deliberately starts a new audit chain by moving the audit folder contents aside, and that deleted logs are detected by anchors (section 7.5); from T12: the threat model states that entries written after the last successful fsync may be lost after a failed fsync, even once the writer recovers; from T15: ANC-7 statement |
| T24 | Load test with k6; record results | NFR-1, NFR-3, NFR-4, TST-4 | T18 | Measured numbers in `docs/performance.md`; chain verifies after the run |

### M4 Release

| # | Task | Requirements | Depends on | Done when |
|---|---|---|---|---|
| T25 | CI additions: CodeQL, `dotnet list package --vulnerable`, image scan (Trivy or Grype), OpenSSF Scorecard workflow, `.github/dependabot.yml` (NuGet, Docker and GitHub Actions, monthly) | REL-1, REL-5, REL-7, NFR-6, TST-1 | T18 | All workflows green; Dependabot opens update pull requests; CI reports line coverage for Gravenward.Core and Gravenward.Audit and warns (does not fail) below the 80% target |
| T26 | Release workflow: image to GHCR, cosign keyless signing, CycloneDX SBOM attached and attested | REL-2, REL-3, REL-6 | T25 | A `v0.1.0-rc.1` tag produces a signed image with an attested SBOM |
| T27 | Project files: `SECURITY.md`, `SUPPORT.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `CHANGELOG.md` | REL-4, REL-6, REL-7, REL-8 | T01 | Files present with the required content |

## 4. Steps only Mario can do

- Confirm the license, create the repo on his own account, turn on branch protection, Dependabot alerts and security updates, secret scanning with push protection, and private vulnerability reporting (REL-1, REL-4, REL-9).
- Run the Entra test once per release with a free tenant (TST-3).
- Deploy the Bicep template to a test subscription and tear it down (TST-7).
- Find one outside tester for the README demo and record the time (NFR-8).
- Push the `v0.1.0` tag, save the screen recording (DEMO-2), and start the metrics log on release day.
- During M1 and M3, check these three items against current Microsoft docs: (1) the default key refresh interval in JwtBearer (T07); (2) whether the Container Apps managed OpenTelemetry agent sends metrics to Application Insights, which decides the DEP-1 route (T21); (3) how fsync and file locks behave on an Azure Files SMB mount, which affects AUD-10 and AUD-13 (T12, T21).

## 5. Timeline

The requirements estimate 8 to 10 weeks of nights and weekends for v1 (section 17). If time runs short, cut "Should" items and NFR targets first. Never cut POL-6, POL-7, POL-8, AUD-9, AUD-13, the rest of AUD, VER, ANC or TST-5.

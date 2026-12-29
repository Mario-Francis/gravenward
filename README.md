# Gravenward

[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/Mario-Francis/gravenward/badge)](https://scorecard.dev/viewer/?uri=github.com/Mario-Francis/gravenward)

Gravenward is a gateway that sits in front of older HTTP and SOAP systems. For each request it checks the caller's sign-in token, applies per-operation access rules from a YAML policy file (deny by default), and writes the decision to a hash-linked audit log before it forwards anything.

**Status:** early development toward v0.1.0. Nothing here is ready for production use yet. The current release candidate, [v0.1.0-rc.2](https://github.com/Mario-Francis/gravenward/releases/tag/v0.1.0-rc.2), is a pre-release: its image, `ghcr.io/mario-francis/gravenward:0.1.0-rc.2` for linux/amd64 and linux/arm64, is signed and has attested SBOMs. It follows [v0.1.0-rc.1](https://github.com/Mario-Francis/gravenward/releases/tag/v0.1.0-rc.1) with the fixes for audit anchors and `source_ip` on Azure found in TST-7.

## The problem

Small local governments and credit unions run older software, such as a permit system or a member records system, that they cannot replace. These systems often:

- let any caller with a shared password do anything, including delete records;
- keep their logs on the same server, where an administrator or an attacker can edit them;
- cannot be changed to add modern sign-in or access rules.

Gravenward does not change the older system. It sits in front of it, and every request goes through it first. For each request it:

1. checks who the caller is, from an OpenID Connect bearer token (built for Microsoft Entra ID and Keycloak; tested with Keycloak and with Entra ID, TST-3 on 29 Dec 2026);
2. checks whether that caller may perform that one operation (an HTTP method and path, or a SOAP operation), and blocks anything the policy does not allow;
3. writes the decision to an audit log in which each entry holds the hash of the one before it, so that a changed, deleted or reordered entry can be found later (the limits are in the [threat model](docs/threat-model.md));
4. forwards the request only if it is allowed, and only once its decision entry is written.

## Quick start: run the demo

The demo runs the whole stack on your machine with Docker Compose: the gateway, two sample older systems (a SOAP permit service and a REST records service), Keycloak as the identity provider, and an OpenTelemetry Collector. Every password, secret and certificate in it is a throwaway demo value.

You need, on Linux or macOS:

- Docker with Compose v2 (`docker compose version` must work) and a running Docker daemon. On Linux, your user must be able to run `docker` without `sudo`, usually by being in the `docker` group (Docker's [post-installation steps](https://docs.docker.com/engine/install/linux-postinstall/)); the script calls `docker` directly. Membership in that group gives root-level access to the host;
- bash 3.2 or later;
- curl 7.55 or later;
- python3;
- network access the first time, to pull the base images and build the gateway and sample images;
- ports 8080, 8081 and 8180 free on `127.0.0.1`.

You do not need the .NET SDK for the demo: the images are built inside Docker. The script checks for Docker, Compose, curl and python3 itself, and stops with exit code 2 if one is missing.

From a clone of the repository:

```sh
git clone https://github.com/Mario-Francis/gravenward.git
cd gravenward
scripts/demo.sh
```

The script builds the images, starts the stack (`docker compose up -d --build` on the Compose project `gravenward`), waits for Keycloak and then for the gateway to be ready, runs the steps below, and removes the stack and its volumes again at the end. The first run takes longest, because of the image builds and Keycloak's start. The script waits up to about 5 minutes for Keycloak and up to 180 s for the gateway.

If a stack of the Compose project `gravenward` already exists (for example one you started by hand from `deploy/compose`), the script stops with exit code 2 and changes nothing, because removing it would delete that stack's audit log. Run `scripts/demo.sh --reset` to remove it first. Other options:

| Option | What it does |
|---|---|
| `--reset` | Remove an existing `gravenward` stack, with its volumes, before starting |
| `--keep` | Leave the stack running at the end; remove it later with `docker compose -p gravenward -f deploy/compose/compose.yaml down -v` |
| `--no-build` | Use the images built by an earlier run |
| `--tamper` | Also run `scripts/tamper-test.sh` on a copy of the audit log (this one needs the .NET SDK) |
| `--help` | Print the full help |

### What the demo shows (DEMO-1)

The script gets a token from Keycloak for the demo user `demo-contractor`, who has the role `ContractorPortal`, and sends SOAP requests to the permit service through the gateway. For each request it prints the gateway's answer and the request's decision entry from the audit log (rule, reason, caller), and checks both against what the policy says:

| Step | Request | Expected result |
|---|---|---|
| 1. Allowed | `SubmitPermit` | 200, forwarded to the permit service, rule `portal-submit` |
| 2. Missing role | `GetPermit`, which needs the role `VendorSupport` | 403 `no_matching_rule` |
| 3. Wrong operation | `DeletePermit` | 403 `explicit_deny`, rule `no-delete-for-apps` |
| 4. SOAP mismatch | A `DeletePermit` body sent with `SOAPAction` `GetPermitStatus` | 403 `soap_action_mismatch` |
| 5. Verify | The gateway is stopped, its audit folder is copied out, and `gravenward verify` checks the copy | Exit 0: the chain is intact |
| 6. Edited line | In a second copy, step 1's decision entry is changed from `allow` to `deny` | `gravenward verify` exits 1 and reports a changed entry at that line |

Step 4 is a case the gateway exists for: the header names a harmless operation while the body asks for a delete. A filter that read only the header would let the delete through; the gateway reads the body and refuses the mismatch.

The script never prints the token. It ends with a line `DEMO-1: <passed> of <total> checks as expected`, and exits 0 when every outcome is as expected, 1 when one is not, and 2 for a setup problem. CI runs the demo end to end on Linux (the `docker` job runs `scripts/demo.sh --reset --no-build`). On macOS, CI checks only that the script parses and prints its help with `/bin/bash` 3.2.

To send requests of your own to the same stack, see [deploy/compose/README.md](deploy/compose/README.md). It lists the demo users, clients and ports, and shows a token request and a SOAP call with `curl`; that example also needs `jq`, which the demo itself does not.

## Architecture

```mermaid
flowchart LR
    caller[Caller app or tool] -->|HTTPS, bearer token| ingress[Platform ingress]
    ingress -->|HTTP, port 8080| gw
    subgraph gw[Gravenward gateway]
        direction TB
        route[Route and path checks] --> soap[SOAP operation check]
        soap --> token[Token checks]
        token --> policy[Policy decision]
        policy --> writer[Audit writer]
    end
    gw -->|allowed requests only| legacy[Older system]
    gw -.->|discovery document and keys| idp[Identity provider]
    writer --> folder[(Audit folder)]
    gw -->|OTLP: anchors, traces, metrics, logs| monitor[Separate monitoring system]
    probe[Platform probes] -->|port 8081| health[Health endpoints]
```

The gateway decides every request in the same order: refuse upgrade requests, match the route, check the path, read the SOAP operation (on SOAP routes), skip the token for a public rule or validate it otherwise, evaluate the rules, and hand the decision entry to the audit writer. An allowed request is forwarded only once its entry is written. If the writer cannot write, the request gets 503 `audit_unavailable` (fail closed). When an OTLP endpoint is set, the gateway also sends an anchor, the `seq` and `hash` of the newest entry on disk, to a separate monitoring system, by default at least every 5 minutes, so that a log rewritten later no longer matches what the monitoring system holds. [docs/architecture.md](docs/architecture.md) has the details.

## A policy example

Rules are per route and deny by default, and a matching `deny` rule wins over any `allow`. This is a trimmed copy of [samples/policies/example.yaml](samples/policies/example.yaml), with fake tenant and client IDs:

```yaml
version: 1

issuers:
  - name: entra
    authority: https://login.microsoftonline.com/00000000-0000-0000-0000-000000000000/v2.0
    audiences: [11111111-1111-1111-1111-111111111111]
  - name: keycloak
    authority: https://keycloak.example.local/realms/county
    audiences: [permits-gateway]

routes:
  - id: permits-soap
    match:
      host: permits.example.local
      path_prefix: /PermitService.asmx
    upstream: https://legacy-permits.internal:8443
    protocol: soap
    rules:
      - id: portal-submit
        effect: allow
        soap_operation: [SubmitPermit, GetPermitStatus]
        require: { roles: [ContractorPortal] }
      - id: vendor-read
        effect: allow
        soap_operation: [GetPermit, ListPermits]
        require: { roles: [VendorSupport] }
      - id: staff-delete
        effect: allow
        soap_operation: [DeletePermit]
        require: { roles: [PermitsSupervisor], issuer: entra }
      - id: no-delete-for-apps
        effect: deny
        soap_operation: [DeletePermit]
        require: { roles: [ContractorPortal, VendorSupport] }

  - id: records-rest
    match:
      path_prefix: /api/records
    upstream: http://legacy-records:8080
    protocol: http
    rules:
      - id: health
        effect: allow
        methods: [GET]
        path: /api/records/health
        public: true
      - id: read-records
        effect: allow
        methods: [GET]
        path: /api/records/**
        require: { scopes: [records.read] }
```

The full format, with every field and check, is section 6 of [docs/requirements.md](docs/requirements.md#6-policy-file-format), and [schema/policy.v1.json](schema/policy.v1.json) is a JSON Schema for editors. The Entra issuer settings for both token versions are in [docs/entra.md](docs/entra.md).

To see what the gateway would decide for a request without running it, use `gravenward policy test` (here from source, with the .NET SDK, on the full file; the snippet above gives the same answer):

```sh
dotnet run --project src/Gravenward.Cli -- policy test --policy samples/policies/example.yaml \
  --host permits.example.local --method POST --path /PermitService.asmx --soap-operation DeletePermit \
  --issuer keycloak --role VendorSupport
```

It prints the decision, reason, status, route and rule (here `deny`, `explicit_deny`, 403, `permits-soap` and `no-delete-for-apps`). It exits 0 when it printed a decision, 1 when the decision differs from `--expect allow|deny`, and 2 for a usage error or a policy file that fails its checks.

## Documents

- [Architecture](docs/architecture.md): the components, the request path, the audit writer, anchoring, telemetry and the health port
- [Threat model](docs/threat-model.md): what the gateway protects against and how, and what it does not protect against
- [Deployment guide](docs/deploy.md): the container image, the Compose demo, Azure, and the operator's jobs (time sync, log retention, starting a new audit chain, exporting anchors and verifying)
- [Microsoft Entra ID setup](docs/entra.md): app registrations and issuer settings for v1.0 and v2.0 tokens
- [Azure template](deploy/azure/README.md) and its [secure defaults](docs/azure-secure-defaults.md)
- [Compose demo stack](deploy/compose/README.md)
- [Audit log format](docs/audit-format.md) (for writers of verifiers, with test vectors)
- [Security tests](docs/security-tests.md) (every TST-6 case by ID, with its tests)
- [Performance](docs/performance.md): the load test (added latency, memory, startup and the audit chain after the load), its recorded results on a shared GitHub-hosted runner, and how to rerun it on chosen hardware
- [NIST SP 800-53 control mapping](controls/README.md) (to help with your own assessment; using Gravenward does not by itself make a system compliant)
- [Requirements](docs/requirements.md) (source of truth) and [build plan](docs/build-plan.md)
- [Changelog](CHANGELOG.md) and [agent rules](AGENTS.md)

## Building from source

Requires the .NET 10 SDK (`global.json` asks for 10.0.100 or a later feature band).

```sh
dotnet build Gravenward.slnx
dotnet test --solution Gravenward.slnx
```

The gateway image is built from the root `Dockerfile`; see [docs/deploy.md](docs/deploy.md).

## Continuous integration

Every pull request runs `.github/workflows/ci.yml` (the build with warnings as errors, the unit, integration, security and Compose test suites, the tamper test, the demo, and the image and Azure template checks; the Entra, load and template deployment tests, TST-3, TST-4 and TST-7, are run by hand) and `.github/workflows/codeql.yml`; `ci.yml` also runs weekly on `main`. Among them, the security checks (REL-1, NFR-6):

- CodeQL code scanning of the C# code (built as CI builds it) and of the workflows, with results in the repository's code scanning alerts; also weekly.
- `dotnet package list --vulnerable --include-transitive` (`dotnet list package --vulnerable` in .NET 10's form) for every project: any vulnerable package fails CI.
- Trivy on the gateway image: any HIGH or CRITICAL vulnerability, fixed or not, fails CI unless [`.trivyignore`](.trivyignore) lists it with a reason and a review-by date no more than 90 days after the day it was added; from its review-by date the entry fails CI too.
- Line coverage of `Gravenward.Core` and `Gravenward.Audit` from the unit tests (coverlet), in the job summary, with a warning below TST-1's 80% target (never a failure).

The [OpenSSF Scorecard](https://scorecard.dev/viewer/?uri=github.com/Mario-Francis/gravenward) workflow runs on `main` and weekly (REL-5), and Dependabot (`.github/dependabot.yml`) opens monthly update pull requests for NuGet packages, the Dockerfiles' and Compose file's images, GitHub Actions and the pinned Python packages (REL-7).

A tag `vX.Y.Z` (or `vX.Y.Z-<pre-release>`, such as `v0.1.0-rc.1`) on `main` runs `.github/workflows/release.yml`, which publishes the signed gateway image with attested SBOMs to GitHub Container Registry and creates the GitHub release (REL-2, REL-3, REL-6); [docs/deploy.md](docs/deploy.md#releases) shows how to verify it.

## Contributing and support

- [Contributing](CONTRIBUTING.md): building, testing and pull requests
- [Code of Conduct](CODE_OF_CONDUCT.md) (Contributor Covenant 2.1)
- [Support](SUPPORT.md): questions, bugs, supported versions and dependency updates
- [Security policy](SECURITY.md): report a vulnerability privately, never in a public issue

## License

Apache License 2.0. See [LICENSE](LICENSE).

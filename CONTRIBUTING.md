# Contributing to Gravenward

Thank you for helping. Everyone taking part follows the [Code of Conduct](CODE_OF_CONDUCT.md). Report a security vulnerability through [SECURITY.md](SECURITY.md), never in a public issue or pull request. For questions, see [SUPPORT.md](SUPPORT.md).

## Before you start

- **Open an issue before a large change**, such as a new feature, a change to the policy file format, the audit log format or the gateway's behaviour, or a new dependency, so that it can be agreed before you write it.
- **The requirements decide what is built.** [docs/requirements.md](docs/requirements.md) is the source of truth. Build only what it marks "Must" or "Should"; items marked (v1.1) stay out. If a requirement is unclear, or two requirements conflict, ask in the issue rather than guess.
- **Use requirement IDs.** Name the IDs a change implements or touches (for example `RTE-3`, `AUD-11`, `TST-6`) in the pull request and in its changelog line. A new TST-6 security case gets a stable ID in [docs/security-tests.md](docs/security-tests.md), with its test.

## Rules for every change

- **Write all code from scratch.** Never use code, data, credentials, designs or internal knowledge from any employer, current or past.
- **Dependencies are open source under MIT, Apache-2.0 or BSD licences only.** Package versions are kept in `Directory.Packages.props` (central package management).
- **Never log tokens, bodies, query string values, cookies or passwords** (IDN-8, AUD-11). Tokens, or any part of them, never appear in the audit log, telemetry or console output, and paths are logged without the query string.
- **Every change has tests**, and they pass. `dotnet build` must have zero warnings: warnings are errors (`Directory.Build.props`).
- **Never invent numbers.** Performance results go in [docs/performance.md](docs/performance.md) only once measured, with the method and hardware.
- **Add a line to [CHANGELOG.md](CHANGELOG.md)** under `## [Unreleased]`, in the [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) subsection that fits (`### Added`, `### Changed`, `### Fixed` and so on).

These rules are also in [AGENTS.md](AGENTS.md), for coding agents.

## Building and testing

You need the .NET SDK that [`global.json`](global.json) asks for: 10.0.100 or a later feature band of .NET 10. The tests run on Microsoft.Testing.Platform, which `global.json` also selects. From the repository root:

```sh
dotnet build Gravenward.slnx
dotnet test --solution Gravenward.slnx
```

CI builds and tests in Release (`dotnet build Gravenward.slnx --configuration Release`, then `dotnet test --solution Gravenward.slnx --no-build --configuration Release`). The Keycloak and OpenTelemetry Collector suites start containers with Testcontainers, so `dotnet test` needs a running Docker daemon and pulls their images the first time.

The Compose suite, `tests/integration/Gravenward.ComposeTests` (TST-2), runs against the Docker Compose stack and skips every test unless the `GRAVENWARD_COMPOSE_*` variables name a running stack. Start the stack, wait until `http://127.0.0.1:8081/healthz/ready` answers 200, then run the suite as CI does:

```sh
docker compose -f deploy/compose/compose.yaml up -d --build
GRAVENWARD_COMPOSE_GATEWAY=http://127.0.0.1:8080 \
GRAVENWARD_COMPOSE_HEALTH=http://127.0.0.1:8081 \
GRAVENWARD_COMPOSE_KEYCLOAK=http://127.0.0.1:8180 \
GRAVENWARD_COMPOSE_FILE="$PWD/deploy/compose/compose.yaml" \
  dotnet test --project tests/integration/Gravenward.ComposeTests/Gravenward.ComposeTests.csproj
docker compose -f deploy/compose/compose.yaml down -v
```

Other checks CI runs that you can run yourself:

- the tamper test (TST-5): `bash scripts/tamper-test.sh`;
- the demo (DEMO-1): `scripts/demo.sh`, described in the [README](README.md#quick-start-run-the-demo);
- the scripts: `shellcheck scripts/*.sh deploy/azure/*.sh` and `python3 -I scripts/check-bash32.py scripts/*.sh deploy/azure/*.sh` (the scripts keep to bash 3.2, for macOS);
- the audit test vectors: `python3 -I scripts/audit-vectors.py --check`.

**CI is the reference.** [`.github/workflows/ci.yml`](.github/workflows/ci.yml) runs every check on each pull request (among them the image scan, the Compose stack, the macOS bash check, the Bicep template checks and the SMB lock test), and [`.github/workflows/codeql.yml`](.github/workflows/codeql.yml) runs CodeQL. A pull request must pass CI before it is merged (REL-9). If a command here and CI differ, CI is right.

## Pull requests

- **One pull request per change.** Keep it to one fix, feature or task, with small commits.
- **Conventional Commit messages**, as in the history: `fix: ...`, `docs: ...`, `ci: ...`, `test: ...`.
- **Signed commits.** Sign every commit with a GPG or SSH key that is added to your GitHub account, so that GitHub shows each one as **Verified** (`git commit -S`, or `git config commit.gpgsign true`; for an SSH key also `git config gpg.format ssh`). GitHub's [About commit signature verification](https://docs.github.com/en/authentication/managing-commit-signature-verification/about-commit-signature-verification) shows how to set it up.
- **No CLA and no DCO.** There is no contributor licence agreement to sign and no `Signed-off-by` line to add. The project is under the [Apache License 2.0](LICENSE), and under its section 5 a contribution you submit is under that licence unless you state otherwise.

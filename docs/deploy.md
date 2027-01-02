# Deployment guide

This page covers the gateway's container image, the local Compose demo, the Azure template, and the jobs that stay with the operator once the gateway runs. Requirement IDs point to [requirements.md](requirements.md), the source of truth.

Release images are published to GitHub Container Registry, signed, with an attested SBOM (REL-2, REL-3); see [Releases](#releases). You can also build the image yourself from the repository.

## The container image

The root `Dockerfile` builds the gateway image. Its last stage, `gateway`, is the default target:

```sh
docker build -t gravenward:local .
```

The build arguments `GRAVENWARD_VERSION`, `GRAVENWARD_COMMIT` and `GRAVENWARD_BUILD_DATE` set what `--version` and the `gateway_start` entry report (OPS-5). Without them the version is the project's default, the commit is unknown and the build date is the time of the build. The base images (.NET SDK 10.0.405 and ASP.NET Core runtime 10.0.16, Ubuntu 24.04 chiseled) are pinned by digest.

What is in the image:

| Item | Value |
|---|---|
| User | `1654:1654`, not root (NFR-5) |
| Gateway | `/app/Gravenward.Gateway.dll`, the entrypoint (`dotnet /app/Gravenward.Gateway.dll`) |
| CLI | `/app/cli/gravenward.dll`, run with `dotnet /app/cli/gravenward.dll` |
| Audit folder | `/var/lib/gravenward/audit`, owned by the app user with mode 0750, the only path the app user owns |
| Policy file | Not in the image. Mount it at `/etc/gravenward/policy.yaml` (the default `GRAVENWARD_POLICY_PATH`), readable by the app user |
| Ports | 8080 (main) and 8081 (health) |
| Environment | `DOTNET_EnableDiagnostics=0`, so the runtime needs no writable `/tmp` |

The app files belong to root, and the gateway writes only to the audit folder, so the image runs with a read-only root file system (NFR-5). ASP.NET Data Protection keys are kept in memory only, since the gateway issues no cookies. CI's `docker` job checks the user, the file owners and a read-only start.

A minimal run, as CI's smoke test does it:

```sh
docker volume create gravenward-audit
docker run -d --name gravenward --read-only --cap-drop ALL --security-opt no-new-privileges:true \
  -v gravenward-audit:/var/lib/gravenward/audit \
  -v "$PWD/policy.yaml:/etc/gravenward/policy.yaml:ro" \
  -p 127.0.0.1:8080:8080 -p 127.0.0.1:8081:8081 gravenward:local
curl -s http://127.0.0.1:8081/healthz/ready
```

A new named volume takes the owner of the image's audit folder, the app user. A host folder mounted there instead must be writable by UID 1654. Stop the gateway with enough time for its shutdown (OPS-3: up to 30 s for requests in flight, then `gateway_stop` and the last anchor), for example `docker stop --time 60 gravenward`.

To print the version, or to run the CLI that is in the image:

```sh
docker run --rm gravenward:local --version
docker run --rm --read-only --network none -v gravenward-audit:/audit:ro --entrypoint dotnet gravenward:local \
  /app/cli/gravenward.dll verify /audit
```

Run `verify` on a stopped gateway's folder, or on a copy, so that it does not read a file in the middle of a write.

### Settings

All settings are environment variables (OPS-1, section 8). A value that does not parse, or is out of range, stops startup with one `critical` JSON line on the console and exit code 1.

| Variable | Default | Notes |
|---|---|---|
| `GRAVENWARD_POLICY_PATH` | `/etc/gravenward/policy.yaml` | The policy file (section 6) |
| `GRAVENWARD_AUDIT_DIR` | `/var/lib/gravenward/audit` | The audit folder, one instance's chain |
| `GRAVENWARD_AUDIT_ROTATE_MB` | `100` | Rotation size in MiB, a whole number from 1 to 10,240 |
| `GRAVENWARD_ANCHOR_INTERVAL_S` | `300` | Anchor interval in seconds, a whole number from 1 to 300 |
| `GRAVENWARD_CLOCK_SKEW_S` | `120` | Clock skew for `exp` and `nbf`, 0 to 120 seconds |
| `GRAVENWARD_TRUSTED_PROXIES` | none | Comma-separated IP addresses or CIDR ranges whose `X-Forwarded-*` headers are appended to rather than overwritten (RTE-6) |
| `GRAVENWARD_LISTEN` | `0.0.0.0:8080` | Main port |
| `GRAVENWARD_HEALTH_LISTEN` | `0.0.0.0:8081` | Health port; must differ from the main port |
| `GRAVENWARD_ALLOW_HTTP_ISSUERS` | `false` | Allows `http://` issuer authorities. **Local demos and tests only** (IDN-12) |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | none | One OTLP endpoint for anchors, traces, metrics and logs. Without it nothing is exported and anchoring is off |
| `OTEL_EXPORTER_OTLP_PROTOCOL` | `grpc` | `grpc` or `http/protobuf` |
| `OTEL_SDK_DISABLED` | `false` | `true` turns all export and anchoring off |

`OTEL_EXPORTER_OTLP_HEADERS` and `OTEL_EXPORTER_OTLP_TIMEOUT` work as the OpenTelemetry SDK defines them. The per-signal `OTEL_EXPORTER_OTLP_*_ENDPOINT` and `*_PROTOCOL` variables are not supported. The gateway removes `OTEL_LOG_LEVEL` and the `OTEL_DOTNET_SELF_DIAGNOSTICS_*` variables at startup, with a warning that names them.

## Releases

A tag `vX.Y.Z`, or `vX.Y.Z-<pre-release>` for a pre-release such as a release candidate (`v0.1.0-rc.1`), on a commit of `main` runs `.github/workflows/release.yml`. It publishes `ghcr.io/mario-francis/gravenward:X.Y.Z` for linux/amd64 and linux/arm64 and a GitHub release (a pre-release for a pre-release suffix). `latest`, on the image and on the GitHub release, moves only to a version without a pre-release suffix that is the highest SemVer version among the repository's `v*.*.*` tags without one, so a fix to an older line leaves it where it is. The release notes carry the version's section of `CHANGELOG.md`, headed `## [X.Y.Z] - YYYY-MM-DD` (or `## [X.Y.Z-<pre-release>] - YYYY-MM-DD`), the image digests, the verify commands below and a Repository checks line. The image's build date (OPS-5) is the commit's time, so that a re-run builds the same commit the same way.

Before anything is pushed it requires:

- that section of `CHANGELOG.md`;
- no open CodeQL alert of `main` whose security severity is high or critical, or whose severity is error for a query with no security severity, and a CodeQL analysis of `main` of the tagged commit, or of a later commit of `main`, for each CodeQL category; when CodeQL has not analysed that commit yet, re-run the release after `codeql.yml` finishes on `main`. Only CodeQL alerts count: the open OpenSSF Scorecard alerts, which are about the repository's settings and practices, are listed by rule in the release notes' Repository checks line and never block a release;
- Trivy's image scan of each platform as in CI, with a freshly downloaded vulnerability database;
- an SBOM of each platform that lists the image's Ubuntu packages and the gateway's NuGet packages.

Run by hand from the Actions tab, the workflow is a dry run of those steps that publishes nothing. A dry run can run on any branch: off `main`, and where CodeQL has not analysed the commit, it only warns.

The image index and each platform image are signed with Sigstore cosign keyless signing by that workflow, and each platform's CycloneDX SBOM is attested to its image and attached to the release. To verify, with cosign v3 or later, take the digests and the commit from the release notes, and pin the identity to the release's tag and the signing run to that commit (its full SHA):

```sh
cosign verify \
  --certificate-identity https://github.com/Mario-Francis/gravenward/.github/workflows/release.yml@refs/tags/vX.Y.Z \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-github-workflow-sha <full commit SHA> \
  ghcr.io/mario-francis/gravenward@sha256:<image index digest>
cosign verify-attestation --type cyclonedx \
  --certificate-identity https://github.com/Mario-Francis/gravenward/.github/workflows/release.yml@refs/tags/vX.Y.Z \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-github-workflow-sha <full commit SHA> \
  ghcr.io/mario-francis/gravenward@sha256:<platform image digest>
```

Deploy the image by digest, as the Azure template requires. The package may be private when first published; the repository owner checks its visibility in the package's settings, and the workflow does not change it. While the package is private, pulling and verifying need a `docker login ghcr.io` with read access to it.

**A release that fails halfway.** The workflow pushes the version tag `:X.Y.Z` before it signs the image. If signing, attesting or verifying fails, `:X.Y.Z` may be in the registry unsigned, with no GitHub release. Such an image must not be used. Re-run the failed jobs: the push finds the same digest under `:X.Y.Z` and goes on, while a different digest under a published version fails, since a version is never overwritten. Or delete that package version in GitHub Container Registry.

**Tags are a repository setting.** The checks above, the one that the tagged commit is on `main` included, run from the workflow file of the tagged commit itself, so they hold only while only maintainers can create, move or delete `v*` tags. The repository owner sets that with a tag ruleset for `refs/tags/v*` that restricts creations, updates and deletions to maintainers (Settings, Rules, Rulesets, New tag ruleset; see GitHub's [Creating rulesets for a repository](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/creating-rulesets-for-a-repository)), and can turn on immutable releases (Settings, Releases, Enable release immutability), which lock a release's tag and assets once it is published ([Immutable releases](https://docs.github.com/en/code-security/concepts/supply-chain-security/immutable-releases)).

## The Compose demo

[deploy/compose/README.md](../deploy/compose/README.md) describes the local stack: the gateway built from the `Dockerfile`, both sample services, Keycloak with a demo realm, and an OpenTelemetry Collector, with host ports on `127.0.0.1` only. `scripts/demo.sh` runs DEMO-1 on it from nothing and removes it again; the [README](../README.md#quick-start-run-the-demo) shows how. Everything in that stack is a throwaway demo value, and it runs the gateway with `GRAVENWARD_ALLOW_HTTP_ISSUERS=true` because Keycloak answers over plain HTTP there. Never reuse it outside a local demo.

## Azure

[deploy/azure/README.md](../deploy/azure/README.md) is the guide for the Bicep template (DEP-1 to DEP-4), and [azure-secure-defaults.md](azure-secure-defaults.md) lists each secure default with the template property that sets it. In short:

- **What it makes.** One resource group with a Container Apps environment in a virtual network, the gateway app, an SMB Azure Files share as the audit folder, a Log Analytics workspace with workspace-based Application Insights (where the anchors land), a Key Vault for future use, and one user-assigned managed identity.
- **One writer.** Single revision mode, exactly one replica, no scale rules, and a 60 s termination grace period (DEP-2), because one audit folder holds one chain and only one process may append to it.
- **Updates with `update.sh` only.** Never update through the portal or with `az containerapp update` alone: either starts a new revision while the old one runs. `deploy/azure/update.sh --resource-group <group> --parameters <your>.bicepparam` checks `az` and the app, validates the deployment and checks with what-if that it updates this app and no other, asks for confirmation (unless `--yes`), deactivates the active revision and waits until its replica is gone, deploys, starts the revision to run (activating the latest one again when the deployment made no new revision), and waits until it is ready. Each update has a short outage. On a failure after the outage began it exits 1 and prints how to start the gateway again.
- **Protection defaults.** `enableKeyVaultPurgeProtection` is `true` by default: once on, a deleted vault keeps its name for 90 days and cannot be purged. `enableStorageDeleteLock` is `false` by default: it puts a `CanNotDelete` lock on the audit storage account. **Turn it on in production**, and remove it before a teardown.
- **Read-only root file system.** Container Apps offers none, so on Azure the root file system is writable; the gateway still writes only to the audit folder.
- **Anchors.** The managed OpenTelemetry agent (preview) sends logs, anchors among them, and traces to Application Insights. The VER-3 export query is in the Azure guide.

A deployment to a test subscription is TST-7, with its checklist in the Azure guide; it was run on 29 Dec 2026 and, for three items after their fixes, on 2 Jan 2027, with the results under each item.

## Operator procedures

### Keep host time synced

Audit timestamps (`ts`) come from the host's UTC clock (AUD-14), and the token checks compare `exp` and `nbf` with the same clock, with at most `GRAVENWARD_CLOCK_SKEW_S` seconds of skew. Keep the host's time synced with NTP (for example with chrony or systemd-timesyncd) on any host you run. On a managed platform such as Azure Container Apps, the platform runs the host. A clock that jumps back makes `gravenward verify` print the warning `ts_backwards`, which does not fail the check, and a clock that is off by more than the skew makes good tokens fail with `expired_token` or `not_yet_valid`.

The owner record does not compare clocks across hosts: each gateway measures its 30-second wait with its own clock (section 7.5).

### Log retention and deletion

Keeping and deleting old audit files is the operator's job; the gateway never deletes a log file (section 3.2).

What the audit folder holds (section 7.5):

| File | What it is | Retention |
|---|---|---|
| `instance_id` | The chain's instance UUID | Keep while the chain is in use; copy it with any archive |
| `audit-000001.jsonl`, `audit-000002.jsonl`, ... | The log files, in number order; the highest-numbered one is the one being written | Archive and delete the oldest files only |
| `audit-00000N.jsonl.partial` (and `.partial.2` ...) | A partly written last line moved aside at startup after a crash (AUD-12), recorded in a `chain_recovered` entry | Archive with its log file |
| `gravenward.lock` | The lock file | Never delete it while a gateway runs |
| `gravenward.owner` | The owner record, while a gateway runs; a clean stop removes it | Never delete it while a gateway runs |
| `.gravenward-write-check` | Created and removed every 5 seconds to check the folder is writable | Leave it alone |

A file rotates at `GRAVENWARD_AUDIT_ROTATE_MB` (default 100 MiB), and the new file starts with `file_rotated`, which names the old file and its last hash (AUD-7).

To remove old files:

1. Copy the files you will remove, oldest first, to the place you keep archives, with a copy of `instance_id`. Check the archive with `gravenward verify <archive folder>` before you delete anything.
2. Remove only whole files, oldest first: the lowest-numbered files, from `audit-000001.jsonl` up, with no gaps. Never delete the highest-numbered file, the one the gateway writes to, and never edit a file, not even to shorten it. The gateway reads only the highest-numbered file when it starts, so the lower ones may be gone (section 7.5).

   You do not need to stop the gateway for this: removing whole files other than the highest-numbered one is safe while the gateway runs. Each lower-numbered file is complete and was forced to disk when the gateway rotated past it. The gateway keeps appending and rotating, a restart is ready, and the chain verifies from the first file present. The test `OldestFilesRemovedWhileTheWriterRunsLeaveAChainThatRestartsAndVerifies` in `tests/unit/Gravenward.Cli.Tests/Verify/VerifyWriterTests.cs` checks this with the real writer: it removes the two oldest of four files while the writer appends, keeps appending through one more rotation, restarts a writer on the folder, and runs `gravenward verify`, with anchors taken earlier on entries in the removed files. One more file is worth keeping until the next rotation: the one just below the highest-numbered file. If a crash cuts a rotation short and leaves the highest-numbered file empty, the next start continues from that file's last entry, and without it the gateway stays not ready (section 7.6, empty highest file).
3. Keep the anchors in the monitoring system at least as long as the audit files they check. On Azure the workspace keeps data for `logRetentionDays` (default 90).

What `gravenward verify` shows after old files are removed:

- The chain still verifies (exit 0) if the rest is intact. The `checked:` line names the first `seq` checked, which is no longer 0, and the chain starts at the first file present, whose first entry is `file_rotated` (section 7.8).
- With `--anchors`, anchors for `seq` numbers below the first entry present are counted as `outside_retained_log`, not as missing (VER-3). This is why removing the oldest files is not reported as a problem, and also why it cannot be told apart from someone else deleting them: only the archive and its own anchors show what those files held.
- A file removed from the middle is a gap in file numbers, which `verify` reports as `break_between_files` (exit 1).
- What `verify --anchors` does report as a problem (exit 1): an anchor whose hash differs from the entry at its `seq` (`hash_differs`, a changed or replaced log), an anchored `seq` past the end of the chain (`missing_from_chain`, a log cut short or replaced), and, with `--all-instances`, anchors for an instance with no chain present (`log_missing`).

### Starting a new audit chain on purpose

A gateway never starts a new chain over log files that are there (section 7.5). To start one on purpose, for example after `audit_chain_refused` or to retire a chain, move the audit folder's contents aside with the gateway stopped. [deploy/azure/README.md](../deploy/azure/README.md#starting-a-new-chain-on-purpose) has the Azure steps. In general:

1. **Stop the gateway** and wait until it has exited: on Azure, `az containerapp revision deactivate`, then wait until `az containerapp revision show` reports the revision inactive and `Stopped` with no replica left; with Compose, `docker compose -f deploy/compose/compose.yaml stop gateway`; with plain Docker, `docker stop --time 60 <container>`. Do not move files while it runs, even while it is not ready: it reads the folder again every 5 seconds and can find it half moved.
2. **Move every file** in the audit folder into a folder of its own outside it: `instance_id`, every `audit-NNNNNN.jsonl` and `.partial` file, `gravenward.owner` and `gravenward.lock`, so that the audit folder is empty. Moving rather than deleting keeps the old chain, which is still the record of what the gateway decided, and `gravenward verify <moved folder> --anchors anchors.jsonl` can check it where it now is. Never move the files back into a folder a gateway uses.
3. **Start the gateway again.** It finds the folder empty and starts a new chain with a new `instance_id` (`chain_start`, then `gateway_start`). When you verify the new folder, the old chain's anchors are listed as another instance's (`other_instance_not_checked`).

Moving only the log files and leaving `instance_id` in place also gives a new chain, but with the old `instance_id`; the old chain's anchors then read as `hash_differs` or `missing_from_chain` against the new chain. Move the whole folder so that the two chains are told apart.

**Deleted logs are detected by anchors** (section 7.5, VER-3), not by the folder rules. A running gateway logs `audit_chain_lost`, an `error` line with the last `seq` it had forced to disk, only when it reopens the chain it had open (after a failed write, or when it takes the folder again, section 7.5) and finds the log files gone; it then starts a new chain. A gateway started after the files went logs no such line: with `instance_id` still there it finishes what looks like an unfinished first start and logs only a warning, and with the folder empty it starts a new chain and logs nothing about the old one. So only the anchors in the monitoring system reliably show that a chain is gone, and only for entries that were forced to disk and anchored before the files went. When the `instance_id` file is still there, `gravenward verify <audit folder copy> --anchors anchors.jsonl` reports the old chain's anchors as `hash_differs` or `missing_from_chain` and exits 1. When `instance_id` went too, put the copy of the audit folder in an empty parent folder and run `gravenward verify <parent folder> --all-instances --anchors anchors.jsonl`, which reports the old `instance_id` as `log_missing` and exits 1.

### Exporting anchors and running verify

`gravenward verify` checks a chain without the gateway and without changing any file (VER-1, VER-5):

```sh
gravenward verify <file-or-folder> [--anchors <file>] [--all-instances] [--json]
```

It exits 0 when the chain is OK (warnings allowed), 1 when it found a problem, and 2 for a usage or input error (VER-4). It reports the first problem with its file, line and `seq`, then warnings, then how the anchors compare. `gravenward verify --help` lists every name it uses.

The anchor file is JSON Lines with `instance_id`, `seq`, `hash`, `ts` and `gateway_version` at the top level of each line (section 7.8). To make one:

- **Azure.** Run the `az monitor log-analytics query` command in [deploy/azure/README.md](../deploy/azure/README.md#exporting-anchors-for-gravenward-verify-ver-3), which turns its output into `anchors.jsonl` with `jq -c '.[]'`. That query is marked to be narrowed at TST-7.
- **Another OTLP backend.** Export the log records whose event name is `gravenward.audit.anchor`, and write one JSON object per line with those five attributes. `seq` may be a number or a string of digits.

Run `verify` on a copy of the audit folder, or on the folder of a stopped gateway, with the CLI from the image or from source:

```sh
# From source, with the .NET SDK
dotnet run --project src/Gravenward.Cli -- verify /path/to/audit-copy --anchors anchors.jsonl

# From the image, on a copy in a volume, read-only and with no network
docker run --rm --read-only --network none -v <volume>:/audit:ro -v "$PWD/anchors.jsonl:/anchors.jsonl:ro" \
  --entrypoint dotnet gravenward:local /app/cli/gravenward.dll verify /audit --anchors /anchors.jsonl
```

How to read the anchor results:

| Result | Meaning |
|---|---|
| `matched` | The anchor's hash equals the chain's entry at that `seq` |
| `hash_differs` | Problem: the chain's entry at that `seq` has another hash, so the log was changed or replaced |
| `missing_from_chain` | Problem: the chain has no entry at that `seq`, so the log was cut short or replaced |
| `outside_retained_log` | The anchor is below the first entry present; older files were removed (see [Log retention](#log-retention-and-deletion)) |
| `outside_checked_file` | One file was checked on its own and the anchor is outside it |
| `not_checked` | The anchor is above an earlier chain problem |
| `other_instance_not_checked` | The anchor is for another `instance_id` |
| `log_missing` | Problem, with `--all-instances`: anchors exist for an instance with no folder |

Anchoring does not protect entries written after the last anchor, and anchors are not signed (ANC-7). The [threat model](threat-model.md#anchors-are-not-signed) explains what that means for who may write to the monitoring system.

### Network rules

The gateway protects the older system only if callers cannot reach it any other way. Let the older system accept connections only from the gateway. The [threat model](threat-model.md#weaknesses-in-the-older-system-or-traffic-that-bypasses-the-gateway) explains how for Azure and for other hosts.

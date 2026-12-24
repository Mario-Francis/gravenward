# Performance

This page reports the load test of T24: added latency (NFR-1), memory (NFR-3) and startup time (NFR-4) of the gateway, and the audit chain after the load (TST-4, AUD-8). Requirement IDs point to [requirements.md](requirements.md).

Every result below is from one recorded run of the `Load test` workflow, [run 51642547529, attempt 1](https://github.com/Mario-Francis/gravenward/actions/runs/51642547529/attempts/1), copied from that run's job log (the `summary.md` and `results.json` that the job prints, and the output of the load test step). Nothing on this page is an estimate or a number from anywhere else (AGENTS.md, rule 4), except the added latency, which is an estimate as [Added latency](#added-latency-nfr-1) explains, the unit conversions marked as such, and the method's settings in [Method](#method), which are those of the scripts at commit `9ef6c8e`.

**These are shared-runner numbers.** The recorded run is on a GitHub-hosted runner, a virtual machine that other workloads share. Its numbers say how the gateway did on that runner on that day, not what it does on a dedicated host. [Rerunning on chosen hardware](#rerunning-on-chosen-hardware) says how to measure on a machine of your own choice.

## Recorded run

| | |
|---|---|
| Run | <https://github.com/Mario-Francis/gravenward/actions/runs/51642547529/attempts/1> (load test started `2026-12-24T18:20:56Z`, from `results.json` `meta.started`; 3 runs); the load test reported `every check passed` |
| Commit | `9ef6c8e34097c33a5e4cbb79f3b9b0dd496442a5` |
| Gateway version (`--version`) | `gravenward 0.1.0-load.3 (commit 9ef6c8e34097, built 2026-12-24T18:19:46Z)` |
| k6 | `grafana/k6:2.4.0`, pinned by digest (see [k6](#k6)); `k6 v2.4.0 (commit/dd9395906d, go1.27.3, linux/amd64)` |
| Artifact | `load-test-results-51642547529-1` of that run (kept 90 days): `results.json`, `summary.md`, the k6 summaries, the `docker stats` samples, the start times and `gravenward verify`'s output |

### Earlier runs

These two runs of the same job came before the recorded one. Only the recorded run's numbers are reported on this page.

- [Run 1](https://github.com/Mario-Francis/gravenward/actions/runs/51638164881): every set passed. Its numbers went only into the artifact and the job summary page, so they cannot be read from the log; the job now also prints them to the log.
- [Run 2](https://github.com/Mario-Francis/gravenward/actions/runs/51640011320): set 3 did not count. Its gateway run had 8 dropped iterations, and reached 199.88 requests per second.

## Hardware

Filled from the recorded run's `hardware.json` and `limits.json`, which `scripts/load-test.sh` writes from `/proc/cpuinfo`, `nproc`, `free -m`, `docker info` and `docker inspect` on the runner itself, as `results.json` (`hardware`, `method.gateway_limits`) and the load test step print them in the job log.

| | |
|---|---|
| Runner | GitHub-hosted (`RUNNER_ENVIRONMENT` `github-hosted`, `RUNNER_OS` `Linux`, `RUNNER_ARCH` `X64`), `ImageOS` `ubuntu26`, `ImageVersion` `20261214.36.1` (the job's runner image: `ubuntu-26.04`, version `20261214.36.1`) |
| CPU model (`/proc/cpuinfo`) | AMD EPYC 7763 64-Core Processor |
| Processors (`/proc/cpuinfo`, `nproc`) | 4 processors in `/proc/cpuinfo`, `nproc` 4 |
| Memory (`free -m`, in mebibytes) | Mem: total 15983, used 2223, free 9438, shared 72, buff/cache 4738, available 13759; Swap: total 3071, used 0, free 3071 |
| Docker (`docker info`: version, CPUs, memory, cgroup version and driver) | 29.4.2, 4 CPUs, `MemTotal` 16759398400 bytes (15983.0 MiB in `summary.md`), cgroup v2, driver `systemd`; storage driver `overlayfs`, Ubuntu 26.04.1 LTS; Docker Compose 5.1.3 |
| Kernel (`uname -srm`) | Linux 7.0.0-1024-azure x86_64 |
| Gateway container limits (`docker inspect`: `NanoCpus`, `Memory`) | `NanoCpus` 2000000000, `Memory` 4294967296, that is 2 CPUs and 4 GiB (converted); the script fails the run unless they are 2 CPUs and 4 GiB. NFR-1 says 4 GB: 4 GiB is 4.294967296 GB (converted, 1 GiB = 1.073741824 GB), so the limit is a little above it |

The gateway's 2 CPUs are 2 of the runner's 4 processors, which it shares with the rest of the stack and with k6 ([The stack](#the-stack)).

## Results

The run did 3 runs, each a `direct` and a `gateway` k6 run. Every run counted: no errors, no dropped iterations, enough memory readings in the last 30 s (30 in each run), and the decision entries matched (the `problems` lists in `results.json` are empty).

### Added latency (NFR-1)

Target: 95th percentile under 10 ms. Every run is listed, not the best one. A run with errors or dropped iterations does not count, and the job fails.

Measured minute at 200 requests per second, after 30 s of warm-up, as `summary.md` gives them (`results.json` has the unrounded values):

| Run | Target | Sent (warm-up + measured) | Rate reached | Errors | Dropped iterations | p50 | p95 | p99 |
|---|---|---|---|---|---|---|---|---|
| 1 | direct | 6001 + 12001 | 200.02/s | 0 | 0 | 0.22 ms | 0.27 ms | 0.31 ms |
| 1 | gateway | 6001 + 12001 | 200.02/s | 0 | 0 | 0.62 ms | 0.76 ms | 1.30 ms |
| 2 | direct | 6001 + 12001 | 200.02/s | 0 | 0 | 0.23 ms | 0.27 ms | 0.31 ms |
| 2 | gateway | 6000 + 12001 | 200.02/s | 0 | 0 | 0.65 ms | 0.79 ms | 1.07 ms |
| 3 | direct | 6001 + 12001 | 200.02/s | 0 | 0 | 0.23 ms | 0.27 ms | 0.31 ms |
| 3 | gateway | 6001 + 12001 | 200.02/s | 0 | 0 | 0.63 ms | 0.76 ms | 0.96 ms |

Estimate of added latency, the gateway run's percentile minus the direct run's. The two are separate k6 runs, one after the other, so the difference is an estimate, not a per-request measurement. It is computed from the unrounded values in `results.json`, so a cell can differ by 0.01 ms from the rounded figures above.

| Run | Counts | p50 | p95 | p99 |
|---|---|---|---|---|
| 1 | yes | +0.40 ms | +0.49 ms | +0.99 ms |
| 2 | yes | +0.42 ms | +0.51 ms | +0.76 ms |
| 3 | yes | +0.41 ms | +0.49 ms | +0.65 ms |

Against the target: in each of the three runs the estimated added p95 (+0.49 ms, +0.51 ms, +0.49 ms) is under 10 ms, and so is the gateway run's whole p95 (0.76 ms, 0.79 ms, 0.76 ms), which does not depend on the subtraction. This is on a shared runner, with k6, the gateway and LegacyRecords on one host and one Compose network, so the extra hop through the gateway crosses no real network; where the gateway and the system behind it are on different hosts, that network time comes on top and was not measured here.

### Memory (NFR-3)

Target: under 256 MB. The gateway container during each gateway run, `docker stats`' memory usage, in MiB as the log gives it.

| Run | Peak (warm-up and measured minute) | Mean over the last 30 s of the measured minute | Readings in those 30 s |
|---|---|---|---|
| 1 | 86.0 MiB | 78.0 MiB | 30 |
| 2 | 87.9 MiB | 69.8 MiB | 30 |
| 3 | 79.4 MiB | 69.7 MiB | 30 |

Against the target: what was measured is MiB, and the target is in MB (1 MiB = 1.048576 MB). Converted, 256 MB is 244.140625 MiB. The highest reading of any gateway run, 87.9 MiB (run 2), is under that, and so is every mean. These readings cover 90 s of load at 200 requests per second each time; memory over a longer run or another load was not measured.

### Startup (NFR-4)

Target: under 5 s with reachable issuers.

| | |
|---|---|
| Median of 10 starts | 665.0 ms |
| Slowest start | 701.7 ms |
| All 10 starts | 701.5, 652.1, 701.4, 652.2, 655.9, 652.6, 701.4, 652.2, 701.7, 674.2 ms |
| Longest gap between two readiness polls | 53.2 ms (polled every 50 ms) |

Against the target: all 10 starts, the slowest 701.7 ms, are under 5 s. They are restarts with the image already on the runner and Keycloak up, as [Startup](#startup) describes; the readiness polls are about 50 ms apart, so each time can be up to one poll gap later than the moment the gateway became ready.

### Audit chain after the load (TST-4, AUD-8)

| | |
|---|---|
| Requests k6 sent through the gateway, all runs, warm-up included | 54005 |
| Decision entries added by each k6 run | direct runs 0 each; gateway runs 18002, 18001 and 18002 |
| Decision entries in the chain | 54005 (of them the load test's allowed request: 54005); completion entries: 54005; log files: 1 |
| `gravenward verify` | exit 0, 108054 entries in 1 files checked, 0 warnings |

## Method

The workflow `.github/workflows/load-test.yml` runs `scripts/load-test.sh` in one job. The script sets up the stack once, measures startup, then does every run, one after the other, and writes `results.json` and `summary.md`; the job prints `summary.md` to its job summary, prints `summary.md` and `results.json` to its log, and uploads everything as an artifact. `scripts/load-test.py` does the sampling, the start timing and the arithmetic; `tests/load/records.js` is the k6 script.

### The stack

The Compose stack of `deploy/compose` (the gateway image built from the root `Dockerfile`, LegacyRecords as the upstream, Keycloak with the demo realm, the OpenTelemetry Collector, and LegacyPermits, which the load does not use), as the Compose project `gravenward-load`, with the changes of `tests/load/compose.load.yaml`:

- The gateway container is limited to 2 CPUs and 4 GiB, as `docker run --cpus=2 --memory=4g` (NFR-1's 2 vCPU / 4 GB). The script reads the limits back with `docker inspect` and fails the run if they are not applied.
- `GRAVENWARD_AUDIT_ROTATE_MB` and `GRAVENWARD_ANCHOR_INTERVAL_S` are section 8's defaults (AUD-7, ANC-1) instead of the demo's small values, and `OTEL_METRIC_EXPORT_INTERVAL` is the OpenTelemetry SDK's default.
- The collector's debug exporter prints at verbosity `basic` instead of `detailed`. The gateway still exports every span, metric, log record and anchor over OTLP.

k6 and LegacyRecords run in containers of their own, with no limits, on the same host and the same Compose network as the gateway.

### The request

`GET /api/records/R-2001` with `Authorization: Bearer <token>`, where the token is a client-credentials token of the demo realm's `records-reader` client (scope `records.read`, audience `permits-gateway`). Through the gateway it is an allowed, authenticated request that takes every step: the token checks, the policy decision (route `records-rest`, rule `read-records`), the decision entry written before the request is forwarded, the forward to LegacyRecords and the completion entry. A request counts as an error unless the answer is a 200 whose body holds record `R-2001`; a timeout (10 s) or a refused connection is an error too.

A new token is fetched from Keycloak, the way `scripts/demo.sh` and CI fetch theirs, before each k6 run and reused for the whole run. The script checks the token's client, scope and audience, and that it has at least 150 s left (warm-up, measured minute, k6's graceful stop and a margin). The token is never printed or put on a command line: k6 reads it from a file in a private temporary folder, mounted read-only, and it is not in the artifact.

### Direct and through the gateway

Each run is two k6 runs of the same script with the same settings, first `direct`, then `gateway`. Only the target differs:

- `direct`: `http://legacy-records:8080/api/records/R-2001`, straight at the upstream, from the k6 container on the Compose network.
- `gateway`: `http://gateway:8080/api/records/R-2001`, through the gateway on the same network, which forwards to the same LegacyRecords container.

So the two runs differ by the gateway alone: the same client, the same upstream, the same network path to it. The added latency is the gateway run's percentile minus the direct run's, for p50, p95 and p99 of the measured minute. Because the two runs are separate, it is called an estimate.

### k6 settings

- Executor `constant-arrival-rate` at 200 requests per second, as two scenarios one after the other: `warmup` for 30 s, then `measured` for 60 s. Only the measured scenario's requests give the percentiles and the rate reached.
- Rate reached: the measured scenario's request count divided by 60 s.
- Errors: requests of either scenario that were not a 200 with the record. Dropped iterations: k6's `dropped_iterations` of either scenario, the requests it could not start on time.
- A run, direct or gateway, with any error or dropped iteration does not count, and the job fails; it is still listed.
- Percentiles are k6's `http_req_duration` (sending, waiting and receiving; connection setup is not part of it, and k6 keeps connections open between requests).

### Memory

During every k6 run, a `docker stats --no-stream` reading of the gateway container is started once a second, on a fixed schedule however long each takes. A reading is placed in time by when it came back, against the wall-clock time at which k6's scenarios started (k6's `setup()`). The memory is `docker stats`' memory usage, which leaves out the inactive file cache.

- Peak: the highest reading of the gateway run, warm-up and measured minute together.
- Mean: the mean of the readings in the last 30 s of the measured minute. The run does not count if fewer than 25 readings fall in those 30 s.

Readings during the direct runs, when the gateway is idle, are in the artifact too.

### Startup

After the stack has started, with every image built or pulled and the gateway ready once, so that Keycloak is up and its keys load: 10 times, the gateway container is stopped with `docker stop` (SIGTERM, a clean stop that ends the chain with `gateway_stop` and releases the owner record), Keycloak's healthcheck is checked, and then `docker start` is timed from just before it is called until the first 200 from `http://127.0.0.1:8081/healthz/ready`. A readiness poll is started every 50 ms, each in a thread of its own so that a slow answer never holds up the next one; the time is when the first 200 came back. The longest gap between the start of two polls is recorded, and the measurement does not count if it is over 100 ms. The median and the slowest of the 10 are reported, with all 10.

### Audit chain

The gateway writes one decision entry for each request on its main port, and during the load test only k6 calls the main port (readiness polls go to the health port and tokens come from Keycloak directly). What is counted:

- Requests sent: k6's `http_reqs` of both scenarios, warm-up included, of every gateway run.
- Decision entries: the lines of type `decision` in the audit folder, whole lines only.

After each k6 run the script copies the audit folder and counts again: a direct run must add no decision entry and a gateway run exactly as many as k6 sent. At the end the gateway is stopped, the chain must hold exactly as many decision entries as k6 sent through the gateway in all runs, each of them the allowed request (allow, `records-rest`, `read-records`, `GET /api/records/R-2001`), and `gravenward verify --json`, the CLI in the gateway image, must exit 0 with result `ok` on the audit volume. Otherwise the job fails.

## Rerunning on chosen hardware

**On GitHub Actions.** Actions, then `Load test`, then `Run workflow`. The inputs are `runs` (1 to 10, default 3) and `runner`, the label of the runner to run on: `ubuntu-latest` for a GitHub-hosted runner, or the label of a larger runner or a self-hosted runner of your own on the hardware you want to measure. The runner must be Linux with Docker and Compose v2, `curl` and `python3`, and should have more than 2 CPUs, so that k6, LegacyRecords and Keycloak do not take the gateway's 2. The results are in the run's artifact, its job summary and its log.

**On a host of your own.** On a Linux host with Docker and Compose v2, `curl` and `python3`, from the repository root:

```sh
bash scripts/load-test.sh --out load-results
```

`scripts/load-test.sh --help` lists the options (`--runs`, `--no-build`, `--reset`, `--keep`). It uses the host ports 8080, 8081 and 8180 on 127.0.0.1, and removes its stack and volumes at the end.

Results from other hardware go on this page only with their method, their hardware and where they were recorded.

## k6

The load is generated with [k6](https://github.com/grafana/k6), which is licensed under the **GNU Affero General Public License v3.0 (AGPL-3.0)**. It is used only as an outside tool: it runs from its own container image, as a separate program, against the gateway over HTTP. No k6 code is part of Gravenward, linked into it or shipped in its image, and Gravenward's own code stays under its license (Apache 2.0). The k6 script `tests/load/records.js` is Gravenward's own.

The image is pinned by tag and digest in `scripts/load-test.sh`:

```
docker.io/grafana/k6:2.4.0@sha256:d41bb79cd8de5a7ad619b53570e3712633e8bff0937010a5c6c57a4747e7a276
```

The digest is that of the tag's multi-platform index as Docker Hub's API lists it for `grafana/k6:2.4.0`: <https://hub.docker.com/v2/repositories/grafana/k6/tags/2.4.0> (looked up 2026-12-24). To move to another k6 release, take the new tag's digest from the same API and change it in the script.

#!/usr/bin/env bash
# T24 (NFR-1, NFR-3, NFR-4, TST-4): the load test on the Docker Compose stack, run by .github/workflows/load-test.yml.
# Linux only (docker stats, /proc/cpuinfo); bash 3.2 or later, Docker with Compose v2, curl and python3. It keeps to
# bash 3.2 all the same, so that scripts/check-bash32.py and the macos-bash job's bash -n need no exception. The usage
# text below is the documentation; docs/performance.md has the method and the results.
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: scripts/load-test.sh --out <folder> [--runs <n>] [--no-build] [--reset] [--keep]

Measures the gateway on the Compose stack of deploy/compose with the changes of tests/load/compose.load.yaml (the
gateway container limited to 2 CPUs and 4 GiB, as docker run --cpus=2 --memory=4g; section 8's rotation and anchor
defaults), as the Compose project gravenward-load:

  startup  10 times: stop the gateway (SIGTERM), check that Keycloak is healthy, then time docker start until the
           first 200 on http://127.0.0.1:8081/healthz/ready, polled every 50 ms (NFR-4); the images are built and
           pulled, and the gateway was ready once, before the first start
  runs     <n> times (default 3), one after the other: k6 (its own container, image pinned by digest) runs
           tests/load/records.js, constant-arrival-rate at 200 requests per second, 30 s warm-up then 60 s measured,
           GET /api/records/R-2001 with a records-reader client-credentials token from the demo Keycloak (a new token
           for each k6 run, with at least 150 s left):
             direct   straight at LegacyRecords, http://legacy-records:8080, on the Compose network
             gateway  through the gateway, http://gateway:8080, on the same network: token checks, the policy
                      decision (rule read-records) and the audit write
           docker stats samples the gateway container once a second during both (NFR-3); after each k6 run a copy of
           the audit folder is counted: a direct run adds no decision entry, a gateway run exactly one for each request
           k6 sent (warm-up and measured)
  audit    the gateway is stopped, its chain must hold one decision entry for each request k6 sent through it, every
           one the allowed request, and gravenward verify (the CLI in the gateway image) must pass (TST-4, AUD-8)

Everything goes into <folder>, which must be new or empty: results.json, summary.md, the k6 summaries (k6/), the
docker stats samples (stats/), the start times (startup.json), the decision counts (audit/), verify's output
(verify.json, verify.err, verify.exit), the hardware (hardware.json), the gateway's limits (limits.json) and the
container logs (logs/). The token is in a private temporary folder only and never printed or written to <folder>.

  --out <folder>  Where the results go (required).
  --runs <n>      How many runs, 1 to 10 (default 3). Every run is reported, and every run must count.
  --no-build      Use the images already built (docker compose up --no-build).
  --reset         Remove an existing stack of the Compose project gravenward-load, with its volumes, first.
  --keep          Leave the stack (with the gateway stopped) at the end. Remove it with: docker compose
                  -p gravenward-load -f deploy/compose/compose.yaml -f tests/load/compose.load.yaml down -v
  --help          Print this help.

Exit codes: 0 every check passed; 1 a run does not count (errors, dropped iterations, too few memory samples, a
decision count that does not match, the limits not applied) or verify failed, as summary.md says; 2 usage or setup
error (not Linux, no Docker, a stack already there without --reset, the gateway not ready, no token, a failed start).
EOF
}

usage_error() {
  echo "load-test: $1 (see 'scripts/load-test.sh --help')" >&2
  exit 2
}

setup_error() {
  echo "load-test: $1" >&2
  exit 2
}

progress() {
  echo "load-test: $1" >&2
}

out=
runs=3
build=true
reset=false
keep=false
while [ $# -gt 0 ]; do
  case $1 in
    --help)
      usage
      exit 0
      ;;
    --out)
      [ $# -ge 2 ] || usage_error "--out needs a folder"
      out=$2
      shift
      ;;
    --runs)
      [ $# -ge 2 ] || usage_error "--runs needs a number"
      runs=$2
      shift
      ;;
    --no-build)
      build=false
      ;;
    --reset)
      reset=true
      ;;
    --keep)
      keep=true
      ;;
    *)
      usage_error "unknown argument '$1'"
      ;;
  esac
  shift
done
[ -n "$out" ] || usage_error "--out is required"
case $runs in
  '' | *[!0-9]*) usage_error "--runs must be a whole number from 1 to 10, not '$runs'" ;;
esac
if [ "$runs" -lt 1 ] || [ "$runs" -gt 10 ]; then
  usage_error "--runs must be a whole number from 1 to 10, not '$runs'"
fi

[ "$(uname -s)" = Linux ] || setup_error "the load test runs on Linux only (docker stats, /proc/cpuinfo)"
command -v docker > /dev/null || setup_error "docker is not on the PATH"
docker compose version > /dev/null 2>&1 || setup_error "docker compose (Compose v2) does not run"
docker info > /dev/null 2>&1 || setup_error "cannot reach the Docker daemon (docker info fails)"
command -v curl > /dev/null || setup_error "curl is not on the PATH"
command -v python3 > /dev/null || setup_error "python3 is not on the PATH"
python3 -I -c '' > /dev/null 2>&1 || setup_error "python3 does not run"

root=$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." > /dev/null && pwd -P)
project=gravenward-load
compose=(docker compose -p "$project" -f "$root/deploy/compose/compose.yaml" -f "$root/tests/load/compose.load.yaml")
helper=(python3 -I "$root/scripts/load-test.py")
network=${project}_default
# k6 (AGPL-3.0), an outside tool run from its own image and not part of Gravenward: grafana/k6 2.4.0, pinned by the
# digest of its multi-platform index as Docker Hub's API lists it for that tag
# (https://hub.docker.com/v2/repositories/grafana/k6/tags/2.4.0).
k6_image=docker.io/grafana/k6:2.4.0@sha256:d41bb79cd8de5a7ad619b53570e3712633e8bff0937010a5c6c57a4747e7a276
k6_container=$project-k6
gateway_url=http://gateway:8080/api/records/R-2001
direct_url=http://legacy-records:8080/api/records/R-2001
health=http://127.0.0.1:8081
keycloak=http://127.0.0.1:8180
audit_folder=/var/lib/gravenward/audit
starts=10
# 30 s warm-up, 60 s measured, up to 30 s of k6's graceful stop, and 30 s to spare.
token_min_s=150

if [ -e "$out" ] && [ -n "$(ls -A "$out" 2> /dev/null)" ]; then
  usage_error "--out $out is not empty"
fi
mkdir -p "$out/k6" "$out/stats" "$out/tokens" "$out/audit" "$out/logs" || setup_error "cannot make $out"
out=$(cd "$out" && pwd -P)

# The token and the token responses are in here, never in $out.
umask 077
work=$(mktemp -d "${TMPDIR:-/tmp}/gravenward-load.XXXXXX") || setup_error "cannot make a temporary folder"
mkdir "$work/secrets"
stack=false
sampler=
stop_file=

cleanup() {
  local code=$?
  set +e
  if [ -n "$sampler" ]; then
    touch "$stop_file"
    wait "$sampler" 2> /dev/null
  fi
  docker rm -f "$k6_container" > /dev/null 2>&1
  if $stack; then
    "${compose[@]}" ps -a > "$out/logs/compose-ps.txt" 2>&1
    "${compose[@]}" logs --no-color gateway > "$out/logs/gateway.log" 2>&1
    "${compose[@]}" logs --no-color --tail 200 legacy-records keycloak otel-collector > "$out/logs/others.log" 2>&1
    if [ "$code" -ne 0 ] && [ "$code" -ne 1 ]; then
      echo "--- docker compose ps -a" >&2
      cat "$out/logs/compose-ps.txt" >&2
      echo "--- the last 40 lines of the gateway's log" >&2
      tail -n 40 "$out/logs/gateway.log" >&2
    fi
    if $keep; then
      progress "the stack is still there; remove it with:"
      progress "  docker compose -p $project -f deploy/compose/compose.yaml -f tests/load/compose.load.yaml down -v"
    else
      progress "removing the stack and its volumes"
      "${compose[@]}" down -v --remove-orphans > "$work/down.log" 2>&1 || cat "$work/down.log" >&2
    fi
  fi
  rm -rf "$work"
  exit "$code"
}
trap cleanup EXIT
trap 'exit 2' HUP INT TERM

compose_step() {
  local what=$1
  shift
  if ! "${compose[@]}" "$@" > "$work/compose.log" 2>&1; then
    tail -n 60 "$work/compose.log" >&2
    setup_error "docker compose $what failed"
  fi
}

wait_ready() {
  local deadline=$((SECONDS + 180)) answer
  while :; do
    answer=$(curl -q -s --noproxy '*' --max-time 2 -w ' %{http_code}' "$health/healthz/ready") || answer="no answer"
    if [ "$answer" = '{"status":"ready"} 200' ]; then
      return
    fi
    [ "$SECONDS" -lt "$deadline" ] || setup_error "the gateway was not ready within 180 s; last answer: $answer"
    sleep 1
  done
}

# count_decisions <name>: copies the gateway's audit folder, running or stopped, and counts its entries into
# $out/audit/<name>.json. The audit volume itself is only ever read.
count_decisions() {
  rm -rf "$work/audit"
  if ! "${compose[@]}" cp "gateway:$audit_folder/." "$work/audit" > "$work/cp.log" 2>&1; then
    cat "$work/cp.log" >&2
    setup_error "cannot copy the gateway's audit folder"
  fi
  "${helper[@]}" decisions "$work/audit" "$out/audit/$1.json" > /dev/null || setup_error "cannot count the entries"
  rm -rf "$work/audit"
}

# fetch_token <name>: a records-reader token from the demo Keycloak, client credentials, into $work/secrets/token.
# The form, with the client's demo-only secret, goes on standard input, so that it is on no command line.
fetch_token() {
  local status rc=0 form
  rm -f "$work/secrets/token"
  form='grant_type=client_credentials&client_id=records-reader'
  form="$form&client_secret=demo-only-records-reader-secret"
  status=$(printf '%s' "$form" \
    | curl -q -s --noproxy '*' --max-time 30 -o "$work/token.json" -w '%{http_code}' --data @- \
      "$keycloak/realms/county/protocol/openid-connect/token") || status=000
  "${helper[@]}" token "$status" "$work/token.json" "$work/secrets/token" "$out/tokens/$1.json" "$token_min_s" \
    >&2 || rc=$?
  rm -f "$work/token.json"
  [ "$rc" -eq 0 ] || setup_error "no usable token for records-reader"
}

# k6_run <run> <target> <url>: one k6 run with docker stats sampling the gateway container alongside, then the
# decision count.
k6_run() {
  local name="run-$1-$2" rc=0
  fetch_token "$name"
  stop_file=$work/stop-$name
  "${helper[@]}" sample "$gateway_container" "$out/stats/$name.jsonl" "$stop_file" &
  sampler=$!
  progress "$name: k6 at 200 requests per second, 30 s warm-up and 60 s measured, at $3"
  docker run --rm --name "$k6_container" --network "$network" --user "$(id -u):$(id -g)" \
    -e K6_NO_USAGE_REPORT=true -e TARGET_URL="$3" -e TOKEN_FILE=/secrets/token -e SUMMARY_FILE="/out/$name.json" \
    -v "$root/tests/load:/scripts:ro" -v "$work/secrets:/secrets:ro" -v "$out/k6:/out" \
    "$k6_image" run --quiet --no-usage-report /scripts/records.js < /dev/null > "$out/k6/$name.log" 2>&1 || rc=$?
  touch "$stop_file"
  wait "$sampler" || true
  sampler=
  rm -f "$work/secrets/token"
  echo "$rc" > "$out/k6/$name.exit"
  if [ "$rc" -ne 0 ]; then
    progress "$name: k6 exited $rc"
    tail -n 20 "$out/k6/$name.log" >&2
  fi
  count_decisions "$name"
}

project_label=label=com.docker.compose.project=$project
containers=$(docker ps -a -q --filter "$project_label" | grep -c .) || true
volumes=$(docker volume ls -q --filter "$project_label" | grep -c .) || true
if [ "$containers" -gt 0 ] || [ "$volumes" -gt 0 ]; then
  $reset || setup_error "the Compose project $project already has $containers container(s), $volumes volume(s)"
  progress "--reset: removing the stack of the Compose project $project with its volumes"
  stack=true
  compose_step "down -v" down -v --remove-orphans
fi

stack=true
if $build; then
  progress "building the images and starting the stack"
  compose_step "up -d --build" up -d --build
else
  progress "starting the stack with the images already built"
  compose_step "up -d --no-build" up -d --no-build
fi
progress "waiting up to 180 s for $health/healthz/ready"
wait_ready
gateway_container=$("${compose[@]}" ps -q gateway) || setup_error "docker compose ps failed"
keycloak_container=$("${compose[@]}" ps -q keycloak) || setup_error "docker compose ps failed"
if [ -z "$gateway_container" ] || [ -z "$keycloak_container" ]; then
  setup_error "no gateway or Keycloak container"
fi
docker network inspect "$network" > /dev/null 2>&1 || setup_error "no Docker network $network"

limits=$(docker inspect -f '{{.HostConfig.NanoCpus}} {{.HostConfig.Memory}}' "$gateway_container") \
  || setup_error "cannot read the gateway container's limits"
python3 -I -c 'import json, sys; cpus, memory = sys.argv[2].split(); json.dump({"nano_cpus": int(cpus),
"memory": int(memory)}, open(sys.argv[1], "w"), indent=2)' "$out/limits.json" "$limits" \
  || setup_error "cannot write limits.json"
progress "gateway limits (NanoCpus, Memory): $limits"
"${helper[@]}" hardware "$out/hardware.json" >&2 || setup_error "cannot read the hardware"

progress "pulling $k6_image"
docker pull -q "$k6_image" > /dev/null || setup_error "cannot pull $k6_image"
k6_version=$(docker run --rm "$k6_image" version 2> /dev/null | head -n 1) || setup_error "k6 does not run"
gateway_version=$(docker run --rm --entrypoint dotnet "$(docker inspect -f '{{.Image}}' "$gateway_container")" \
  /app/cli/gravenward.dll --version 2> /dev/null) || gateway_version=unknown
run_url=
if [ -n "${GITHUB_RUN_ID:-}" ]; then
  run_url="${GITHUB_SERVER_URL:-https://github.com}/${GITHUB_REPOSITORY:-}/actions/runs/$GITHUB_RUN_ID"
  run_url="$run_url/attempts/${GITHUB_RUN_ATTEMPT:-1}"
fi
commit=$(git -C "$root" rev-parse HEAD 2> /dev/null) || commit=unknown
python3 -I -c 'import json, sys; keys = ["run_url", "commit", "k6_image", "k6_version", "gateway_version", "runs",
"started"]; json.dump(dict(zip(keys, sys.argv[2:])), open(sys.argv[1], "w"), indent=2)' "$out/meta.json" \
  "$run_url" "$commit" "$k6_image" "$k6_version" "$gateway_version" "$runs" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  || setup_error "cannot write meta.json"

progress "startup (NFR-4): $starts starts, each from docker start to the first 200 on /healthz/ready"
"${helper[@]}" startup "$gateway_container" "$keycloak_container" "$health/healthz/ready" "$starts" \
  "$out/startup.json" >&2 || setup_error "the startup measurement failed"
wait_ready
count_decisions baseline

run=1
while [ "$run" -le "$runs" ]; do
  k6_run "$run" direct "$direct_url"
  k6_run "$run" gateway "$gateway_url"
  run=$((run + 1))
done

progress "stopping the gateway, counting its decision entries and verifying its chain"
compose_step "stop gateway" stop gateway
count_decisions final
code=0
"${compose[@]}" run --rm --no-deps -T --entrypoint dotnet gateway /app/cli/gravenward.dll verify "$audit_folder" \
  --json < /dev/null > "$out/verify.json" 2> "$out/verify.err" || code=$?
echo "$code" > "$out/verify.exit"

rc=0
"${helper[@]}" summarize "$out" "$runs" >&2 || rc=$?
if [ "$rc" -gt 1 ]; then
  setup_error "the summary failed"
fi
if [ "$rc" -eq 1 ]; then
  # A run does not count; summary.md says why. The cleanup keeps the exit code.
  exit 1
fi

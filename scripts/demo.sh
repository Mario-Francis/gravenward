#!/usr/bin/env bash
# T19 (DEMO-1): the demo on the Docker Compose stack of deploy/compose, which checks each outcome as it goes.
# Linux and macOS: bash 3.2 or later, Docker with Compose v2, curl 7.55 or later and python3. The usage text below is
# the documentation. For macOS's bash 3.2: no associative arrays, mapfile or readarray, ${var,,} or ${var^^},
# declare -n/-g/-l/-u, &>>, |&, negative array indexes, [[ -v, ${x@Q}, exec {fd}>, and no "${array[@]}" of an array
# that can be empty (set -u). CI checks this (scripts/check-bash32.py, and a macOS job).
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: scripts/demo.sh [--reset] [--keep] [--no-build] [--tamper]

Runs DEMO-1 on the Docker Compose stack of deploy/compose, as the realm's user demo-contractor (role
ContractorPortal), and checks each outcome:

  1. allowed          SubmitPermit: 200, forwarded to LegacyPermits, rule portal-submit
  2. missing role     GetPermit, which needs VendorSupport: 403 no_matching_rule
  3. wrong operation  DeletePermit: 403 explicit_deny, rule no-delete-for-apps
  4. SOAP mismatch    a DeletePermit body sent with SOAPAction GetPermitStatus: 403 soap_action_mismatch (POL-6)
  5. verify           the gateway is stopped (its last entry is gateway_stop), its audit folder is copied out with
                      docker compose cp, and gravenward verify, the CLI in the gateway image, checks the untouched
                      copy, mounted read-only (VER-5): exit 0. The copy goes into a throwaway Docker volume (with
                      docker cp, so no host folder is shared with a container), which verify gets mounted :ro in a
                      container of the gateway image with a read-only root file system and no network; the volume is
                      removed afterwards
  6. edited line      in a second copy, step 1's decision entry is changed from allow to deny, keeping the line in
                      canonical form: verify exits 1 with a changed entry at that line

For each request it prints what is asked, the gateway's answer (status and reason) and the request's decision entry
in the audit log (rule, reason, caller), read from a copy of the gateway's audit folder. The audit volume itself is
only ever read. The token is never printed, in any part; the password is the realm's demo-only one
(deploy/compose/README.md).

Every run starts from nothing, on the Compose project gravenward, the one compose.yaml names. If that project already
has containers or volumes (a stack started as deploy/compose/README.md says, or left by --keep), the demo stops with
exit 2 and changes nothing, since removing them would delete that stack's audit log; with --reset it removes them
first (docker compose down -v). Then it runs docker compose up -d --build, which waits for Keycloak's healthcheck
(about 5 minutes at most) before it starts the gateway, and then waits up to 180 s for the gateway to be ready. At the
end it removes the stack and its volumes again.

  --reset     Remove an existing stack of the Compose project gravenward first, with its volumes and so its audit
              log, instead of stopping.
  --keep      Leave the stack running at the end, with the gateway started again (its chain continues). Remove it
              with: docker compose -p gravenward -f deploy/compose/compose.yaml down -v
  --no-build  Use the images already built (docker compose up --no-build), as by an earlier run or by
              docker compose -f deploy/compose/compose.yaml up --build (whose stack, if still there, needs --reset).
              With --tamper, also use the Release outputs already built (tamper-test.sh --no-build).
  --tamper    Also run scripts/tamper-test.sh --audit-dir on the untouched copy (needs the .NET SDK). Its cases need
              at least two log files, so before the gateway stops the demo sends GET /api/records/health until the
              audit log has rotated (at 1 MiB in compose.yaml), which takes some thousands of requests.
  --help      Print this help.

Prints one line per step, then the answer, the audit entry and ok or FAILED; progress goes to stderr.
Exit codes: 0 every outcome as expected; 1 an outcome differed; 2 usage or setup error (no Docker, curl older than
7.55, python3 that does not run, a stack already there without --reset, a failed build, the gateway not ready within
180 s, no token).
EOF
}

usage_error() {
  echo "demo: $1 (see 'scripts/demo.sh --help')" >&2
  exit 2
}

setup_error() {
  echo "demo: $1" >&2
  exit 2
}

progress() {
  echo "demo: $1" >&2
}

keep=false
reset=false
build=true
tamper=false
while [ $# -gt 0 ]; do
  case $1 in
    --help)
      usage
      exit 0
      ;;
    --keep)
      keep=true
      ;;
    --reset)
      reset=true
      ;;
    --no-build)
      build=false
      ;;
    --tamper)
      tamper=true
      ;;
    *)
      usage_error "unknown argument '$1'"
      ;;
  esac
  shift
done

command -v docker > /dev/null || setup_error "docker is not on the PATH"
docker compose version > /dev/null 2>&1 || setup_error "docker compose (Compose v2) does not run"
docker info > /dev/null 2>&1 || setup_error "cannot reach the Docker daemon (docker info fails)"
command -v curl > /dev/null || setup_error "curl is not on the PATH"
# -H @file, which keeps the token off the command line, needs curl 7.55. -q, first in every curl call, ignores
# ~/.curlrc, so that it cannot turn on --verbose or --trace and print the Authorization header.
curl_version=$(curl -q --version 2> /dev/null | sed -n '1s/^curl \([0-9][0-9]*\.[0-9][0-9]*\).*/\1/p') || true
[ -n "$curl_version" ] || setup_error "cannot read the version of curl (curl --version)"
curl_major=${curl_version%.*}
curl_minor=${curl_version#*.}
if [ "$curl_major" -lt 7 ] || { [ "$curl_major" -eq 7 ] && [ "$curl_minor" -lt 55 ]; }; then
  setup_error "curl $curl_version is too old: the demo needs curl 7.55 or later (for -H @file)"
fi
command -v python3 > /dev/null || setup_error "python3 is not on the PATH"
# macOS's /usr/bin/python3 is a stub until the Command Line Tools are installed.
python3 -I -c '' > /dev/null 2>&1 || setup_error "python3 does not run (python3 -c '' fails); install Python 3"
if $tamper; then
  command -v dotnet > /dev/null || setup_error "--tamper needs dotnet on the PATH"
fi

root=$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." > /dev/null && pwd -P)
# The project name is fixed, so that COMPOSE_PROJECT_NAME cannot point the demo at another stack; it is the one
# compose.yaml names, so that the images of an earlier up --build serve --no-build.
compose=(docker compose -p gravenward -f "$root/deploy/compose/compose.yaml")
check=(python3 -I "$root/scripts/demo-check.py")
edit=(python3 -I "$root/scripts/tamper-edit.py")
gateway=http://127.0.0.1:8080
health=http://127.0.0.1:8081
keycloak=http://127.0.0.1:8180
audit_folder=/var/lib/gravenward/audit
ns=urn:gravenward:samples:legacy-permits

# The token's header file and the audit copies are in here; nothing in it is for anyone else.
umask 077
work=$(mktemp -d "${TMPDIR:-/tmp}/gravenward-demo.XXXXXX") || setup_error "cannot make a temporary folder"
# Without links, so that docker cp gets real paths: on macOS, TMPDIR is under /var, a link to /private/var.
work=$(cd "$work" && pwd -P)
auth=$work/authorization
# Throwaway names for the verify volumes and the container that fills them, from the folder's random part.
scratch=gravenward-demo-$(printf '%s' "${work##*.}" | tr -cd 'A-Za-z0-9')
verify_runs=0
volume=
helper=
stack=false
gateway_stopped=false
passed=0
failed=0

cleanup() {
  local code=$?
  set +e
  if [ -n "$helper" ]; then
    docker rm -f "$helper" > /dev/null 2>&1
  fi
  if [ -n "$volume" ]; then
    docker volume rm -f "$volume" > /dev/null 2>&1
  fi
  if $stack; then
    if [ "$code" -ne 0 ]; then
      echo "--- docker compose ps -a" >&2
      "${compose[@]}" ps -a >&2
      echo "--- the last 40 log lines of the gateway and of Keycloak" >&2
      "${compose[@]}" logs --no-color --tail 40 gateway keycloak >&2
    fi
    if $keep; then
      if $gateway_stopped; then
        progress "starting the gateway again"
        "${compose[@]}" start gateway > "$work/start.log" 2>&1 || cat "$work/start.log" >&2
      fi
      progress "the stack is still running; remove it with:"
      progress "  docker compose -p gravenward -f deploy/compose/compose.yaml down -v"
    else
      progress "removing the stack and its volumes"
      if ! "${compose[@]}" down -v --remove-orphans > "$work/down.log" 2>&1; then
        cat "$work/down.log" >&2
        progress "docker compose down -v failed"
        [ "$code" -ne 0 ] || code=2
      fi
    fi
  fi
  rm -rf "$work"
  exit "$code"
}
trap cleanup EXIT
trap 'exit 2' HUP INT TERM

# compose_step <what> <argument>...: runs docker compose with the arguments, its output kept unless it fails.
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

# copy_audit <folder>: copies the gateway's audit folder, running or stopped, to a new folder. Only read, never written.
copy_audit() {
  rm -rf "$1"
  if ! "${compose[@]}" cp "gateway:$audit_folder/." "$1" > "$work/cp.log" 2>&1; then
    cat "$work/cp.log" >&2
    setup_error "cannot copy the gateway's audit folder"
  fi
}

count() {
  case $1 in
    0) passed=$((passed + 1)) ;;
    1 | 3) failed=$((failed + 1)) ;;
    *) setup_error "demo-check.py failed" ;;
  esac
}

# envelope <file> <operation> <content>: a SOAP 1.1 request with the operation's element in the Body.
envelope() {
  local head='<?xml version="1.0" encoding="utf-8"?>'
  head="$head<soap:Envelope xmlns:soap=\"http://schemas.xmlsoap.org/soap/envelope/\"><soap:Body>"
  printf '%s' "$head<$2 xmlns=\"$ns\">$3</$2></soap:Body></soap:Envelope>" > "$1"
}

# expect <status> <reason> <rule> <operation> <caller>: what demo-check.py step checks, each a JSON value, null for
# none. A 200 is a forwarded allow, which the entry records as allowed; a deny's entry has the answer's reason. Every
# step is on the route permits-soap.
expect() {
  local decision=deny audit_reason=$2
  if [ "$1" = 200 ]; then
    decision=allow
    audit_reason='"allowed"'
  fi
  printf '{"status":%s,"reason":%s,"decision":"%s","audit_reason":%s,"route":"permits-soap","rule":%s,' \
    "$1" "$2" "$decision" "$audit_reason" "$3"
  printf '"operation":%s,"caller":%s}' "$4" "$5"
}

# soap_step <number> <description> <SOAPAction operation> <envelope> <expect>: sends the request with the token's
# header file (so the token is on no command line), then looks for its decision entry in a copy of the audit folder,
# copied again for up to 20 s: a deny entry is written after the answer (section 7.7).
soap_step() {
  local number=$1 action=$3 body=$4 wanted=$5 deadline=$((SECONDS + 20)) status rc out
  echo
  echo "$number. $2"
  status=$(curl -q -s --noproxy '*' --max-time 30 -o "$work/answer-$number" -D "$work/headers-$number" \
    -w '%{http_code}' -H @"$auth" -H 'Content-Type: text/xml; charset=utf-8' -H "SOAPAction: \"$ns/$action\"" \
    --data-binary @"$body" "$gateway/PermitService.asmx") || status=000
  while :; do
    copy_audit "$work/live"
    rc=0
    out=$("${check[@]}" step "$wanted" "$status" "$work/headers-$number" "$work/answer-$number" "$work/live") || rc=$?
    if [ "$rc" -ne 3 ] || [ "$SECONDS" -ge "$deadline" ]; then
      break
    fi
    sleep 0.5
  done
  printf '%s\n' "$out"
  count "$rc"
}

# docker_step <what> <argument>...: runs docker with the arguments, its output kept unless it fails.
docker_step() {
  local what=$1
  shift
  if ! docker "$@" > "$work/docker.log" 2>&1; then
    tail -n 20 "$work/docker.log" >&2
    setup_error "$what failed"
  fi
}

# run_verify <folder> <expect>: gravenward verify --json, the CLI in the gateway's own image, on a copy of the folder in
# a throwaway volume, mounted read-only. The copy goes in with docker cp through a container that is never started, so
# no host folder is bind-mounted: that fails where the Docker host shares only $HOME (Colima, Lima, Rancher Desktop) or
# labels bind mounts (SELinux). The verify container has only that volume, a read-only root and no network.
run_verify() {
  local code=0 rc=0
  verify_runs=$((verify_runs + 1))
  volume=$scratch-$verify_runs
  helper=$scratch-copy
  # The CLI runs as the image's user, UID 1654, and docker cp makes the files root's: they must be readable by all.
  chmod -R a+rX "$1"
  docker_step "docker volume create" volume create "$volume"
  docker_step "docker create (to fill the verify volume)" create --name "$helper" --network none \
    -v "$volume:/demo/audit" "$gateway_image"
  docker_step "docker cp (the audit copy into the verify volume)" cp "$1/." "$helper:/demo/audit"
  docker_step "docker rm" rm "$helper"
  # Named, so that an interrupted run's container is removed too.
  helper=$scratch-verify
  docker run --rm --name "$helper" --read-only --network none --cap-drop ALL --security-opt no-new-privileges:true \
    -v "$volume:/demo/audit:ro" --entrypoint dotnet "$gateway_image" \
    /app/cli/gravenward.dll verify /demo/audit --json < /dev/null > "$work/verify.json" 2> "$work/verify.err" || code=$?
  helper=
  docker_step "docker volume rm" volume rm "$volume"
  volume=
  "${check[@]}" verify "$code" "$work/verify.json" "$2" || rc=$?
  if [ "$rc" -ne 0 ] && [ -s "$work/verify.err" ]; then
    echo "--- gravenward verify's standard error" >&2
    cat "$work/verify.err" >&2
  fi
  count "$rc"
}

# fill_audit: GET /api/records/health until the log has two files and a newest one well past the 100 entries the
# tamper test cuts, with room left in it, so that the last entries do not start a file of their own (as CI does).
fill_audit() {
  local urls batch log files lines bytes
  urls=("$gateway/api/records/health")
  while [ "${#urls[@]}" -lt 200 ]; do
    urls[${#urls[@]}]=$gateway/api/records/health
  done
  for batch in $(seq 1 60); do
    curl -q -s --noproxy '*' --max-time 10 "${urls[@]}" > /dev/null || true
    copy_audit "$work/live"
    files=0
    lines=0
    bytes=0
    for log in "$work/live"/audit-[0-9][0-9][0-9][0-9][0-9][0-9].jsonl; do
      [ -f "$log" ] || continue
      files=$((files + 1))
      lines=$(wc -l < "$log")
      bytes=$(wc -c < "$log")
    done
    lines=$((lines))
    bytes=$((bytes))
    progress "after $((batch * 200)) requests: $files files, the newest with $lines lines in $bytes bytes"
    if [ "$files" -ge 2 ] && [ "$lines" -ge 300 ] && [ "$bytes" -le 917504 ]; then
      return
    fi
  done
  setup_error "the audit log did not reach two files"
}

project_label=label=com.docker.compose.project=gravenward
containers=$(docker ps -a -q --filter "$project_label") || setup_error "docker ps failed"
existing=$(docker volume ls -q --filter "$project_label") || setup_error "docker volume ls failed"
containers=$(printf '%s\n' "$containers" | grep -c .) || true
existing=$(printf '%s\n' "$existing" | grep -c .) || true
if [ "$containers" -gt 0 ] || [ "$existing" -gt 0 ]; then
  found="$containers container(s) and $existing volume(s)"
  if ! $reset; then
    progress "the Compose project gravenward already has $found, such as a stack started as"
    progress "deploy/compose/README.md says or left by --keep. The demo starts from nothing, which would"
    progress "delete them and that stack's audit log, so it stops here and changes nothing. Remove that stack with"
    progress "  docker compose -p gravenward -f deploy/compose/compose.yaml down -v"
    progress "or run the demo with --reset to have it removed."
    exit 2
  fi
  progress "--reset: removing the stack of the Compose project gravenward ($found) with its volumes"
  stack=true
  compose_step "down -v" down -v --remove-orphans
fi
stack=true
if $build; then
  progress "building the images and starting the stack (the first build takes some minutes)"
  compose_step "up -d --build" up -d --build
else
  progress "starting the stack with the images already built"
  compose_step "up -d --no-build" up -d --no-build
fi
progress "waiting up to 180 s for $health/healthz/ready"
wait_ready
gateway_container=$("${compose[@]}" ps -a -q gateway) || setup_error "docker compose ps failed"
# The image the stack's gateway runs, by ID, whatever name Compose gave it.
gateway_image=$(docker inspect -f '{{.Image}}' "$gateway_container") || setup_error "cannot find the gateway's image"

echo "Gravenward demo (DEMO-1) on the Compose stack: the gateway at $gateway, Keycloak at $keycloak"
echo
# The form goes on standard input, so that the password, demo-only as it is, is on no command line either.
form='grant_type=password&client_id=permits-portal&scope=openid'
form="$form&username=demo-contractor&password=demo-only-contractor-password"
status=$(printf '%s' "$form" \
  | curl -q -s --noproxy '*' --max-time 30 -o "$work/token.json" -w '%{http_code}' --data @- \
    "$keycloak/realms/county/protocol/openid-connect/token") || status=000
rc=0
"${check[@]}" token "$status" "$work/token.json" "$auth" demo-contractor permits-portal ContractorPortal || rc=$?
rm -f "$work/token.json"
[ "$rc" -eq 0 ] || setup_error "no token for demo-contractor"

envelope "$work/submit.xml" SubmitPermit \
  '<ApplicantName>Demo Applicant</ApplicantName><Address>400 Example Street</Address><PermitType>Building</PermitType>'
envelope "$work/get.xml" GetPermit '<PermitId>P-1001</PermitId>'
envelope "$work/delete.xml" DeletePermit '<PermitId>P-1001</PermitId>'
contractor='{"issuer":"keycloak","client":"permits-portal","role":"ContractorPortal"}'

soap_step 1 "allowed: demo-contractor submits a permit (SubmitPermit, SOAPAction SubmitPermit)" \
  SubmitPermit "$work/submit.xml" "$(expect 200 null '"portal-submit"' '"SubmitPermit"' "$contractor")"
soap_step 2 "missing role: demo-contractor reads permit P-1001 (GetPermit), which needs VendorSupport" \
  GetPermit "$work/get.xml" "$(expect 403 '"no_matching_rule"' null '"GetPermit"' "$contractor")"
soap_step 3 "wrong operation: demo-contractor deletes permit P-1001 (DeletePermit)" \
  DeletePermit "$work/delete.xml" \
  "$(expect 403 '"explicit_deny"' '"no-delete-for-apps"' '"DeletePermit"' "$contractor")"
# The SOAPAction check (POL-6) comes before the token and the rules, so the entry has no operation and no caller.
soap_step 4 "SOAP mismatch: a DeletePermit body sent with SOAPAction GetPermitStatus" \
  GetPermitStatus "$work/delete.xml" "$(expect 403 '"soap_action_mismatch"' null null null)"
rm -f "$auth"

if $tamper; then
  progress "sending GET /api/records/health until the audit log has rotated, for the tamper test"
  fill_audit
fi

echo
echo "5. verify: the gateway stops, its audit folder is copied out, and gravenward verify checks the untouched copy"
compose_step "stop gateway" stop gateway
gateway_stopped=true
copy_audit "$work/audit"
rc=0
"${check[@]}" stopped "$work/audit" || rc=$?
count "$rc"
echo "   run:    gravenward verify /demo/audit --json in a container of the gateway image with a read-only root and no"
echo "           network; /demo/audit is a throwaway volume holding the copy, mounted read-only (:ro, VER-5)"
run_verify "$work/audit" '{"result":"ok"}'

echo
echo "6. edited line: in a second copy, step 1's decision entry says deny instead of allow; verify runs as in step 5"
submit_id=$("${check[@]}" request-id "$work/headers-1") || submit_id=
if [ -z "$submit_id" ]; then
  echo "   FAILED: step 1 gave no request ID to find its entry by"
  failed=$((failed + 1))
else
  cp -R "$work/audit" "$work/edited" || setup_error "cannot copy the audit copy"
  if edited=$("${edit[@]}" set-member "$work/edited" request "$submit_id" decision '"deny"' 2> "$work/edit.err"); then
    run_verify "$work/edited" "$edited"
  else
    echo "   FAILED: $(cat "$work/edit.err")"
    failed=$((failed + 1))
  fi
fi

if $tamper; then
  echo
  echo "7. tamper test: scripts/tamper-test.sh --audit-dir on the untouched copy"
  tamper_args=(--audit-dir "$work/audit")
  if ! $build; then
    tamper_args[${#tamper_args[@]}]=--no-build
  fi
  rc=0
  bash "$root/scripts/tamper-test.sh" "${tamper_args[@]}" | sed 's/^/   /' || rc=$?
  case $rc in
    0)
      echo "   ok"
      passed=$((passed + 1))
      ;;
    1)
      echo "   FAILED: a tamper case was missed or not checkable"
      failed=$((failed + 1))
      ;;
    *) setup_error "tamper-test.sh failed with exit code $rc" ;;
  esac
fi

echo
echo "DEMO-1: $passed of $((passed + failed)) checks as expected"
if [ "$failed" -gt 0 ]; then
  exit 1
fi

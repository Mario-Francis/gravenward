#!/usr/bin/env bash
# T19 (DEMO-1): the demo on the Docker Compose stack of deploy/compose, which checks each outcome as it goes.
# Linux and macOS: bash 3.2 or later, Docker with Compose v2, curl 7.55 or later and python3. The usage text below is
# the documentation. For macOS's bash 3.2: no associative arrays, mapfile or readarray, ${var,,} or ${var^^},
# declare -n, &>>, |&, negative array indexes, and no "${array[@]}" of an array that can be empty (set -u).
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: scripts/demo.sh [--keep] [--no-build] [--tamper]

Runs DEMO-1 on the Docker Compose stack of deploy/compose, as the realm's user demo-contractor (role
ContractorPortal), and checks each outcome:

  1. allowed          SubmitPermit: 200, forwarded to LegacyPermits, rule portal-submit
  2. missing role     GetPermit, which needs VendorSupport: 403 no_matching_rule
  3. wrong operation  DeletePermit: 403 explicit_deny, rule no-delete-for-apps
  4. SOAP mismatch    a DeletePermit body sent with SOAPAction GetPermitStatus: 403 soap_action_mismatch (POL-6)
  5. verify           the gateway is stopped (its last entry is gateway_stop), its audit folder is copied out with
                      docker compose cp, and gravenward verify, the CLI in the gateway image, checks the untouched
                      copy, mounted read-only (VER-5): exit 0
  6. edited line      in a second copy, step 1's decision entry is changed from allow to deny, keeping the line in
                      canonical form: verify exits 1 with a changed entry at that line

For each request it prints what is asked, the gateway's answer (status and reason) and the request's decision entry
in the audit log (rule, reason, caller), read from a copy of the gateway's audit folder. The audit volume itself is
only ever read. The token is never printed, in any part; the password is the realm's demo-only one
(deploy/compose/README.md).

Every run starts from nothing: it removes the Compose project gravenward, the one compose.yaml names, with its volumes
(docker compose down -v), which also removes the audit log of a stack started by hand; then it runs docker compose
up -d --build and waits up to 180 s for the gateway to be ready. At the end it removes the stack and its volumes again.

  --keep      Leave the stack running at the end, with the gateway started again (its chain continues). Remove it
              with: docker compose -f deploy/compose/compose.yaml down -v
  --no-build  Use the images already built (docker compose up --no-build), as by an earlier run or by
              docker compose -f deploy/compose/compose.yaml up --build. With --tamper, also use the Release outputs
              already built (tamper-test.sh --no-build).
  --tamper    Also run scripts/tamper-test.sh --audit-dir on the untouched copy (needs the .NET SDK). Its cases need
              at least two log files, so before the gateway stops the demo sends GET /api/records/health until the
              audit log has rotated (at 1 MiB in compose.yaml), which takes some thousands of requests.
  --help      Print this help.

Prints one line per step, then the answer, the audit entry and ok or FAILED; progress goes to stderr.
Exit codes: 0 every outcome as expected; 1 an outcome differed; 2 usage or setup error (no Docker, a failed build,
the gateway not ready within 180 s, no token).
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
command -v python3 > /dev/null || setup_error "python3 is not on the PATH"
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
# Without links, for the bind mounts: on macOS, TMPDIR is under /var, a link to /private/var.
work=$(cd "$work" && pwd -P)
auth=$work/authorization
stack=false
gateway_stopped=false
passed=0
failed=0

cleanup() {
  local code=$?
  set +e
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
    answer=$(curl -s --noproxy '*' --max-time 2 -w ' %{http_code}' "$health/healthz/ready") || answer="no answer"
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
# none. A 200 is a forwarded allow, which the entry records as allowed; a deny's entry has the answer's reason.
expect() {
  local decision=deny audit_reason=$2
  if [ "$1" = 200 ]; then
    decision=allow
    audit_reason='"allowed"'
  fi
  printf '{"status":%s,"reason":%s,"decision":"%s","audit_reason":%s,"rule":%s,"operation":%s,"caller":%s}' \
    "$1" "$2" "$decision" "$audit_reason" "$3" "$4" "$5"
}

# soap_step <number> <description> <SOAPAction operation> <envelope> <expect>: sends the request with the token's
# header file (so the token is on no command line), then looks for its decision entry in a copy of the audit folder,
# copied again for up to 20 s: a deny entry is written after the answer (section 7.7).
soap_step() {
  local number=$1 action=$3 body=$4 wanted=$5 deadline=$((SECONDS + 20)) status rc out
  echo
  echo "$number. $2"
  status=$(curl -s --noproxy '*' --max-time 30 -o "$work/answer-$number" -D "$work/headers-$number" \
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

# run_verify <folder> <expect>: gravenward verify --json from the gateway image on the folder, mounted read-only.
run_verify() {
  local code=0 rc=0
  # The CLI runs as the image's user, UID 1654, so the copy must be readable by others; $work itself is not.
  chmod -R a+rX "$1"
  "${compose[@]}" run --rm --no-deps -T --entrypoint dotnet -v "$1:/demo/audit:ro" gateway \
    /app/cli/gravenward.dll verify /demo/audit --json < /dev/null > "$work/verify.json" 2> "$work/verify.err" || code=$?
  if [ "$code" -ge 2 ]; then
    cat "$work/verify.err" >&2
  fi
  "${check[@]}" verify "$code" "$work/verify.json" "$2" || rc=$?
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
    curl -s --noproxy '*' --max-time 10 "${urls[@]}" > /dev/null || true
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

progress "removing any earlier stack of the Compose project gravenward, with its volumes"
stack=true
compose_step "down -v" down -v --remove-orphans
if $build; then
  progress "building the images and starting the stack (the first build takes some minutes)"
  compose_step "up -d --build" up -d --build
else
  progress "starting the stack with the images already built"
  compose_step "up -d --no-build" up -d --no-build
fi
progress "waiting up to 180 s for $health/healthz/ready"
wait_ready

echo "Gravenward demo (DEMO-1) on the Compose stack: the gateway at $gateway, Keycloak at $keycloak"
echo
# The form goes on standard input, so that the password, demo-only as it is, is on no command line either.
form='grant_type=password&client_id=permits-portal&scope=openid'
form="$form&username=demo-contractor&password=demo-only-contractor-password"
status=$(printf '%s' "$form" \
  | curl -s --noproxy '*' --max-time 30 -o "$work/token.json" -w '%{http_code}' --data @- \
    "$keycloak/realms/county/protocol/openid-connect/token") || status=000
rc=0
"${check[@]}" token "$status" "$work/token.json" "$auth" || rc=$?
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
run_verify "$work/audit" '{"result":"ok"}'

echo
echo "6. edited line: in a second copy, step 1's decision entry says deny instead of allow"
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

#!/usr/bin/env bash
# T21 (DEP-2): runs deploy/azure/update.sh against a fake az and checks the order of its calls and its exit codes.
# Linux and macOS: bash 3.2 or later. No Azure: the fake az is this script itself (--fake-az), so ShellCheck and the
# bash 3.2 checks see it. The usage text below is the documentation.
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: scripts/update-test.sh

Runs deploy/azure/update.sh with a fake az first on the PATH (and a sleep that returns at once), in a temporary
folder, and checks for each case its exit code, what it prints and the order of what it did to the app (DEP-2): the
active revision deactivated, then the stop polls until the old revision is inactive, Stopped and has no replica,
only then az deployment group create, then the activation (when the deployment made no new revision) and the ready
polls. The fake answers like Container Apps does, slowly: a deactivated revision reports a replica, then none but
still Deprovisioning (with no replica listed), then Stopped, and its first replica list after that fails, so that a
stop check that takes any of those for a stop deploys too early and fails its case.

  no new revision      a change to secrets only: deactivate, stop, deploy, activate the same revision, ready (exit 0)
  new revision         the deployment makes a revision, which the platform activates: no activate call (exit 0)
  rerun                nothing active at the start: no deactivate, the latest revision waited for, deployed,
                       activated and ready (exit 0)
  deploy fails         exit 1 (the fake's az exits 3), the hint activates the previous revision and says to check the
                       deployment's provisioningState first
  deploy fails late    the deployment made a new revision and then failed: exit 1, the hint deactivates the new
                       revision and reruns update.sh, and names no activate command
  rerun, deploy fails  nothing active at the start and the deployment fails: exit 1, the activate hint all the same
  interrupted          SIGTERM during the deployment: exit 1 and the provisioningState hint
  other app name       the deployment's gatewayAppName output is another app: exit 1, nothing activated
  what-if: other app   what-if would create another container app: exit 2 before anything is deactivated
  what-if: no app      what-if does not list the app: exit 2 before anything is deactivated
  does not validate    exit 2 before anything is deactivated
  usage errors         exit 2 with the expected message, and az is never called

  --help    Print this help.

Exit codes: 0 every case passed; 1 a case failed (each failure is printed, with what update.sh wrote to stderr);
2 usage error.
EOF
}

# ---------------------------------------------------------------------------------------------------------------------
# The fake az. State in $UPDATE_TEST_STATE: latest (the latest revision), active (the active revisions, one a line),
# scenario (one knob a line), calls (every call), trace (what happened to the app, for the order checks).

has() {
  grep -qxF -- "$1" "$UPDATE_TEST_STATE/scenario"
}

trace() {
  printf '%s\n' "$1" >> "$UPDATE_TEST_STATE/trace"
}

is_active() {
  grep -qxF -- "$1" "$UPDATE_TEST_STATE/active"
}

# Adds one to the counter file $1 and prints the new value.
count() {
  local file=$UPDATE_TEST_STATE/$1 value=0
  [ ! -f "$file" ] || value=$(cat "$file")
  value=$((value + 1))
  echo "$value" > "$file"
  echo "$value"
}

fake_az() {
  local state=$UPDATE_TEST_STATE query='' revision='' help=false previous='' arg base n
  printf '%s\n' "$*" >> "$state/calls"
  # A wait that never ends (the fake sleep returns at once) would spin until --timeout: stop update.sh instead.
  if [ "$(count calls-made)" -gt 200 ]; then
    stop_update "more than 200 az calls"
  fi
  for arg in "$@"; do
    case $previous in
      --query) query=$arg ;;
      --revision) revision=$arg ;;
    esac
    [ "$arg" != --help ] || help=true
    previous=$arg
  done
  base=/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg/providers
  case "${1:-} ${2:-} ${3:-}" in
    "account show "*)
      printf 'Test subscription\t00000000-0000-0000-0000-000000000000\n'
      ;;
    "containerapp revision deactivate")
      if $help; then
        return 0
      fi
      grep -vxF -- "$revision" "$state/active" > "$state/active.new" || true
      mv "$state/active.new" "$state/active"
      trace "deactivate $revision"
      ;;
    "containerapp revision activate")
      echo "$revision" > "$state/active"
      trace "activate $revision"
      ;;
    "deployment group list")
      echo ca-gravenward
      ;;
    "containerapp show "*)
      case $query in
        *activeRevisionsMode*) printf 'Single\t%s\n' "$(cat "$state/latest")" ;;
        properties.latestRevisionName) cat "$state/latest" ;;
        *) unhandled "$@" ;;
      esac
      ;;
    "deployment group validate")
      if has validate-fails; then
        echo "ERROR: InvalidTemplate: the fake template does not validate" >&2
        return 1
      fi
      ;;
    "deployment group what-if")
      printf 'Deploy\t%s/Microsoft.Network/virtualNetworks/vnet-gravenward\n' "$base"
      # Another app in the group that the template does not have: what-if says Ignore, and update.sh goes on.
      printf 'Ignore\t%s/Microsoft.App/containerApps/someone-elses-app\n' "$base"
      if has what-if-other-app; then
        printf 'Create\t%s/Microsoft.App/managedEnvironments/cae-other\n' "$base"
        printf 'Create\t%s/Microsoft.App/containerApps/ca-other\n' "$base"
        printf 'Ignore\t%s/Microsoft.App/containerApps/ca-gravenward\n' "$base"
      elif ! has what-if-no-app; then
        printf 'Deploy\t%s/Microsoft.App/managedEnvironments/cae-gravenward\n' "$base"
        printf 'Deploy\t%s/Microsoft.App/managedEnvironments/cae-gravenward/storages/audit\n' "$base"
        # Lowercase, as some resource providers return it.
        printf 'Deploy\t%s/microsoft.app/containerapps/ca-gravenward\n' "$base"
      fi
      ;;
    "containerapp revision list")
      case $query in
        "[?properties.active].name") cat "$state/active" ;;
        *) echo "Revision  Replicas" ;;
      esac
      ;;
    "containerapp revision show")
      case $query in
        "[properties.active, properties.replicas, properties.runningState]")
          # A stop that takes its time: a replica first, then Deprovisioning, then Stopped.
          if is_active "$revision"; then
            printf 'True\t1\tRunning\n'
            return 0
          fi
          n=$(count "stop-polls-$revision")
          if [ "$n" -eq 1 ]; then
            printf 'False\t1\tRunning\n'
          elif [ "$n" -eq 2 ]; then
            printf 'False\t0\tDeprovisioning\n'
          else
            printf 'False\t0\tStopped\n'
            touch "$state/shown-stopped-$revision"
          fi
          ;;
        "[properties.active, properties.runningState, properties.healthState, properties.replicas]")
          if ! is_active "$revision"; then
            printf 'False\tStopped\tNone\t0\n'
            return 0
          fi
          n=$(count "ready-polls-$revision")
          if [ "$n" -eq 1 ]; then
            printf 'True\tActivating\tUnhealthy\t0\n'
          else
            printf 'True\tRunningAtMaxScale\tHealthy\t1\n'
            touch "$state/shown-running-$revision"
          fi
          ;;
        properties.active)
          if is_active "$revision"; then echo True; else echo False; fi
          ;;
        *) unhandled "$@" ;;
      esac
      ;;
    "containerapp replica list")
      case $query in
        "length(@)")
          if is_active "$revision"; then
            echo 1
          elif [ ! -f "$state/shown-stopped-$revision" ]; then
            # No replica listed while the revision is still Deprovisioning: only runningState says it has not stopped.
            echo 0
          elif [ "$(count "replica-lists-$revision")" -eq 1 ]; then
            # The first list once the revision shows Stopped fails, as a busy API may.
            echo "ERROR: (InternalServerError) try again" >&2
            return 1
          else
            echo 0
            trace "stopped $revision"
          fi
          ;;
        "[].properties.containers[].ready")
          if [ -f "$state/shown-running-$revision" ]; then
            echo True
            trace "ready $revision"
          else
            echo False
          fi
          ;;
        *) unhandled "$@" ;;
      esac
      ;;
    "deployment group create")
      trace deploy
      if has interrupt; then
        kill -TERM "$(cat "$state/pid")"
        return 130
      fi
      if has new-revision; then
        echo ca-gravenward--0000002 > "$state/latest"
        echo ca-gravenward--0000002 > "$state/active"
        trace "new revision ca-gravenward--0000002"
      fi
      if has deploy-fails; then
        echo "ERROR: (DeploymentFailed) the fake deployment failed" >&2
        return 3
      fi
      if has other-name; then echo ca-other; else echo ca-gravenward; fi
      ;;
    *) unhandled "$@" ;;
  esac
}

unhandled() {
  stop_update "not handled: $*"
}

# Records why, stops update.sh (so that a wait for an answer the fake never gives ends now) and exits 97.
stop_update() {
  echo "fake az: $1" >&2
  trace "unhandled: $1"
  kill -TERM "$(cat "$UPDATE_TEST_STATE/pid")" 2> /dev/null || true
  exit 97
}

if [ "${1:-}" = --fake-az ]; then
  shift
  fake_az "$@"
  exit
fi

# ---------------------------------------------------------------------------------------------------------------------
# The cases.

case ${1:-} in
  '') ;;
  --help)
    usage
    exit 0
    ;;
  *)
    echo "update-test: unknown argument '$1' (see 'scripts/update-test.sh --help')" >&2
    exit 2
    ;;
esac

root=$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." > /dev/null && pwd -P)
cd "$root"
work=$(mktemp -d "${TMPDIR:-/tmp}/update-test.XXXXXX")
# shellcheck disable=SC2329 # invoked by the EXIT trap below
cleanup() {
  rm -rf "$work"
}
trap cleanup EXIT

mkdir "$work/bin"
cat > "$work/bin/az" <<'EOF'
#!/bin/sh
exec "$UPDATE_TEST_BASH" "$UPDATE_TEST_SCRIPT" --fake-az "$@"
EOF
cat > "$work/bin/sleep" <<'EOF'
#!/bin/sh
exit 0
EOF
chmod +x "$work/bin/az" "$work/bin/sleep"
UPDATE_TEST_BASH=$BASH
UPDATE_TEST_SCRIPT=$root/scripts/update-test.sh
export UPDATE_TEST_BASH UPDATE_TEST_SCRIPT

params=deploy/azure/examples/public-upstream.bicepparam
r1=ca-gravenward--0000001
r2=ca-gravenward--0000002
failures=0
case_name=
case_dir=
case_failed=false
code=0

# run_case <name> [<knob>...] -- [<update.sh argument>...]: runs update.sh with standard input from /dev/null.
run_case() {
  case_name=$1
  shift
  case_dir=$work/case-$(printf '%s' "$case_name" | tr -c 'a-z0-9\n' '-')
  case_failed=false
  mkdir "$case_dir"
  : > "$case_dir/scenario"
  : > "$case_dir/trace"
  while [ "$1" != -- ]; do
    echo "$1" >> "$case_dir/scenario"
    shift
  done
  shift
  echo "$r1" > "$case_dir/latest"
  if grep -qx nothing-active "$case_dir/scenario"; then
    : > "$case_dir/active"
  else
    echo "$r1" > "$case_dir/active"
  fi
  set +e
  # exec keeps the PID that the fake az's interrupt knob sends SIGTERM to.
  # shellcheck disable=SC2016 # $$ and $@ are the inner bash's
  UPDATE_TEST_STATE=$case_dir PATH="$work/bin:$PATH" "$BASH" -c 'echo "$$" > "$UPDATE_TEST_STATE/pid" && exec "$@"' \
    update-test "$BASH" deploy/azure/update.sh "$@" < /dev/null > "$case_dir/out" 2> "$case_dir/err"
  code=$?
  set -e
  if grep -q '^unhandled' "$case_dir/trace"; then
    fail "the fake az got a call it does not know: $(grep '^unhandled' "$case_dir/trace" | head -n 1)"
  fi
}

fail() {
  echo "FAIL $case_name: $1"
  case_failed=true
}

finish_case() {
  if $case_failed; then
    failures=$((failures + 1))
    echo "  update.sh's stderr:"
    sed 's/^/    /' "$case_dir/err"
    echo "  trace:"
    sed 's/^/    /' "$case_dir/trace"
  else
    echo "ok   $case_name"
  fi
}

expect_code() {
  [ "$code" -eq "$1" ] || fail "exit code $code, expected $1"
}

expect_err() {
  grep -qF -- "$1" "$case_dir/err" || fail "stderr does not have: $1"
}

expect_no_err() {
  ! grep -qF -- "$1" "$case_dir/err" || fail "stderr has: $1"
}

expect_out() {
  grep -qF -- "$1" "$case_dir/out" || fail "stdout does not have: $1"
}

# The trace has these lines in this order (others may come between).
expect_trace() {
  local line wanted="$*"
  while IFS= read -r line; do
    if [ $# -gt 0 ] && [ "$line" = "$1" ]; then
      shift
    fi
  done < "$case_dir/trace"
  [ $# -eq 0 ] || fail "the trace does not have, in this order: $wanted (missing from: $1)"
}

# No line of the trace starts with $1.
expect_no_trace() {
  ! grep -q "^$1" "$case_dir/trace" || fail "the trace has: $(grep "^$1" "$case_dir/trace" | head -n 1)"
}

expect_trace_count() {
  local found
  found=$(grep -cxF -- "$1" "$case_dir/trace" || true)
  [ "$found" -eq "$2" ] || fail "the trace has '$1' $found times, expected $2"
}

expect_no_az() {
  [ ! -s "$case_dir/calls" ] || fail "az was called: $(head -n 1 "$case_dir/calls")"
}

activate_hint="az containerapp revision activate --resource-group rg --name ca-gravenward --revision $r1"
deployment_hint="az deployment group show --resource-group rg --name gravenward-update-"

run_case "no new revision" -- --resource-group rg --parameters "$params" --yes
expect_code 0
expect_trace "deactivate $r1" "stopped $r1" deploy "activate $r1" "ready $r1"
expect_trace_count "activate $r1" 1
expect_err "no new revision"
expect_out "Updated: ca-gravenward runs revision $r1, ready"
finish_case

run_case "new revision" new-revision -- --resource-group rg --parameters "$params" --yes
expect_code 0
expect_trace "deactivate $r1" "stopped $r1" deploy "new revision $r2" "ready $r2"
expect_no_trace activate
expect_out "Updated: ca-gravenward runs revision $r2, ready"
finish_case

run_case "rerun" nothing-active -- --resource-group rg --parameters "$params" --app ca-gravenward --yes
expect_code 0
expect_no_trace deactivate
expect_trace "stopped $r1" deploy "activate $r1" "ready $r1"
expect_out "No revision is active"
finish_case

run_case "deploy fails" deploy-fails -- --resource-group rg --parameters "$params" --yes
expect_code 1
expect_trace "deactivate $r1" "stopped $r1" deploy
expect_no_trace activate
expect_err "FAILED after the outage began"
expect_err "There is no new revision"
expect_err "$activate_hint"
expect_err "$deployment_hint"
expect_err "--query properties.provisioningState"
finish_case

run_case "deploy fails late" new-revision deploy-fails -- --resource-group rg --parameters "$params" --yes
expect_code 1
expect_trace "deactivate $r1" "stopped $r1" deploy "new revision $r2"
expect_no_trace activate
expect_err "az containerapp revision deactivate --resource-group rg --name ca-gravenward --revision $r2"
expect_err "run update.sh again with the parameter file that was deployed before"
expect_no_err "az containerapp revision activate"
expect_err "$deployment_hint"
finish_case

run_case "rerun, deploy fails" nothing-active deploy-fails -- --resource-group rg --parameters "$params" --yes
expect_code 1
expect_no_trace deactivate
expect_trace "stopped $r1" deploy
expect_err "$activate_hint"
finish_case

run_case "interrupted" interrupt -- --resource-group rg --parameters "$params" --yes
expect_code 1
expect_trace "deactivate $r1" "stopped $r1" deploy
expect_no_trace activate
expect_err "may still be running"
expect_err "$deployment_hint"
expect_err "$activate_hint"
finish_case

run_case "other app name" other-name -- --resource-group rg --parameters "$params" --yes
expect_code 1
expect_trace deploy
expect_no_trace activate
expect_err "gatewayAppName is 'ca-other'"
expect_no_err "may still be running"
finish_case

run_case "what-if: other app" what-if-other-app -- --resource-group rg --parameters "$params" --yes
expect_code 2
expect_no_trace deactivate
expect_no_trace deploy
expect_err "ca-other (create)"
finish_case

run_case "what-if: no app" what-if-no-app -- --resource-group rg --parameters "$params" --yes
expect_code 2
expect_no_trace deactivate
expect_err "what-if does not list ca-gravenward"
finish_case

run_case "does not validate" validate-fails -- --resource-group rg --parameters "$params" --yes
expect_code 2
expect_no_trace deactivate
expect_err "the deployment does not validate; nothing changed"
finish_case

# usage_case <expected message> <update.sh argument>...
usage_case() {
  local message=$1
  shift
  run_case "usage: $*" -- "$@"
  expect_code 2
  expect_no_az
  expect_err "$message"
  finish_case
}

usage_case "unknown argument '--no-such-option'" --no-such-option
usage_case "--resource-group is required" --parameters "$params"
usage_case "no such parameter file: no-such-file.bicepparam" --resource-group rg --parameters no-such-file.bicepparam
usage_case "--timeout must be at least 90 seconds" --resource-group rg --parameters "$params" --timeout 30 --yes
# Not a terminal and no --yes: refused before any az call.
usage_case "standard input is not a terminal" --resource-group rg --parameters "$params"

if [ "$failures" -ne 0 ]; then
  echo "update-test: $failures case(s) failed"
  exit 1
fi
echo "update-test: every case passed"

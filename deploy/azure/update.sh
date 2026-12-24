#!/usr/bin/env bash
# T21 (DEP-2): updates a deployed gateway with a short outage, so that two writers never share one audit chain.
# Linux and macOS: bash 3.2 or later and the Azure CLI, signed in. The usage text below is the documentation. For
# macOS's bash 3.2: no associative arrays, mapfile or readarray, ${var,,} or ${var^^}, declare -n/-g/-l/-u, &>>, |&,
# negative array indexes, [[ -v, ${x@Q}, exec {fd}>, and no "${array[@]}" of an array that can be empty (set -u). CI
# checks this (scripts/check-bash32.py, and a macOS job).
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: deploy/azure/update.sh --resource-group <group> --parameters <file>.bicepparam
                              [--template <file>.bicep] [--app <name>] [--timeout <seconds>] [--yes]

Updates the gateway that deploy/azure/main.bicep deployed in the resource group, with a short outage. A new revision
cannot take the audit lock (gravenward.lock, AUD-13) while the old revision holds it, so the old one is stopped first
and the new one started after it (DEP-2). Never update the gateway through the portal or with az containerapp update
alone: use this script for every change, the policy, the CA file and storageKeyIndex included.

  1. Checks that az is signed in (and shows the subscription), that the app exists and is in Single revision mode,
     and validates the deployment (az deployment group validate), so that a bad parameter file stops the update
     before the outage.
  2. Shows the active revision and, unless --yes, asks for confirmation.
  3. Deactivates every active revision (az containerapp revision deactivate) and waits until the old revision is
     inactive with no replica left, so that the old gateway has stopped (it has up to 60 s, its termination grace
     period) and released the audit lock. The gateway is unavailable from here on.
  4. Deploys (az deployment group create).
  5. Starts the new revision. A change under the app's template (the image, cpu, memory, mounts) makes a new
     revision, which the platform activates. A change only to secrets (policyYaml, upstreamCaPem) or to the
     environment (storageKeyIndex) makes none; the script then activates the latest revision again, whose new
     replica mounts the current policy, CA file and share key (a replica that kept running would not see them).
  6. Waits until the revision is running and healthy and its one replica is ready (the readiness probe on
     /healthz/ready, which turns true once the gateway holds the audit lock and the owner record; about 40 s later
     than usual when the old replica did not stop cleanly).

  --resource-group <group>   The resource group the gateway was deployed to.
  --parameters <file>        The parameter file to deploy (.bicepparam). Its using statement names the template.
  --template <file>          A Bicep file to pass as --template-file to az deployment. Not set (the default): the
                             template the parameter file's using statement names, deploy/azure/main.bicep for the
                             examples. Some Azure CLI versions refuse --template-file beside a .bicepparam file;
                             the validation in step 1 then stops the update before the outage.
  --app <name>               The gateway app. Not set: the output gatewayAppName of the newest successful
                             deployment in the resource group that has one.
  --timeout <seconds>        How long each wait (step 3 and step 6) may take, at least 90 (the 60 s grace period and
                             a margin). Default 300.
  --yes                      Do not ask for confirmation (needed when standard input is not a terminal).
  --help                     Print this help.

The first deployment of a resource group is not an update: run az deployment group create (deploy/azure/README.md).
Nothing secret is printed: the script shows revision and app names, states and the subscription only.

Exit codes: 0 updated and ready; 1 failed or not confirmed (after the outage began, the message says how to start
the previous revision again and what to look at); 2 usage or setup error (bad option, missing file, az missing or not
signed in, app not found or not in Single revision mode), with nothing changed.
EOF
}

usage_error() {
  echo "update: $1 (see 'deploy/azure/update.sh --help')" >&2
  exit 2
}

setup_error() {
  echo "update: $1" >&2
  exit 2
}

progress() {
  echo "update: $1" >&2
}

# Lowercase, without the tabs and carriage returns that --output tsv may leave (az prints booleans as True or true).
normalize() {
  tr -d '\r' | tr '\t' '\n' | tr '[:upper:]' '[:lower:]'
}

group=
parameters=
template=
app=
timeout=300
yes=false
while [ $# -gt 0 ]; do
  case $1 in
    --help)
      usage
      exit 0
      ;;
    --resource-group | --parameters | --template | --app | --timeout)
      [ $# -ge 2 ] || usage_error "$1 needs a value"
      case $1 in
        --resource-group) group=$2 ;;
        --parameters) parameters=$2 ;;
        --template) template=$2 ;;
        --app) app=$2 ;;
        --timeout) timeout=$2 ;;
      esac
      shift
      ;;
    --yes)
      yes=true
      ;;
    *)
      usage_error "unknown argument '$1'"
      ;;
  esac
  shift
done

[ -n "$group" ] || usage_error "--resource-group is required"
[ -n "$parameters" ] || usage_error "--parameters is required"
[ -f "$parameters" ] || usage_error "no such parameter file: $parameters"
case $parameters in
  *.bicepparam) ;;
  *) usage_error "--parameters must be a .bicepparam file: $parameters" ;;
esac
if [ -n "$template" ]; then
  [ -f "$template" ] || usage_error "no such template file: $template"
  case $template in
    *.bicep) ;;
    *) usage_error "--template must be a .bicep file: $template" ;;
  esac
fi
case $timeout in
  '' | *[!0-9]*) usage_error "--timeout must be a whole number of seconds: $timeout" ;;
esac
[ "$timeout" -ge 90 ] || usage_error "--timeout must be at least 90 seconds (the 60 s grace period and a margin)"
if ! $yes && [ ! -t 0 ]; then
  usage_error "standard input is not a terminal; pass --yes to update without confirmation"
fi

command -v az > /dev/null || setup_error "az (the Azure CLI) is not on the PATH"
account=$(az account show --query "[name, id]" --output tsv 2> /dev/null | tr -d '\r' | tr '\t\n' '  ') ||
  setup_error "az is not signed in (run az login)"
[ -n "${account// /}" ] || setup_error "az is not signed in (run az login)"
progress "subscription: ${account% }"
az containerapp revision deactivate --help > /dev/null 2>&1 ||
  setup_error "az containerapp does not run; update the Azure CLI (or: az extension add --name containerapp)"

if [ -z "$app" ]; then
  # Deployments made by update.sh have names of their own, so the newest successful one with the output counts.
  app=$(az deployment group list --resource-group "$group" --query \
    "sort_by([?properties.provisioningState=='Succeeded' && properties.outputs.gatewayAppName], &properties.timestamp)[-1].properties.outputs.gatewayAppName.value" \
    --output tsv 2> /dev/null | tr -d '\r') || setup_error "cannot list the deployments of resource group $group"
  [ -n "$app" ] || setup_error "no deployment in $group has the output gatewayAppName; pass --app"
fi

# The revision mode and the latest revision, as the app is now.
app_state=$(az containerapp show --resource-group "$group" --name "$app" \
  --query "[properties.configuration.activeRevisionsMode, properties.latestRevisionName]" --output tsv 2> /dev/null |
  tr -d '\r' | tr '\t' '\n') || setup_error "no container app $app in resource group $group"
mode=$(printf '%s\n' "$app_state" | sed -n 1p)
previous_latest=$(printf '%s\n' "$app_state" | sed -n 2p)
[ -n "$previous_latest" ] || setup_error "cannot read the latest revision of $app"
case $(printf '%s' "$mode" | tr '[:upper:]' '[:lower:]') in
  single) ;;
  *) setup_error "$app is in revision mode '$mode', not Single (DEP-2); the template sets Single" ;;
esac

deploy_args=(--resource-group "$group" --parameters "$parameters")
if [ -n "$template" ]; then
  deploy_args+=(--template-file "$template")
fi

progress "validating the deployment (nothing changes yet)"
az deployment group validate "${deploy_args[@]}" --only-show-errors --output none ||
  setup_error "the deployment does not validate; nothing changed"

active=$(az containerapp revision list --resource-group "$group" --name "$app" \
  --query "[?properties.active].name" --output tsv | tr -d '\r') ||
  setup_error "cannot list the revisions of $app"

echo "App: $app (resource group $group)"
if [ -n "$active" ]; then
  echo "Active revision(s):"
  az containerapp revision list --resource-group "$group" --name "$app" --query \
    "[?properties.active].{revision:name, created:properties.createdTime, running:properties.runningState, health:properties.healthState, replicas:properties.replicas}" \
    --output table
else
  echo "No revision is active: the gateway is not running now."
fi
echo "Parameter file: $parameters"

if ! $yes; then
  echo
  echo "The gateway will be unavailable from the moment its revision is deactivated until the new one is ready:"
  echo "the old replica's stop (up to 60 s), the deployment and the new replica's start."
  read -r -p "Update now, with this outage? Type yes to go on: " answer
  if [ "$answer" != yes ]; then
    echo "update: not confirmed; nothing changed" >&2
    exit 1
  fi
fi

# From here on the gateway may be down: on any failure the EXIT trap says how to start it again.
stopped=false
done_ok=false
target=
deployment_name="gravenward-update-$(date -u +%Y%m%d-%H%M%S)"

# shellcheck disable=SC2329 # invoked by the EXIT trap below
on_exit() {
  local code=$?
  if [ "$code" -ne 0 ] && $stopped && ! $done_ok; then
    {
      echo
      echo "update: FAILED after the outage began; the gateway may be down."
      if [ -n "$active" ]; then
        echo "To start the previous revision again (its image and settings; secrets are as the deployment left them):"
        while IFS= read -r revision; do
          [ -n "$revision" ] || continue
          echo "  az containerapp revision activate --resource-group $group --name $app --revision $revision"
        done <<< "$active"
        echo "If the platform refuses that (Single mode keeps the latest revision), run update.sh again with the"
        echo "parameter file that was deployed before."
      fi
      echo "What to look at:"
      echo "  az containerapp revision list --resource-group $group --name $app --all --output table"
      if [ -n "$target" ]; then
        echo "  az containerapp revision show --resource-group $group --name $app --revision $target"
        echo "  az containerapp logs show --resource-group $group --name $app --revision $target --type console --tail 100"
      fi
      echo "  az containerapp logs show --resource-group $group --name $app --type system --tail 100"
      echo "  az deployment operation group list --resource-group $group --name $deployment_name --output table"
      echo "A gateway that stays not ready may be waiting for the audit lock or another gateway's owner record: see"
      echo "'Audit lock on Azure Files' and 'Handles left open after a crash' in deploy/azure/README.md."
    } >&2
  fi
}
trap on_exit EXIT
trap 'exit 1' HUP INT TERM

# Step 3: stop every active revision, then wait until the old gateway has no replica left. The az calls inside the
# loops read /dev/null, not the loop's list.
stopped=true
if [ -n "$active" ]; then
  while IFS= read -r revision; do
    [ -n "$revision" ] || continue
    progress "deactivating $revision"
    az containerapp revision deactivate --resource-group "$group" --name "$app" --revision "$revision" \
      --only-show-errors --output none < /dev/null
  done <<< "$active"
fi

# The revisions to wait for: those that were active, and the latest one (in case an earlier run stopped it).
old_revisions=$(printf '%s\n%s\n' "$active" "$previous_latest" | sed '/^$/d' | sort -u)

# Succeeds when the revision is inactive and has no replica: none counted on the revision and none listed.
revision_stopped() {
  local state replicas
  state=$(az containerapp revision show --resource-group "$group" --name "$app" --revision "$1" \
    --query "[properties.active, properties.replicas]" --output tsv 2> /dev/null | normalize) || return 1
  [ "$(printf '%s\n' "$state" | sed -n 1p)" = false ] || return 1
  case $(printf '%s\n' "$state" | sed -n 2p) in
    '' | 0 | none) ;;
    *) return 1 ;;
  esac
  # An inactive revision may have no replica list at all; a list that comes back must be empty.
  if replicas=$(az containerapp replica list --resource-group "$group" --name "$app" --revision "$1" \
    --query "length(@)" --output tsv 2> /dev/null | normalize); then
    [ "$replicas" = 0 ] || [ -z "$replicas" ] || return 1
  fi
  return 0
}

while IFS= read -r revision; do
  progress "waiting for $revision to stop (up to $timeout s)"
  start=$SECONDS
  until revision_stopped "$revision" < /dev/null; do
    if [ $((SECONDS - start)) -ge "$timeout" ]; then
      echo "update: $revision still has a replica after $timeout s; not deploying" >&2
      exit 1
    fi
    sleep 5
  done
done <<< "$old_revisions"
progress "the old gateway has stopped"

# Step 4: deploy.
progress "deploying ($deployment_name)"
deployed_app=$(az deployment group create "${deploy_args[@]}" --name "$deployment_name" --only-show-errors \
  --query "properties.outputs.gatewayAppName.value" --output tsv | tr -d '\r')
if [ "$deployed_app" != "$app" ]; then
  echo "update: the deployment's gatewayAppName is '$deployed_app', not $app (another baseName?); not starting it" >&2
  exit 1
fi

# Step 5: the revision to start. A new one if the deployment made one, otherwise the latest again.
target=$(az containerapp show --resource-group "$group" --name "$app" --query "properties.latestRevisionName" \
  --output tsv | tr -d '\r')
[ -n "$target" ] || { echo "update: cannot read the latest revision of $app" >&2; exit 1; }
if [ "$target" = "$previous_latest" ]; then
  progress "no new revision (a change to secrets or the environment only): starting $target again"
else
  progress "new revision: $target"
fi
is_active=$(az containerapp revision show --resource-group "$group" --name "$app" --revision "$target" \
  --query "properties.active" --output tsv | normalize)
if [ "$is_active" != true ]; then
  progress "activating $target"
  az containerapp revision activate --resource-group "$group" --name "$app" --revision "$target" \
    --only-show-errors --output none
fi

# Step 6: wait until the revision runs, is healthy and its one replica is ready (readiness probe, audit lock held).
revision_ready() {
  local state ready
  state=$(az containerapp revision show --resource-group "$group" --name "$app" --revision "$target" \
    --query "[properties.active, properties.runningState, properties.healthState, properties.replicas]" \
    --output tsv 2> /dev/null | normalize) || return 1
  [ "$(printf '%s\n' "$state" | sed -n 1p)" = true ] || return 1
  # Running, or RunningAtMaxScale ("Running (at max)"), which one replica of at most one may report.
  case $(printf '%s\n' "$state" | sed -n 2p) in
    running*) ;;
    *) return 1 ;;
  esac
  [ "$(printf '%s\n' "$state" | sed -n 3p)" = healthy ] || return 1
  [ "$(printf '%s\n' "$state" | sed -n 4p)" = 1 ] || return 1
  # Exactly one replica with one container, and that container ready.
  ready=$(az containerapp replica list --resource-group "$group" --name "$app" --revision "$target" \
    --query "[].properties.containers[].ready" --output tsv 2> /dev/null | normalize) || return 1
  [ "$ready" = true ]
}

progress "waiting for $target to be ready (up to $timeout s)"
start=$SECONDS
until revision_ready; do
  if [ $((SECONDS - start)) -ge "$timeout" ]; then
    echo "update: $target is not ready after $timeout s" >&2
    exit 1
  fi
  sleep 5
done

done_ok=true
echo "Updated: $app runs revision $target, ready (deployment $deployment_name)."

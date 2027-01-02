# Gravenward on Azure Container Apps

A Bicep template (DEP-1 to DEP-4) that deploys the gateway into one resource group: a workload profiles Container
Apps environment in a virtual network, the gateway app, an SMB Azure Files share as the audit folder, a Log Analytics
workspace with a workspace-based Application Insights resource for the anchors, a Key Vault for future use and one
user-assigned managed identity. The secure defaults, each with the template property that sets it and how it is
checked, are in [docs/azure-secure-defaults.md](../../docs/azure-secure-defaults.md).

| File | What it makes |
|---|---|
| `main.bicep` | The entry point, at resource group scope: parameters, the checks that stop a bad deployment, the identity |
| `modules/network.bicep` | A virtual network with a /27 infrastructure subnet, or reads a subnet you bring |
| `modules/monitoring.bicep` | The Log Analytics workspace (or uses yours) and Application Insights |
| `modules/storage.bicep` | The storage account, its file service and the audit share, and the optional delete lock |
| `modules/keyvault.bicep` | The Key Vault and the identity's Key Vault Secrets User role |
| `modules/environment.bicep` | The Container Apps environment, its OpenTelemetry agent and the audit share's registration |
| `modules/gateway.bicep` | The gateway app |
| `bicepconfig.json` | Every linter rule on, as an error |
| `examples/*.bicepparam` | An older system on the public internet, and one on a peered private network |
| `examples/policy.yaml` | The example policy both use, with `{{upstream_url}}` for the older system's URL |
| `update.sh` | Every update after the first deployment, with a short outage (see Updating) |

The CI job `bicep` lints the template with a pinned Bicep CLI (any lint result fails), compiles it and both examples,
and runs `scripts/check-azure-template.py` on the compiled JSON. Nothing in CI deploys or runs what-if; a deployment
to a test subscription is TST-7 (checklist below).

## Deploy

You need the Azure CLI, signed in, with its Bicep (`az bicep install`), and the right to create role assignments in
the resource group (Owner, or User Access Administrator beside Contributor), since the template gives the identity
a role on the Key Vault.

1. Note the digest of the gateway image you deploy. The template pulls from a **public registry only**: it sets no
   `configuration.registries`, so there is no registry sign-in, with the managed identity or otherwise, in v1. The
   examples name `ghcr.io/mario-francis/gravenward` with an all-zero placeholder digest. The template refuses an
   image without exactly one `@sha256:` followed by 64 lowercase hex digits, and refuses the all-zero placeholder, so
   an example deployed unchanged fails with that message.
2. Copy an example parameter file and fill it in: the image, your policy (start from `examples/policy.yaml`: put in
   your issuers and rules, keep `{{upstream_url}}` where the older system's URL goes), `upstreamUrl`, and, for
   production, the storage delete lock (below). For a private older system also `infrastructureSubnetId` and
   `upstreamCaPem`. [docs/entra.md](../../docs/entra.md) has the Entra ID app registration and the issuer
   settings for v1.0 and v2.0 tokens (IDN-9).
3. Deploy:

   ```sh
   az group create --name <group> --location <region>
   az deployment group create --resource-group <group> --parameters <your>.bicepparam
   ```

   The output `gatewayFqdn` is the gateway's HTTPS host name, and `gatewayAppName` the app's name for the
   `az containerapp` commands under Operations. The deployment fails if `image` has no well-formed digest or the
   all-zero placeholder; `upstreamUrl` is empty, does not start with `https://` or `http://`, or holds a character a
   URL does not allow (a quote, a space, a line break or any other that could end the policy's single-quoted
   `upstream` scalar); `upstreamCaPem` is set but holds no certificate; `infrastructureSubnetId` is not shaped like a
   subnet ID (`/subscriptions/…/resourceGroups/…/providers/Microsoft.Network/virtualNetworks/…/subnets/…`); a new
   subnet's `subnetAddressPrefix` is a /28 or smaller; or `otlpMetricsEndpoint` is set with empty `otlpMetricsHeaders`.

This is the first deployment only. Every later change, the policy and the CA file included, goes through `update.sh`
(see Updating).

Two parameters protect the audit data and the vault:

- `enableKeyVaultPurgeProtection` (default `true`): Key Vault purge protection. Once on, it cannot be turned off: a
  deleted vault stays soft-deleted for its retention period (90 days) and cannot be purged before then, so its name
  cannot be used again until the period ends (see Teardown).
- `enableStorageDeleteLock` (default `false`): a `CanNotDelete` lock, named `gravenward-audit-no-delete`, on the
  audit storage account, so that neither the account nor its resource group can be deleted while it is there. **Turn
  it on in production** (`param enableStorageDeleteLock = true`, shown commented in both examples); remove it before
  a teardown (see Teardown).

Other parameters (all with defaults): `upstreamCaPem`, `ipAllowList` (address ranges allowed to reach the ingress;
empty allows any), `cpu` and `memory` (`2.0` and `4Gi`, the NFR-1 shape; any Consumption profile size works),
`infrastructureSubnetId`, `vnetAddressPrefix` and `subnetAddressPrefix` (`10.0.0.0/24` and `10.0.0.0/27` for a new
network), `existingWorkspaceId`, `logRetentionDays` (90), `otlpMetricsEndpoint` and `otlpMetricsHeaders` (required
when the endpoint is set), `storageSkuName` (`Standard_LRS`), `auditShareQuotaGiB` (the platform default when not
set), `storageKeyIndex` (0: which of the account's two keys mounts the share; see key rotation), `location`,
`baseName` and `tags`.

### An older system on a private network (DEP-4)

`examples/private-upstream.bicepparam` puts the environment in an existing subnet of a virtual network peered with
the older system's network. That subnet needs at least a /27 (a /27 or a larger range such as a /26), a delegation to
`Microsoft.App/environments` and the `Microsoft.Storage` and `Microsoft.KeyVault` service endpoints; if a network
security group is on it, it must allow outbound TCP 445 (SMB) to Azure Files, for example to the `Storage` service
tag, or the audit share cannot be mounted. The template checks the subnet ID's shape only, not its range or its
rules. The older system's host name must resolve from it (for example a private DNS zone linked to the network). The gateway trusts the older system's internal CA through the
policy's `upstream_ca_file: /etc/gravenward/upstream-ca.pem` (RTE-7), which the example turns on in the policy, and
the `upstreamCaPem` parameter, which it loads with `loadTextContent('upstream-ca.placeholder.pem')`. That file is a
placeholder with no certificate in it, and the template refuses it: replace its content with the CA's PEM, or point
`loadTextContent()` at your own file.

## Trusted proxies (DEP-3, RTE-6)

The template sets `GRAVENWARD_TRUSTED_PROXIES` to the infrastructure subnet's range followed by `127.0.0.1/32,::1/128`.
On a workload profiles environment the ingress's last hop reaches the gateway's container over loopback, not from
the subnet: with the subnet alone, the gateway treated the ingress as an untrusted peer, replaced `X-Forwarded-For`
and logged `127.0.0.1` as every `source_ip`. With loopback trusted, `source_ip` is the last `X-Forwarded-For` entry
the ingress sends (RTE-19). Container Apps documents that entry as the caller's address; the TST-7 rerun checks it.

Trusting loopback is safe only while nothing else in the replica can connect to port 8080. The template runs the
gateway as the replica's one container (CI checks this), with no init containers, no Dapr and no built-in
authentication. The managed OpenTelemetry agent runs as its own component of the environment, not in the replica.
If you add a sidecar, turn on Dapr (another app in the environment could then call the gateway through the Dapr
sidecar over loopback and set `X-Forwarded-For` to any address) or turn on built-in authentication, that component
is trusted as a proxy too. Then check that it cannot pass on an `X-Forwarded-For` a caller chose, or remove loopback
from `GRAVENWARD_TRUSTED_PROXIES` (and `source_ip` is `127.0.0.1` again).

## Why one revision and one replica (DEP-2)

Each audit folder holds one hash chain, named by its `instance_id` (AUD-6), and only one process may append to it:
two writers would interleave entries with the same `seq`, and the chain would no longer verify. The gateway takes an
exclusive lock on `gravenward.lock` in the folder and holds the owner record `gravenward.owner`, and stays not ready
until it holds both (AUD-13, section 7.5; see "Audit lock on Azure Files"). The template adds
the platform's side: `activeRevisionsMode: Single`, `minReplicas` and `maxReplicas` 1 with no scale rules, so that
the platform never runs two copies on the share on purpose; and `terminationGracePeriodSeconds: 60`, so that a
stopping gateway has time for its 30 s of requests in flight, `gateway_stop` and the last anchor (OPS-3) before it is
killed.

The readiness probe reads `/healthz/ready`, which is false until the lock and the owner record are held. So a new
revision cannot take over while the old one runs: in Single revision mode the platform starts the new revision first
and moves traffic to it only once it is ready, but it can become ready only once the old one has let go of the lock
and its owner record. Updates therefore stop the old revision first, with a short outage (Updating, below).

## Updating (DEP-2)

**Always update with `update.sh`.** Never update the gateway through the portal or with `az containerapp update`
alone: either makes a new revision while the old one runs, and the new one would wait for the old one's owner record
(and, on the same host, its lock) as long as the old one runs.
`update.sh` deploys a changed parameter file (or template) with the old gateway stopped first, so that two writers
never share one chain; each update has a short outage.

```sh
deploy/azure/update.sh --resource-group <group> --parameters <your>.bicepparam
```

What it does, in order (`deploy/azure/update.sh --help` has the options and exit codes):

1. Checks that `az` is signed in (it prints the subscription), that the app exists in Single revision mode (its name
   is the `gatewayAppName` output of the newest successful deployment in the group, or `--app`), validates the
   deployment with `az deployment group validate`, and checks with `az deployment group what-if --result-format
   ResourceIdOnly --no-pretty-print` that the deployment updates this app (change type `Modify`, `NoChange` or
   `Deploy`) and creates or updates no other container app (`Ignore`, an app in the group that the template does not
   have, is fine), so that a parameter file the template refuses, or one with another `baseName` (which would
   deploy a second gateway, with resources of its own, and leave this one stopped), stops the update before anything
   changes. [Bicep deployment what-if](https://learn.microsoft.com/en-us/azure/azure-resource-manager/bicep/deploy-what-if)
   has the change types; the app's name does not depend on a module output, so what-if can predict it.
2. Shows the active revision and asks for confirmation, naming the outage (`--yes` skips the question).
3. Deactivates every active revision (`az containerapp revision deactivate`), then waits until the old revision is
   inactive and `Stopped` (not `Deprovisioning`) with no replica left (`az containerapp revision show`, `az
   containerapp replica list`; a list that fails counts as not stopped yet): the old gateway has had its 60 s grace
   period to finish requests in flight and write `gateway_stop` and its last anchor, and has let go of the lock. **The outage starts here**: the ingress has no revision to send requests to.
4. Deploys (`az deployment group create`, named `gravenward-update-<UTC time>`).
5. Starts the revision to run. A change under the app's `template` (the image, `cpu`, `memory`, and adding or
   removing `upstreamCaPem`, which changes the files of the secret volume in `template.volumes`) makes a new
   revision, which the platform activates. A change to secret values only (a changed `policyYaml`, a changed CA
   file) or to the environment (`storageKeyIndex`) makes no new revision; the script then activates the latest
   revision again (`az containerapp revision activate`). Its new replica mounts the current secrets and the share
   with the current key, which is why a restart is not needed on top.
6. Waits until the revision is active, running and healthy, with one replica whose container is ready (the readiness
   probe: the gateway holds the lock and the owner record). The outage ends here.

Each wait takes at most `--timeout` seconds (default 300, at least 90). If anything fails after step 3, the script
exits 1 (never `az`'s own exit code: 2 means that nothing changed) and says how to start the gateway again, going by
the latest revision as it is then. With no new revision, it prints the `az containerapp revision activate` command
for the previous one (also on a rerun that found nothing active). If the deployment made a new revision, activating
the previous one is not the way back, as in Single revision mode the latest revision runs: it prints the `az
containerapp revision deactivate` command for the new one, and says to run `update.sh` again with the parameter file
that was deployed before. If it stopped during the deployment (a failure or Ctrl-C, which does not stop the
deployment in Azure), it says first to wait until `az deployment group show --resource-group <group> --name
<deployment> --query properties.provisioningState` shows `Succeeded`, `Failed` or `Canceled` before activating
anything, and then to read the latest revision again. Then the commands to look at (the revision list, the
revision's console and system logs, the deployment's operations). The first deployment of a group is not an
update: use `az deployment group create` (Deploy, above).

The outage lasts from step 3 to step 6: the old replica's stop (up to 60 s), the deployment, and the new replica's
start (pulling the image, the startup probe, taking the lock and the owner record). A clean stop removes the owner
record, so the new replica takes it at once; if the old replica was killed instead (it did not stop within its grace
period, or its host failed), the new one waits about 40 s more for the record to go stale. Plan updates for a quiet
time; callers get errors meanwhile.

## Audit lock on Azure Files

T21 tested the lock on cifs mounts of an SMB share (CI's `smb-lock` job, `scripts/smb-lock-test.sh`: two mounts of
one Samba share, each its own SMB session, as two hosts would mount Azure Files). The result: **operating-system
locks do not reliably reach across SMB clients**, so `gravenward.lock` alone cannot keep a gateway on another host
out of the folder. The lock is kept: it still guards the folder between processes on one host, and the gateway still
refuses to start where the file system does not enforce it at all. A folder or lock file that cannot be created,
opened or locked just now (an SMB reconnect can answer `EIO`, `ENOLCK` or `ENOTCONN` for a while) keeps the gateway not
ready and is tried again every second for as long as it takes, as a lock held elsewhere is; it logs
`audit_lock_failed` once after 30 failures in a row and `audit_lock_recovered` once the lock can be tried again.
TST-7 saw the lock at work on Azure (29 Dec 2026, `0.1.0-rc.1`): at one revision start, two processes came up 1 s
apart, and the second logged `audit_lock_held_elsewhere`.

What guards the chain across hosts is the **owner record**, `gravenward.owner` in the audit folder (AUD-13, section
7.5). The gateway that holds the folder writes its boot ID (new at each start) and a counter that goes up every 5
seconds, each write forced to disk. A gateway that starts and finds another gateway's record stays not ready while
the counter moves, and takes the folder over only once the record has not changed for 30 seconds by its own clock (no
clock is compared across hosts): it writes its own record, waits 10 seconds and reads it back, and opens the chain
only if the record is still its own. Before each heartbeat, and before a write once a heartbeat is due, the holder
reads the record back, and once it finds another boot ID there (or no record, or bytes that are not its own) it stops
writing at once, reports not ready and then acts as a starting gateway: it stays not ready while the other record
keeps changing, takes the folder over once the record has not changed for 30 seconds, and before it writes again
reads the chain from the last line on disk, as a start does (the other gateway may have appended), and writes
`gateway_start`. A holder that was paused past the 30 seconds finds that at its first heartbeat after the pause,
before it writes anything. A heartbeat that takes 5 seconds or more from its read to its forced write (an SMB stall,
or a pause between the two) could have written over another gateway's takeover unseen, so the holder then writes
nothing until it has taken the record again as a takeover does (write, wait 10 seconds, read back): it is ready
again about 15 seconds later if no other gateway is there (and writes `gateway_start` first if the last line on disk
is not the last one it knows it wrote, as when another gateway wrote to the chain meanwhile,
`audit_written_while_unsure`), and waits as above if one is. Reads and writes of the
record that fail are tried again every second, for as long as it takes. The CI job checks each of these cases: the
second gateway is never ready while the first runs, is ready about 40 seconds after the first is killed, two gateways
racing for a stale record leave one writer, a paused holder writes nothing after another took over, waits for that
one's record and becomes ready by itself once that one stops cleanly, with its `gateway_start` right after that one's
`gateway_stop`, a clean stop with two gateways waiting on two mounts leaves one writer, and the chain verifies.

What this means for operations:

- **The single replica (DEP-2) and `update.sh` remain the first protection**; the owner record is the second, for
  when two copies run on the share by mistake or during a platform fault.
- **A clean stop removes the owner record**, so a restart or an update with a clean stop is not delayed. A restart
  after a crash (a kill, a host failure, a stop past the grace period) finds the dead gateway's record and waits about
  40 seconds (30 for the record to go stale, 10 to read it back) before it is ready.
- **Never delete `gravenward.owner` while a gateway runs** on the share, from any host: a gateway that finds no record
  takes the folder at once, and the running one stops writing only at its next heartbeat (with no other gateway
  there, it then creates the record again and goes on after a new `gateway_start`). Delete it only to skip the wait
  after a crash, and only when you are certain that no gateway runs on the share.
- Backups and copies of the folder may include `gravenward.owner` and `gravenward.lock`; neither is part of the chain,
  `gravenward verify` ignores both, and neither should be restored into a folder a gateway uses.
- The gateway logs `audit_owner_held_elsewhere` when it waits for another gateway's record, with the other
  gateway's boot ID (when the record can be read as one) and its own; `audit_owner_stale` and `audit_owner_taken`
  when it takes the folder over; `audit_owner_record_failed` once when the record could not be read or written 30
  times in a row (about 30 seconds; it keeps trying) and `audit_owner_record_recovered` once it can be again;
  `audit_faulted` and `audit_owner_retake` after a slow heartbeat, and `audit_written_while_unsure` when another
  gateway wrote to the chain meanwhile; `audit_owner_lost` with the reason, both boot IDs included, when it stops
  writing because another gateway has taken over; `audit_owner_own_record_from_before` when, waiting after that, it
  finds its own record from before it stopped writing (a late write of its own, which may lie over the other
  gateway's takeover, so it is watched as another gateway's record is); and `audit_owner_rejoined` once it holds the
  record again and has read the chain again from disk. Boot IDs are not secret; the holder's is also in
  `gravenward.owner` itself. A replica that keeps logging `audit_owner_held_elsewhere`, or that logged
  `audit_owner_lost`, means another gateway is writing to the share: find it before anything else.
- **A gateway that stopped writing because another took over waits, and takes over by itself once the other writer
  stops.** Its liveness probe still answers 200 (it is running, only not ready), so the platform neither restarts the
  replica nor sends it traffic, and none is needed: once the other writer's record has not changed for 30 seconds
  (it was killed or lost the share) the gateway takes the folder over as after a crash, about 40 seconds, and once
  the other writer stopped cleanly, which removes its record, at once. It then reads the folder again as a starting
  gateway does (section 7.5) and continues the chain after the other writer's last entry. The same holds when a
  gateway recovers from a write error, and when the audit folder itself was removed, renamed or replaced
  (`audit_folder_gone`, logged once until the chain is open again: the gateway lets go of the lock and takes the lock
  and the owner record again, creating the folder if it is not there). A folder renamed and created again
  (`mv audit audit.old && mkdir audit`), or replaced by a copy (found where the share gives the lock file one inode
  number, as the gateway checks when it takes the lock), is found at the next write check, within about 5 seconds,
  because the lock file at its path is gone or is another file. Still find the other writer and stop it (a second
  app or revision on the share, or a replica the platform left running): while it runs, this gateway stays not
  ready, and two copies on one share are a deployment fault that the owner record only contains. A restart is not
  needed, but if you restart the revision, do it as `update.sh` does, not with `az containerapp revision restart`
  (see "After changing the policy or the CA"): `az containerapp revision deactivate`, wait until
  `az containerapp revision show` reports it inactive and `Stopped` with no replica left, then
  `az containerapp revision activate`.
- **What the gateway finds when it reads the folder again.** It starts a new chain only where a first start would:
  when the folder's log files are gone or empty (moved aside or deleted, or a share that lost them), as in an empty
  folder, or with the `instance_id` that is still there. It then first logs `audit_chain_lost`, an `error` line, with
  the `instance_id` of the chain that is gone and the last `seq` of it the gateway had forced to disk (or that it had
  forced none), the most that anchors can name. The new chain starts at `chain_start`, `seq` 0, and holds nothing of
  the old one: no anchor, no `last_synced_seq`, and no `chain_recovered` for an fsync of the old chain that failed.
  Two other finds keep the gateway not ready instead, with `audit_chain_refused` (an `error` line that gives the
  reason) and the files left as they are: a chain with another `instance_id` than the one it had open (another
  gateway started a chain in the folder, or another folder was put in its place), and a chain that ends before the
  last entry it had forced to disk (cut back, or put back from an older copy). It reads the folder again every 5
  seconds and stays not ready until someone decides what the folder should hold: to keep the gateway writing there,
  start a new chain on purpose (see "Starting a new chain on purpose" under Operations), with the gateway stopped
  while you move the files. What the start rules refuse at a first start fails the gateway for good here too: log
  files without `instance_id` (missing pieces) or a changed last line keep it not ready, and it does not read the
  folder again, so once you have put the folder right, restart the revision (deactivate, wait, then activate, as
  above). Only anchors show the loss of a chain that is gone (VER-3), and only for entries that were forced to disk
  and anchored before the files went; `audit_chain_lost` says which check finds it. When the
  new chain kept the old
  `instance_id` (the folder's `instance_id` file was still there),
  `gravenward verify <copy of the audit folder> --anchors anchors.jsonl` (see "Exporting anchors") reports the old
  chain's anchors as `hash_differs` or `missing_from_chain` and exits 1. When the `instance_id` file went too, the new
  chain has a new `instance_id`, and the same command lists the old chain's anchors as `other_instance_not_checked`
  and exits 0: put the copy of the audit folder in an empty parent folder and run
  `gravenward verify <parent folder> --all-instances --anchors anchors.jsonl`, which reports the old `instance_id` as
  `log_missing` and exits 1.

## OpenTelemetry route (DEP-1, ANC-3)

The template uses the **Container Apps managed OpenTelemetry agent**, which is in **preview**. The environment's
`appInsightsConfiguration.connectionString` names the Application Insights resource, and its
`openTelemetryConfiguration` sends logs and traces there (destination `appInsights`). The agent sets
`OTEL_EXPORTER_OTLP_ENDPOINT` and `OTEL_EXPORTER_OTLP_PROTOCOL` (`grpc`) in the gateway's container, so the gateway
exports with no change and no setting of its own (section 8). Application Insights keeps its data in the Log
Analytics workspace (workspace-based, sampling 100%, so no anchor is sampled out).

What reaches Log Analytics:

| Signal | Table | How |
|---|---|---|
| Anchors (`gravenward.audit.anchor`) and the gateway's operating logs over OTLP | `AppTraces` | Agent, logs to Application Insights |
| Traces (server and client spans) | `AppRequests`, `AppDependencies` | Agent, traces to Application Insights |
| Console logs (TEL-3, one JSON object per line) | `ContainerAppConsoleLogs` | Environment diagnostic setting (`allLogs`) |
| Platform events of the environment | `ContainerAppSystemLogs` | Environment diagnostic setting (`allLogs`) |
| Metrics (TEL-2) | none | Application Insights does not take metrics from the agent |

Metrics reach no table unless `otlpMetricsEndpoint` is set: it adds an OTLP destination (gRPC with TLS, headers from
`otlpMetricsHeaders`) that gets the metrics only. The deployment fails if the endpoint is set and the headers are
empty, so that metrics are not sent to an endpoint with no credentials by mistake.

The workspace keeps data for `logRetentionDays` (default 90). **Keep anchors as long as the audit files they
check:** an audit file older than the oldest anchor kept can no longer be checked against anchors (VER-3). With
`existingWorkspaceId`, your workspace's own retention applies, and the template changes nothing on it.

### Exporting anchors for `gravenward verify` (VER-3)

The query below selects anchor records by their text and by their attributes. An anchor's body and its event name
are the same text, `gravenward.audit.anchor` (ANC-3, section 7.9), so the record is found whichever of the two the
agent puts in `Message`, and also when it keeps the event name only in `Properties`, as `event.name`. The OTLP
attributes are in `Properties` under their own names. In the TST-7 run of 2 Jan 2027 the agent put the body in
`Message`, and `Properties` had no `event.name`.

```sh
workspace=$(az monitor log-analytics workspace show --ids <workspaceId output> --query customerId --output tsv)
az monitor log-analytics query --workspace "$workspace" --analytics-query '
AppTraces
| where Message == "gravenward.audit.anchor" or tostring(Properties["event.name"]) == "gravenward.audit.anchor"
| where isnotempty(Properties.instance_id) and isnotempty(Properties.seq) and isnotempty(Properties.hash)
| project instance_id = tostring(Properties.instance_id), seq = tostring(Properties.seq),
    hash = tostring(Properties.hash), ts = tostring(Properties.ts), gateway_version = tostring(Properties.gateway_version)
| distinct instance_id, seq, hash, ts, gateway_version
| order by instance_id asc, tolong(seq) asc
' | jq -c '.[]' > anchors.jsonl
gravenward verify <copy of the audit folder> --anchors anchors.jsonl
```

The query writes `seq` as a string; the verify tool reads it as a number or as a string of digits. `distinct` drops
a record that reached the workspace twice; the result is then ordered by instance and `seq`.

## Costs

No figures here: prices depend on region, agreement and usage. Use the
[Azure pricing calculator](https://azure.microsoft.com/pricing/calculator/) with these billed meters:

- Container Apps: the one replica, always on (`minReplicas` 1), billed for its vCPU and memory for the whole time it
  runs, and requests.
- Log Analytics and Application Insights: data ingestion (anchors, operating logs, traces, console and system logs,
  diagnostic logs) and retention beyond the included period. The file service's `StorageWrite` diagnostic setting is
  likely the largest ingestion meter: every audit append and fsync is a write on the share, and each one is logged.
- Azure Files: the share's stored data and its transactions (every audit write and fsync is one or more).
- Key Vault: operations (few, since v1 keeps no secrets in it).
- The managed OpenTelemetry agent and its own resources are part of the environment; check the current pricing of the
  agent while it is in preview.

## Operations

### After changing the policy or the CA

Use `update.sh`, as for any change. The policy and the CA file are Container Apps secrets. A changed secret does not
reach a replica that is already running
([Manage secrets in Azure Container Apps](https://learn.microsoft.com/en-us/azure/container-apps/manage-secrets)),
and a deployment that changes only the policy or the CA file's content makes no new revision (adding or removing
`upstreamCaPem` does make one, as it changes the secret volume's files). `update.sh` handles that:
it stops the revision before the deployment and activates it again after (step 5 of Updating), so a new replica
mounts the new files. Do not use `az containerapp revision restart` for this: it is not part of the update procedure,
and how its new replica takes over the lock from the old one is not checked.

### Rotating the storage account key

The environment mounts the share with one of the account's two keys, chosen by `storageKeyIndex` (0 for `key1`, the
default, 1 for `key2`), read with `listKeys()` at deployment and never shown as a parameter or output. Renew a key
only once nothing uses it. In this order:

1. Set the other index in your parameter file (for example `param storageKeyIndex = 1` when it was 0) and run
   `update.sh` with it, which gives the environment the other key and starts the gateway again with a new replica,
   which mounts the share with that key.
2. Renew the key no longer used (`key1` for index 0, `key2` for index 1):

```sh
deploy/azure/update.sh --resource-group <group> --parameters <your>.bicepparam   # with storageKeyIndex = 1
az storage account keys renew --resource-group <group> --account-name <auditStorageAccountName output> --key primary
```

Next time, go back to index 0 the same way and renew `secondary`.

### Handles left open after a crash

If a replica's host fails, its SMB handles on the share, the one on `gravenward.lock` among them, may stay open until
the service times them out. The lock does not reliably reach across SMB clients (see "Audit lock on Azure Files"),
so such a handle may or may not keep the next replica, on another host, not ready meanwhile; what the next replica
always waits for is the dead one's owner record, about 40 seconds as after any crash. The owner record is never
held open, so it needs no handle closed. If the next replica stays not ready well past that and logs
`audit_lock_held_elsewhere`, list and close the handles:

```sh
az storage share list-handle --account-name <account> --name audit --recursive --auth-mode login --enable-file-backup-request-intent
az storage share close-handle --account-name <account> --name audit --path gravenward.lock --close-all --auth-mode login --enable-file-backup-request-intent
```

Close handles only when no gateway is running on the share: a live gateway's lock handle is what keeps a second gateway
on the same host out, and its owner record alone would then guard the chain. The storage account accepts only the
infrastructure subnet, so these need a temporary IP rule for your address on the account's firewall, removed after:

```sh
az storage account network-rule add --resource-group <group> --account-name <account> --ip-address <your address>
az storage account network-rule remove --resource-group <group> --account-name <account> --ip-address <your address>
```

Every `update.sh` run sets the storage firewall back to the template's rules, which removes the temporary IP rule:
add it again after an update. If your outgoing address changes, one address may not be enough: add a small range
instead, in CIDR form (`--ip-address <your range>`), and remove it the same way.

`--auth-mode login` with the backup intent needs a data role on the account or share for your sign-in, such as
Storage File Data Privileged Contributor; Owner or Contributor alone gives no data access.

### Starting a new chain on purpose

Section 7.5: a gateway never starts a new chain over log files that are there. To start one on purpose, for example
after `audit_chain_refused` (the folder holds another chain than the one the gateway had open, or its chain was cut
back), or to retire a chain, move the audit folder's contents aside. In this order:

1. Stop the gateway as `update.sh` does: `az containerapp revision deactivate`, then wait until
   `az containerapp revision show` reports the revision inactive and `Stopped` with no replica left (with the
   Compose stack, `docker compose stop gateway`). Do not move the files while it runs, even while it is not ready
   with `audit_chain_refused`: on Azure Files the files move one at a time, and the gateway reads the folder again
   every 5 seconds, so it can find the folder half moved. Log files without `instance_id` (the `instance_id` file
   moved first) fail it until it is restarted; an `instance_id` with no log file (the log files moved first) makes
   it start a new chain under the old `instance_id`, in the folder you are emptying.
2. Move every file in the audit share's root into a folder of its own outside the audit folder, such as another file
   share or a copy on a machine you control: `instance_id`, every `audit-NNNNNN.jsonl` and `.partial` file, and
   `gravenward.owner` and `gravenward.lock`, so that the folder is empty. Moving, rather than deleting, keeps the old
   chain: it is still the record of what the gateway decided, and `gravenward verify <moved folder> --anchors
   anchors.jsonl` checks it where it now is (see "Exporting anchors"). Do not move the files back into a folder a
   gateway uses.
3. Start the gateway again with `az containerapp revision activate` (`docker compose start gateway`). It finds the
   folder empty and starts a new chain with a new `instance_id` (`chain_start`, then `gateway_start`). Anchors of the
   old chain are listed as another instance's when you verify the new folder; verify the old one where you moved it.

Moving only the log files and leaving `instance_id` in place also gives a new chain, with the old `instance_id`; the
old chain's anchors then read as `hash_differs` or `missing_from_chain` against the new chain. Move the whole folder
so that the two chains are told apart.

### Teardown

```sh
az group delete --name <group>
```

Before that, copy the audit folder and export the anchors if you keep them: deleting the group deletes the share,
and, unless you brought your own, the workspace with the anchors. With `enableStorageDeleteLock` on, the lock stops
the deletion; remove it first:

```sh
az lock delete --name gravenward-audit-no-delete --resource-group <group> \
  --resource <auditStorageAccountName output> --resource-type Microsoft.Storage/storageAccounts
```

The Key Vault is soft-deleted. With purge protection on (the default), it cannot be purged: it stays soft-deleted
and its name stays taken for the 90 days of retention. (With `enableKeyVaultPurgeProtection = false` you can purge it
with `az keyvault purge`.) The vault name comes from the resource group's ID, so a new deployment into a group of the
same name within those 90 days needs the old vault recovered (`az keyvault recover`) or another `baseName`. **TST-7
runs therefore use a new resource group name each time** (or another `baseName`), so that each gets a new vault
name.

## TST-7 checklist

Deploy an example to a test subscription, in a resource group with a name not used before (purge protection keeps a
deleted vault's name for 90 days, see Teardown), run the demo requests against `gatewayFqdn`, then tear down.
Below each item is its result from the run of 29 Dec 2026 (image `0.1.0-rc.1`, the Consumption profile at 0.5 vCPU /
1 GiB), where that run recorded one. Three items were run again on 2 Jan 2027, after the fixes for `source_ip` and
anchors (image `0.1.0-rc.2` by its index digest, the same profile, purge protection and the storage lock off).
Everything marked "verify at TST-7" here and in docs/azure-secure-defaults.md:

- [x] An anchor (a log record with the body `gravenward.audit.anchor`, ANC-3, section 7.9) lands in `AppTraces`, and
      the VER-3 query above returns it. If it does not, the fallback to look at is an `otlpConfigurations` route: logs
      to an OTLP destination of `openTelemetryConfiguration` instead of `appInsights`.
      - 2 Jan 2027: passed. The VER-3 query, run unchanged, returned the anchors; the first showed about 5 minutes
        after it was sent, in a new workspace. The record's `Message` was `gravenward.audit.anchor` and its
        `Properties` had no `event.name`, so the `Message` half of the filter matched. The `otlpConfigurations`
        fallback is not needed.
- [ ] The ingress refuses TLS 1.1 and accepts TLS 1.2 (`openssl s_client -connect <fqdn>:443 -tls1_1`, then
      `-tls1_2`), and plain HTTP gets a redirect to HTTPS and never reaches the gateway.
      - 29 Dec 2026: TLS 1.1 refused (alert 70) and TLS 1.2 accepted; a plain-HTTP GET got 301, and a HEAD got a 404
        from the platform, never the gateway.
- [x] `source_ip` in the audit log's decision entries is the caller's public address (the address the caller's
      network uses on the internet), never `127.0.0.1`, `::1` or an address in the
      infrastructure subnet, with `GRAVENWARD_TRUSTED_PROXIES` set to the subnet's range and
      `127.0.0.1/32,::1/128` (`az containerapp show`, `properties.template.containers[0].env`). A request sent with
      `X-Forwarded-For: 203.0.113.7` is logged with the caller's address, not `203.0.113.7` (RTE-6, RTE-19).
      - 2 Jan 2027: passed. `GRAVENWARD_TRUSTED_PROXIES` was the subnet's range followed by `127.0.0.1/32,::1/128`.
        All 5 decision entries held a public address in the test machine's outgoing range (it used a different
        address per connection, so the range was compared, not one address); none was `127.0.0.1` or in the subnet.
        A request with `X-Forwarded-For: 203.0.113.7` was logged with the caller's address, and so was one with
        `X-Real-IP: 203.0.113.8`.
- [ ] The SMB mount negotiates SMB 3.1.1 with AES-GCM channel encryption.
      - 29 Dec 2026: the file service's SMB settings are `SMB3.0;SMB3.1.1` and `AES-128-GCM;AES-256-GCM`. What a client
        actually negotiates is not visible from outside.
- [ ] The files of the secret volume in `/etc/gravenward` have a mode the app user can read and no one else can
      change; the gateway starts with them.
      - 29 Dec 2026: Not run in this pass: the chiseled image has no shell. The gateway started, so the files were
        readable.
- [x] `gravenward verify --anchors` matches the anchors the VER-3 query returns; narrow the query.
      - 2 Jan 2027: passed, with the CLI in the `0.1.0-rc.2` image. The real log (10 entries) matched both anchors the
        query returned: result ok, exit 0. On a copy cut back to seq 5, it reported `missing_from_chain` for the
        anchor at seq 8, exit 1; plain `verify` cannot see a cut tail, so this is what the anchors add. The query
        needed no narrowing. The one allowed request got 502 after its decision entry, because the upstream was a
        placeholder host; forwarding was not part of this run and passed on 29 Dec 2026.
- [ ] Single revision mode lets `az containerapp revision deactivate` deactivate the only active revision, the
      platform does not start it again by itself, and its replica is gone within the 60 s grace period, with
      `gateway_stop` as the last entry of the chain.
      - 29 Dec 2026: deactivate left the revision stopped, with `gateway_stop` written.
- [ ] `update.sh` end to end, with the timings of its outage: an image change (a new revision); a change to the
      policy only (no new revision: the reactivated revision's replica has the new `/etc/gravenward/policy.yaml`;
      the same for a changed CA file, while adding or removing `upstreamCaPem` makes a new revision);
      `storageKeyIndex` switched (the share mounted with the other key, then the old key renewed); a failed
      deployment that made no new revision (the printed `az containerapp revision activate` starts the previous
      revision again) and one that did (the printed deactivate, then `update.sh` with the earlier parameter file);
      and Ctrl-C during the deployment (the deployment goes on in Azure; the printed `az deployment group show`
      shows it). Check too that `az deployment group validate` takes the `.bicepparam` file and evaluates the template's
      `fail()` checks (a parameter file with the all-zero placeholder digest must stop `update.sh` at step 1, with
      nothing changed); that `az deployment group what-if --result-format ResourceIdOnly --no-pretty-print --query
      "changes[].[changeType, resourceId]" --output tsv` lists the app as `Deploy` (not short-circuited or `Ignore`)
      and a parameter file with another `baseName` is refused; that the app name is found from the deployment
      list's `gatewayAppName` output; the `runningState` and replica `ready` values the script waits for (`Running`
      or `RunningAtMaxScale`, `Healthy`, one replica ready); and those of a deactivated revision (`Stopped` once its
      replica is gone, and that `az containerapp replica list` of an inactive revision answers an empty list, not an
      error, or the stop wait never ends).
      - 29 Dec 2026: a parameter file with the all-zero digest stopped at step 1 (exit 2); one with another `baseName`
        was refused by what-if (exit 2); a change to the policy only made no new revision (212 s); an image change made
        a new revision (an outage of about 2 min 50 s, seen from outside); `storageKeyIndex` 0 to 1 made no new
        revision, then key 1 was renewed with the gateway still writing. Not run in this pass: the failure paths (a
        failed deployment, with or without a new revision) and Ctrl-C. The item's other parts were not recorded.
- [ ] Metrics: nothing reaches the workspace without `otlpMetricsEndpoint`, and the agent logs no noise about them.
      - 29 Dec 2026: no metrics table without `otlpMetricsEndpoint`.
- [ ] The owner record on the real share (see "Audit lock on Azure Files"): with two replicas forced for the test
      (`minReplicas` and `maxReplicas` 2, or a second app that mounts the same share), the second never becomes ready
      while the first runs, and logs `audit_owner_held_elsewhere` (or `audit_lock_held_elsewhere`, if the lock does
      reach across hosts on Azure Files). Once the first's replica is killed, the second becomes ready about 40 s
      later, and `gravenward verify` passes on a copy of the folder. Note how long a clean `update.sh` and a crash
      restart each take to become ready.
      - 29 Dec 2026: with two replicas, both stayed not ready with 0 restarts while the old revision held the folder.
        After a clean stop of the holder, exactly one was ready within about 13 s, and the other stayed out for 5
        minutes. Not run in this pass: a kill of the holder (Container Apps cannot kill one replica), and the crash
        restart timing on Azure.
- [ ] After `update.sh`, the chain has one writer at a time: the new revision's `gateway_start` follows the old one's
      `gateway_stop`, and `gravenward verify` passes on a copy of the folder.
      - 29 Dec 2026: after 6 restarts the chain held 44 entries, `gateway_start` and `gateway_stop` alternating, and
        `gravenward verify` passed.
- [ ] Handle cleanup works as described, with the temporary IP rule and the data role.
      - 29 Dec 2026: listing the handles worked with the temporary IP rule and Storage File Data Privileged Reader. Not
        run in this pass: close-handle.
- [ ] With `enableStorageDeleteLock = true`, `az group delete` is refused until `az lock delete` (as in Teardown)
      removes the lock.
      - 29 Dec 2026: `az group delete` failed with ScopeLocked, and teardown worked after `az lock delete`.
- [ ] Each `fail()` check (image without a well-formed digest or with the all-zero placeholder, empty or malformed
      `upstreamUrl`, placeholder CA, bad subnet ID, new subnet /28 or smaller, metrics endpoint without headers)
      fails the deployment, and whether it does so before any resource is created.
      - 29 Dec 2026: every `fail()` check stopped validation before any resource was created.
- [ ] The environment registers the audit share and mounts it with the storage firewall at `Deny` and
      `bypass: None`.
      - 29 Dec 2026: the storage firewall at `Deny`, `bypass: None`, and the share mounted.

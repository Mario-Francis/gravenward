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

The CI job `bicep` lints the template with a pinned Bicep CLI (any lint result fails), compiles it and both examples,
and runs `scripts/check-azure-template.py` on the compiled JSON. Nothing in CI deploys or runs what-if; a deployment
to a test subscription is TST-7 (checklist below).

## Deploy

You need the Azure CLI, signed in, with its Bicep (`az bicep install`), and the right to create role assignments in
the resource group (Owner, or User Access Administrator beside Contributor), since the template gives the identity
a role on the Key Vault.

1. Push the gateway image to a registry the environment can pull from and note its digest. The template refuses an
   image without `@sha256:`. (Pulling from a private registry with the managed identity is not part of this
   template.)
2. Copy an example parameter file and fill it in: the image, your policy (start from `examples/policy.yaml`: put in
   your issuers and rules, keep `{{upstream_url}}` where the older system's URL goes), `upstreamUrl`, and the two
   decisions below. For a private older system also `infrastructureSubnetId` and `upstreamCaPem`.
3. Deploy:

   ```sh
   az group create --name <group> --location <region>
   az deployment group create --resource-group <group> --parameters <your>.bicepparam
   ```

   The output `gatewayFqdn` is the gateway's HTTPS host name. The deployment fails if
   `image` has no digest, `upstreamUrl` is empty, a `{{upstream_url}}` is left in the policy after the substitution,
   `upstreamCaPem` is set but holds no certificate, or `infrastructureSubnetId` is not a subnet ID.

The two decisions pending have no default, so every parameter file states them (the examples set both to `false`
with the comment "decision pending"):

- `enableStorageDeleteLock`: a `CanNotDelete` lock on the audit storage account.
- `enableKeyVaultPurgeProtection`: Key Vault purge protection. Once on, it cannot be turned off.

Other parameters (all with defaults): `upstreamCaPem`, `ipAllowList` (address ranges allowed to reach the ingress;
empty allows any), `cpu` and `memory` (`2.0` and `4Gi`, the NFR-1 shape; any Consumption profile size works),
`infrastructureSubnetId`, `vnetAddressPrefix` and `subnetAddressPrefix` (`10.0.0.0/24` and `10.0.0.0/27` for a new
network), `existingWorkspaceId`, `logRetentionDays` (90), `otlpMetricsEndpoint` and `otlpMetricsHeaders`,
`storageSkuName` (`Standard_LRS`), `auditShareQuotaGiB` (the platform default when not set), `location`, `baseName`
and `tags`.

### An older system on a private network (DEP-4)

`examples/private-upstream.bicepparam` puts the environment in an existing subnet of a virtual network peered with
the older system's network. That subnet needs at least a /27, a delegation to `Microsoft.App/environments` and the
`Microsoft.Storage` and `Microsoft.KeyVault` service endpoints, and the older system's host name must resolve from it
(for example a private DNS zone linked to the network). The gateway trusts the older system's internal CA through the
policy's `upstream_ca_file: /etc/gravenward/upstream-ca.pem` (RTE-7), which the example turns on in the policy, and
the `upstreamCaPem` parameter, which it loads with `loadTextContent('upstream-ca.placeholder.pem')`. That file is a
placeholder with no certificate in it, and the template refuses it: replace its content with the CA's PEM, or point
`loadTextContent()` at your own file.

## Why one revision and one replica (DEP-2)

Each audit folder holds one hash chain, named by its `instance_id` (AUD-6), and only one process may append to it:
two writers would interleave entries with the same `seq`, and the chain would no longer verify. The gateway takes an
exclusive lock on `gravenward.lock` in the folder and stays not ready until it holds it (AUD-13). The template adds
the platform's side: `activeRevisionsMode: Single`, `minReplicas` and `maxReplicas` 1 with no scale rules, so that
the platform never runs two copies on the share on purpose; and `terminationGracePeriodSeconds: 60`, so that a
stopping gateway has time for its 30 s of requests in flight, `gateway_stop` and the last anchor (OPS-3) before it is
killed.

The readiness probe reads `/healthz/ready`, which is false until the lock is held. How a new revision takes over from
the old one while the old still holds the lock is part of the update procedure, which is pending (see the PR
discussion); check it at TST-7.

## Audit lock on Azure Files

See PR discussion; result pending.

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
`otlpMetricsHeaders`) that gets the metrics only.

The workspace keeps data for `logRetentionDays` (default 90). **Keep anchors as long as the audit files they
check:** an audit file older than the oldest anchor kept can no longer be checked against anchors (VER-3). With
`existingWorkspaceId`, your workspace's own retention applies, and the template changes nothing on it.

### Exporting anchors for `gravenward verify` (VER-3)

Marked **tighten at TST-7**: the query below selects records by their anchor attributes; check at TST-7 how the
agent stores the event name and attributes in `AppTraces`, and narrow the query to the event name
`gravenward.audit.anchor`.

```sh
workspace=$(az monitor log-analytics workspace show --ids <workspaceId output> --query customerId --output tsv)
az monitor log-analytics query --workspace "$workspace" --analytics-query '
AppTraces
| where isnotempty(Properties.instance_id) and isnotempty(Properties.seq) and isnotempty(Properties.hash)
| project instance_id = tostring(Properties.instance_id), seq = tostring(Properties.seq),
    hash = tostring(Properties.hash), ts = tostring(Properties.ts), gateway_version = tostring(Properties.gateway_version)
' | jq -c '.[]' > anchors.jsonl
gravenward verify <copy of the audit folder> --anchors anchors.jsonl
```

The query writes `seq` as a string; the verify tool reads it as a number or as a string of digits.

## Costs

No figures here: prices depend on region, agreement and usage. Use the
[Azure pricing calculator](https://azure.microsoft.com/pricing/calculator/) with these billed meters:

- Container Apps: the one replica, always on (`minReplicas` 1), billed for its vCPU and memory for the whole time it
  runs, and requests.
- Log Analytics and Application Insights: data ingestion (anchors, operating logs, traces, console and system logs,
  diagnostic logs) and retention beyond the included period.
- Azure Files: the share's stored data and its transactions (every audit write and fsync is one or more).
- Key Vault: operations (few, since v1 keeps no secrets in it).
- The managed OpenTelemetry agent and its own resources are part of the environment; check the current pricing of the
  agent while it is in preview.

## Operations

### Rotating the storage account key

The environment mounts the share with the account's first key, read with `listKeys()` at deployment and never shown
as a parameter or output. To rotate it, renew that key and deploy again with the same parameters, which gives the
environment the new key:

```sh
az storage account keys renew --resource-group <group> --account-name <auditStorageAccountName output> --key primary
az deployment group create --resource-group <group> --parameters <your>.bicepparam
```

Whether a running replica keeps its mount until it restarts is a TST-7 check.

### Handles left open after a crash

If a replica's host fails, its SMB handles on the share, and the lock on `gravenward.lock` with them, may stay open
until the service times them out, and the next replica stays not ready until then (AUD-13). List and close them:

```sh
az storage share list-handle --account-name <account> --name audit --recursive --auth-mode login --enable-file-backup-request-intent
az storage share close-handle --account-name <account> --name audit --path gravenward.lock --close-all --auth-mode login --enable-file-backup-request-intent
```

Close handles only when no gateway is running on the share: closing a live gateway's lock handle lets a second
writer in. The storage account accepts only the infrastructure subnet, so run these from a machine in that network,
or add your address to the account's firewall for the time it takes and remove it after.

### Teardown

```sh
az group delete --name <group>
```

Before that, copy the audit folder and export the anchors if you keep them: deleting the group deletes the share,
and, unless you brought your own, the workspace with the anchors. With `enableStorageDeleteLock`, the lock stops the
deletion until you remove it (`az lock delete`). The Key Vault is soft-deleted and its name stays taken for 90 days;
without purge protection you can purge it (`az keyvault purge`), with it you cannot before the 90 days end. The vault
name comes from the resource group's ID, so a new deployment into a group of the same name needs the old vault purged
or recovered, or another `baseName`.

## TST-7 checklist

Deploy an example to a test subscription, run the demo requests against `gatewayFqdn`, then tear down. Everything
marked "verify at TST-7" here and in docs/azure-secure-defaults.md:

- [ ] The ingress refuses TLS 1.1 and accepts TLS 1.2 (`openssl s_client -connect <fqdn>:443 -tls1_1`, then
      `-tls1_2`), and plain HTTP gets a redirect to HTTPS and never reaches the gateway.
- [ ] `source_ip` in the audit log's decision entries is the caller's address, with `GRAVENWARD_TRUSTED_PROXIES` set
      to the infrastructure subnet (RTE-6, RTE-19).
- [ ] The SMB mount negotiates SMB 3.1.1 with AES-GCM channel encryption.
- [ ] The files of the secret volume in `/etc/gravenward` have a mode the app user can read and no one else can
      change; the gateway starts with them.
- [ ] The VER-3 query above returns the anchors, and `gravenward verify --anchors` matches them; narrow the query.
- [ ] Metrics: nothing reaches the workspace without `otlpMetricsEndpoint`, and the agent logs no noise about them.
- [ ] The audit lock: a second app on the same share, or a second process, never becomes ready while the gateway runs
      (see "Audit lock on Azure Files").
- [ ] A new revision (an update) takes over without two writers on the chain.
- [ ] Key rotation and handle cleanup as described above.
- [ ] Each `fail()` check (image without digest, empty `upstreamUrl`, `{{upstream_url}}` left, placeholder CA, bad
      subnet ID) fails the deployment, and whether it does so before any resource is created.
- [ ] The environment registers the audit share and mounts it with the storage firewall at `Deny` and
      `bypass: None`.

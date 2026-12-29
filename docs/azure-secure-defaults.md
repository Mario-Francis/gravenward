# Azure secure defaults (DEP-3)

The checklist of what the Azure template (`deploy/azure`, T21) sets by default to keep the gateway, its audit log
and its anchors safe, with the template property behind each item and how it is checked:

- **CI**: `scripts/check-azure-template.py`, run by the CI job `bicep` on the compiled template and both example
  parameter files.
- **Lint**: `bicep lint` in the same job, every rule on, any result failing.
- **TST-7**: checked by hand after a deployment to a test subscription (`deploy/azure/README.md`, TST-7 checklist).
- **Doc**: stated here; nothing in the template to check.

Paths are under `properties` of the resource named, in `deploy/azure/modules/`.

## Gateway app (`gateway.bicep`, `Microsoft.App/containerApps`)

| Default | Template property | Checked |
|---|---|---|
| HTTPS ingress only; plain HTTP is redirected to HTTPS and never forwarded | `configuration.ingress.allowInsecure: false`, `external: true`, `transport: http`, `targetPort: 8080` | CI |
| TLS 1.2 minimum on the ingress | The platform's default for Container Apps ingress; the template sets nothing | TST-7 (`openssl s_client` with `-tls1_1` refused, `-tls1_2` accepted) |
| The health port 8081 is not exposed (OPS-2) | No `configuration.ingress.additionalPortMappings` and no `exposedPort`; the probes reach 8081 inside the environment | CI |
| Optional IP allow list | `configuration.ingress.ipSecurityRestrictions`, from the `ipAllowList` parameter (all `Allow`; empty means any address) | Doc |
| `GRAVENWARD_ALLOW_HTTP_ISSUERS` is never set (IDN-12) | Not in `template.containers[].env`, nor anywhere in the template or the examples | CI |
| Trusted proxies set to the environment's ingress range (RTE-6) | `GRAVENWARD_TRUSTED_PROXIES` in `template.containers[].env`: the infrastructure subnet's range, read from the subnet when you bring one, then `127.0.0.1/32,::1/128`. On a workload profiles environment the ingress's last hop reaches the container over loopback, so without loopback every `source_ip` was `127.0.0.1`. Loopback is safe to trust only while the replica runs the gateway alone: no sidecar or init container, no Dapr, no built-in authentication (`deploy/azure/README.md`, "Trusted proxies") | CI (the value is the gateway module's `trustedProxies`, which is the network module's `subnetCidrs` output, the subnet's range, followed by exactly `127.0.0.1/32,::1/128`; exactly one container), TST-7 (`source_ip` is the caller's public address) |
| Non-root user 1654 | The image (`USER 1654:1654`); the audit mount gives the share to that user: `template.volumes[].mountOptions` `uid=1654,gid=1654,dir_mode=0750,file_mode=0640`, never `nobrl` or `nostrictsync` | CI (mount options); the image is checked by the CI `docker` job |
| Read-only root file system | **Gap**: Container Apps offers no read-only root file system. The image runs with one (NFR-5), which the CI `docker` job proves with `docker run --read-only`; on Azure the root file system is writable but the gateway writes only to the audit folder | Doc, CI (`docker` job) |
| Image by digest, from a public registry | The `image` parameter must hold exactly one `@sha256:` followed by 64 lowercase hex digits, not all zeros, or `fail()` stops the deployment (main.bicep, `checkedImage`). No `configuration.registries`: v1 pulls from a public registry only, with no registry sign-in | CI (the `fail()` conditions are in the compiled template; both examples carry the all-zero placeholder, which they refuse) |
| One writer on the audit chain (DEP-2) | `configuration.activeRevisionsMode: Single`, `template.scale.minReplicas` and `maxReplicas` 1, no scale rules, `template.terminationGracePeriodSeconds: 60`. Updates go through `deploy/azure/update.sh`, which checks with what-if that the deployment updates this app and no other, deactivates the active revision and waits for its replica to stop before it deploys (a short outage), never the portal or `az containerapp update` alone. Operating-system locks do not reliably reach across SMB clients, so the gateway also keeps the owner record `gravenward.owner` on the share (AUD-13, section 7.5): a second copy on the share stays not ready while the first runs, and a restart after a crash waits about 40 s (`deploy/azure/README.md`, "Audit lock on Azure Files") | CI (template; `scripts/update-test.sh` runs `update.sh` against a fake `az` and checks that it deactivates the active revision and waits until it is stopped with no replica before it deploys, then activates or waits for the new revision, with its exit codes and recovery hints, and that bad options call no `az`; the `smb-lock` job runs two gateways on two cifs mounts of one share), TST-7 (`update.sh` end to end; two replicas forced on the real share) |
| Policy and CA file as secrets, not in the image or a share | `configuration.secrets` `policy-yaml` and `upstream-ca-pem`, mounted by a `Secret` volume at `/etc/gravenward` | CI (mount), TST-7 (file mode) |
| The older system's URL is set and fully substituted (DEP-4) | `upstreamUrl` replaces `{{upstream_url}}` in `policyYaml`; `fail()` stops the deployment when it is empty, does not start with `https://` or `http://`, or holds a character a URL does not allow (a quote, a space, a line break) (main.bicep, `checkedPolicy`); `replace()` replaces every `{{upstream_url}}`, and the URL cannot hold a brace, so none is left | CI |

## Environment (`environment.bicep`, `Microsoft.App/managedEnvironments`)

| Default | Template property | Checked |
|---|---|---|
| In a virtual network, the infrastructure subnet (at least a /27) delegated to `Microsoft.App/environments` with the `Microsoft.Storage` and `Microsoft.KeyVault` service endpoints | `vnetConfiguration.infrastructureSubnetId`; `network.bicep` | CI (a new subnet of /28 or smaller and a malformed subnet ID meet `fail()`), Doc (a subnet you bring must meet this, and a network security group on it must allow outbound TCP 445 to Azure Files; the vault's network rule, with `ignoreMissingVnetServiceEndpoint: false`, fails the deployment without its endpoint) |
| Traffic between replicas encrypted | `peerTrafficConfiguration.encryption.enabled: true` | CI |
| Diagnostic logs on (console and system logs) | `appLogsConfiguration.destination: azure-monitor` and a diagnostic setting with `categoryGroup: allLogs` to the workspace | CI (destination), Doc |
| Audit share mounted with the account key, which is never a parameter or an output | `Microsoft.App/managedEnvironments/storages` `azureFile.accountKey: listKeys().keys[storageKeyIndex]`; `accessMode: ReadWrite` | CI (the key expression, and no output of any template, nested ones too, holds `listKeys()`) |

## Storage (`storage.bicep`)

| Default | Template property | Checked |
|---|---|---|
| HTTPS only | `Microsoft.Storage/storageAccounts` `supportsHttpsTrafficOnly: true` | CI |
| TLS 1.2 minimum | `minimumTlsVersion: TLS1_2` | CI |
| No public blob access | `allowBlobPublicAccess: false` | CI |
| No cross-tenant replication | `allowCrossTenantReplication: false` | CI |
| No local users (SFTP) | `isLocalUserEnabled: false`, `isSftpEnabled: false` | CI (`isLocalUserEnabled`) |
| Only the infrastructure subnet reaches the account | `networkAcls.defaultAction: Deny`, `bypass: None`, no `ipRules`, exactly one `virtualNetworkRules` entry, for the network module's subnet | CI |
| SMB 3 only | `fileServices` `protocolSettings.smb.versions: SMB3.0;SMB3.1.1` | CI, TST-7 (3.1.1 negotiated) |
| SMB channel encryption with AES-GCM only | `protocolSettings.smb.channelEncryption: AES-128-GCM;AES-256-GCM` | CI, TST-7 (GCM negotiated) |
| SMB share, not NFS | `shares` `enabledProtocols: SMB`; the app volume is `storageType: AzureFile` | CI |
| A deleted share can be restored for 14 days | `fileServices` `shareDeleteRetentionPolicy` `enabled: true`, `days: 14` | CI |
| Optional `CanNotDelete` lock on the account, recommended in production (remove it before a teardown) | `Microsoft.Authorization/locks` `gravenward-audit-no-delete`, level `CanNotDelete`, when the optional `enableStorageDeleteLock` parameter is true (default `false`) | CI (the default is false, the parameter reaches the lock's condition), TST-7 (the lock stops `az group delete`) |
| Reads, writes and deletes on the share logged | Diagnostic setting on `fileServices`: `StorageRead`, `StorageWrite`, `StorageDelete` | Doc |

## Key Vault (`keyvault.bicep`, `Microsoft.KeyVault/vaults`)

v1 keeps no secrets in it (OPS-4); it is there for future use (DEP-1).

| Default | Template property | Checked |
|---|---|---|
| Azure RBAC only, no access policies | `enableRbacAuthorization: true` | CI |
| The gateway's identity may read secrets, nothing more | One user-assigned identity with the built-in role Key Vault Secrets User on the vault | Doc |
| Soft delete, 90 days | `enableSoftDelete: true`, `softDeleteRetentionInDays: 90` | CI |
| Purge protection, on by default | `enablePurgeProtection`, from the optional `enableKeyVaultPurgeProtection` parameter (default `true`; false leaves the property out, as the service accepts only true). Once on it cannot be turned off, and a deleted vault keeps its name for the 90 days of retention | CI (the default is true, the parameter reaches `enablePurgeProtection`) |
| Only the infrastructure subnet reaches the vault | `networkAcls.defaultAction: Deny`, `bypass: None`, no `ipRules`, exactly one `virtualNetworkRules` entry, for the network module's subnet | CI |
| Every operation logged | Diagnostic setting `AuditEvent` | Doc |

## Monitoring (`monitoring.bicep`)

| Default | Template property | Checked |
|---|---|---|
| The workspace takes Microsoft Entra sign-ins only (anchors are protected by its access control, ANC-7) | `Microsoft.OperationalInsights/workspaces` `features.disableLocalAuth: true` (a workspace this template makes) | CI |
| Who queried the workspace logged | Diagnostic setting `Audit` on a workspace this template makes | Doc |
| Every anchor kept: no sampling | `Microsoft.Insights/components` `SamplingPercentage: 100` | Doc |

## Exceptions

- **Storage shared key.** `allowSharedKeyAccess` stays on: mounting the share with the account key is the exception
  DEP-3 chose for v1. The environment's storage (`managedEnvironments/storages`) gets the key from `listKeys()`
  during the deployment (`storageKeyIndex` picks key1 or key2). Container Apps also offers identity-based SMB mounts,
  which v1 does not use. Rotation is in `deploy/azure/README.md`.
- **Application Insights local authentication.** `DisableLocalAuth: false`: the managed OpenTelemetry agent sends with
  the connection string, which only local authentication accepts.
- **Preview API version for diagnostic settings.** Every resource uses its newest stable API version except
  `Microsoft.Insights/diagnosticSettings`, which uses `2021-05-01-preview`: its only stable version, `2016-09-01`,
  is the older form that cannot take a resource scope, a name of its own or a category group. CI fails on any other
  preview version.
- **Read-only root file system** (above): not offered by Container Apps.

## Not included in v1

- Private endpoints for the storage account, the Key Vault and the workspace (service endpoints and firewall rules
  instead).
- Customer-managed keys (the platform's own keys encrypt the share and the vault).
- Backup of the share (share soft delete covers a deleted share only, not a changed file).

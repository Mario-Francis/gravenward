// An older system on a private network that the environment reaches through a peered virtual network (DEP-4), with a
// certificate from an internal CA. From the repository root:
//
//   az deployment group create --resource-group <group> --parameters deploy/azure/examples/private-upstream.bicepparam
//
// The environment uses an existing subnet (infrastructureSubnetId): at least a /27 in a virtual network peered with
// the older system's network, delegated to Microsoft.App/environments, with the Microsoft.Storage and
// Microsoft.KeyVault service endpoints; a network security group on it must allow outbound TCP 445 (SMB) to Azure
// Files. The template checks the ID's shape only, not the range or the rules. The host name must resolve from that
// network, for example through a private DNS zone linked to it. All IDs and names below are placeholders.
using '../main.bicep'

// The digest of the image you deploy (64 lowercase hex digits); a tag alone is refused. The zeros are a placeholder,
// which the template also refuses, so this file fails until you put in your image's digest. The template pulls from a
// public registry only.
param image = 'ghcr.io/mario-francis/gravenward:0.1.0@sha256:0000000000000000000000000000000000000000000000000000000000000000'

// The example policy, with its upstream_ca_file line turned on: the gateway trusts the internal CA for this route
// (RTE-7).
param policyYaml = replace(loadTextContent('policy.yaml'), '# upstream_ca_file:', 'upstream_ca_file:')
param upstreamUrl = 'https://legacy-permits.internal.example:8443'

// Replace the placeholder file with the CA's PEM, or point this at your own file. The placeholder holds no
// certificate, so main.bicep refuses it.
param upstreamCaPem = loadTextContent('upstream-ca.placeholder.pem')

param infrastructureSubnetId = '/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-network/providers/Microsoft.Network/virtualNetworks/vnet-spoke/subnets/snet-gravenward'

// The default, stated: Key Vault purge protection on. It cannot be turned off again, and a deleted vault's name stays
// taken for the 90 days of soft-delete retention (README.md, Teardown).
param enableKeyVaultPurgeProtection = true

// Off by default. For production, turn on the CanNotDelete lock on the audit storage account, and remove it before a
// teardown (az lock delete):
// param enableStorageDeleteLock = true

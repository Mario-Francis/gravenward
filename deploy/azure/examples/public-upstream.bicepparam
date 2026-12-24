// An older system on the public internet, over HTTPS (DEP-4). From the repository root:
//
//   az deployment group create --resource-group <group> --parameters deploy/azure/examples/public-upstream.bicepparam
//
// The gateway makes a new virtual network and Log Analytics workspace of its own.
using '../main.bicep'

// The digest of the image you deploy; a tag alone is refused. The zeros are a placeholder.
param image = 'myregistry.azurecr.io/gravenward:0.1.0@sha256:0000000000000000000000000000000000000000000000000000000000000000'

param policyYaml = loadTextContent('policy.yaml')
param upstreamUrl = 'https://permits.example.com'

// Decision pending (README.md): set explicitly until the default is agreed.
param enableStorageDeleteLock = false

// Decision pending (README.md): set explicitly until the default is agreed. Once true, it cannot be turned off.
param enableKeyVaultPurgeProtection = false

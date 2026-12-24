// An older system on the public internet, over HTTPS (DEP-4). From the repository root:
//
//   az deployment group create --resource-group <group> --parameters deploy/azure/examples/public-upstream.bicepparam
//
// The gateway makes a new virtual network and Log Analytics workspace of its own.
using '../main.bicep'

// The digest of the image you deploy (64 lowercase hex digits); a tag alone is refused. The zeros are a placeholder,
// which the template also refuses, so this file fails until you put in your image's digest. The template pulls from a
// public registry only.
param image = 'ghcr.io/mario-francis/gravenward:0.1.0@sha256:0000000000000000000000000000000000000000000000000000000000000000'

param policyYaml = loadTextContent('policy.yaml')
param upstreamUrl = 'https://permits.example.com'

// Key Vault purge protection is on and the storage delete lock off by default (README.md). For production, turn the
// lock on, and remove it before a teardown (az lock delete):
// param enableStorageDeleteLock = true
